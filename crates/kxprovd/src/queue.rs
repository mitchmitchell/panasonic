use crate::job_principal::JobPrincipal;
use crate::rate_limit::{RateLimitError, TokenRateState};
use kxprov_api::{DiffHash, FieldKindWire, PlanChangeParams, PlanId, ReadFieldsParams, TokenId};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex as StdMutex;
use tokio::sync::{mpsc, oneshot, Mutex};

static JOB_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn next_job_id() -> String {
    format!("j{}", JOB_COUNTER.fetch_add(1, Ordering::Relaxed))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Queued,
    Running,
    Done,
    Failed,
}

/// An apply job that has not ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveApply {
    pub job_id: String,
    /// Whether the worker has taken it up. Until then it waits in the queue.
    pub running: bool,
}

#[derive(Debug)]
pub enum JobKind {
    ReadFields {
        params: ReadFieldsParams,
    },
    PlanChange {
        params: PlanChangeParams,
        token_id: TokenId,
    },
    BackupNow {
        operational_mode: kxprov_api::OperationalMode,
        /// The label the backup's file is to be made under.
        label: kxtd1232::dbh_header::Label,
    },
    ApplyPlan(ApplyRequest),
    Restore(crate::restore::RestoreRequest),
}

/// One apply, as it was accepted.
#[derive(Debug)]
pub struct ApplyRequest {
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub token_id: TokenId,
    /// The approval the request was let through on, where the profile asks for one. It
    /// goes back if the job ends with nothing sent.
    pub approval: Option<crate::approval::ConsumedApproval>,
}

impl ApplyRequest {
    /// Who this apply is by: the token it was asked for under.
    pub fn by(&self) -> crate::principal::Principal {
        crate::principal::Principal::Token(self.token_id.clone())
    }

    /// Who approved this apply, where it was let through on an approval.
    pub fn approved_by(&self) -> Option<&crate::principal::Principal> {
        self.approval
            .as_ref()
            .map(crate::approval::ConsumedApproval::approved_by)
    }
}

impl JobKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ReadFields { .. } => "read_fields",
            Self::PlanChange { .. } => "plan_change",
            Self::BackupNow { .. } => "backup_now",
            Self::ApplyPlan(_) => "apply_plan",
            Self::Restore(_) => "restore",
        }
    }
}

pub struct JobRequest {
    pub id: String,
    pub kind: JobKind,
    pub principal: Option<JobPrincipal>,
    /// Snapshot of per-token job epoch at enqueue; stale jobs fail after revoke/rotate.
    pub token_epoch: u64,
    pub reply: oneshot::Sender<JobOutcome>,
}

#[derive(Debug)]
pub enum JobOutcome {
    ReadFields(kxprov_api::ReadFieldsResult),
    PlanChange(kxprov_api::PlanChangeResult),
    /// Boxed, so that a job's outcome stays small where it is the error of a `Result`.
    BackupNow(Box<kxprov_api::BackupNowResult>),
    ApplyPlan {
        plan_id: PlanId,
        diff_hash: DiffHash,
    },
    Restore(crate::restore::RestoreDone),
    Err {
        code: String,
        message: String,
    },
}

pub const ROOT_RATE_KEY: &str = "root";
pub const ROOT_RESERVED_SLOTS: u32 = crate::rate_limit::QUEUE_DEPTH_MAX;

pub struct JobQueue {
    tx: mpsc::Sender<JobRequest>,
    non_root_slots: u32,
    pub jobs: Mutex<HashMap<String, JobState>>,
    /// The apply job of each plan that is waiting or running, by plan id. It is what
    /// lets a caller be told so. An entry goes when its job ends. A job that could not
    /// be queued takes away its own entry and no other: another request for the same
    /// plan may have put its job there in between. Where both locks are held, `jobs` is
    /// taken first.
    applies: Mutex<HashMap<String, String>>,
    token_rates: Mutex<HashMap<String, TokenRateState>>,
    /// Bumped when a token is revoked or reactivated (rotate); jobs with older epochs fail.
    token_epochs: StdMutex<HashMap<String, u64>>,
}

impl JobQueue {
    pub fn new(tx: mpsc::Sender<JobRequest>) -> Self {
        let capacity = u32::try_from(tx.max_capacity()).unwrap_or(u32::MAX);
        Self {
            non_root_slots: capacity.saturating_sub(ROOT_RESERVED_SLOTS),
            tx,
            jobs: Mutex::new(HashMap::new()),
            applies: Mutex::new(HashMap::new()),
            token_rates: Mutex::new(HashMap::new()),
            token_epochs: StdMutex::new(HashMap::new()),
        }
    }

    pub fn bump_token_epoch(&self, token_id: &TokenId) {
        let mut epochs = self.token_epochs.lock().expect("token epochs lock");
        *epochs.entry(token_id.as_str().to_string()).or_insert(0) += 1;
    }

    pub fn token_epoch(&self, token_id: &TokenId) -> u64 {
        self.token_epochs
            .lock()
            .expect("token epochs lock")
            .get(token_id.as_str())
            .copied()
            .unwrap_or(0)
    }

    pub async fn enqueue(
        &self,
        kind: JobKind,
        principal: Option<JobPrincipal>,
        now_ms: u64,
    ) -> Result<(String, oneshot::Receiver<JobOutcome>), QueueError> {
        self.enqueue_or_hand_back(kind, principal, now_ms)
            .await
            .map_err(|not_queued| not_queued.error)
    }

    /// As [`Self::enqueue`], and a job that is not queued comes back with the reason, so
    /// that the caller can undo what it did for the job.
    ///
    /// # Errors
    ///
    /// [`NotQueued`], which holds the job and why the queue did not take it.
    pub async fn enqueue_or_hand_back(
        &self,
        kind: JobKind,
        principal: Option<JobPrincipal>,
        now_ms: u64,
    ) -> Result<(String, oneshot::Receiver<JobOutcome>), NotQueued> {
        let id = next_job_id();
        let (reply_tx, reply_rx) = oneshot::channel();
        let token_epoch = principal
            .as_ref()
            .and_then(|p| p.token_id())
            .map(|t| self.token_epoch(t))
            .unwrap_or(0);
        if let Some(ref p) = principal {
            if let Some(key) = p.rate_limit_key() {
                let mut rates = self.token_rates.lock().await;
                if key != ROOT_RATE_KEY {
                    let non_root_active: u32 = rates
                        .iter()
                        .filter(|(k, _)| k.as_str() != ROOT_RATE_KEY)
                        .map(|(_, st)| st.active)
                        .sum();
                    if non_root_active >= self.non_root_slots {
                        return Err(NotQueued {
                            error: QueueError::RateLimit,
                            kind,
                        });
                    }
                }
                let st = rates.entry(key).or_default();
                if let Err(refused) = st.try_reserve(now_ms) {
                    let error = match refused {
                        RateLimitError::QueueDepth | RateLimitError::JobsPerMinute => {
                            QueueError::RateLimit
                        }
                    };
                    return Err(NotQueued { error, kind });
                }
            }
        }
        let applies_plan = match &kind {
            JobKind::ApplyPlan(request) => Some(request.plan_id.as_str().to_owned()),
            JobKind::ReadFields { .. }
            | JobKind::PlanChange { .. }
            | JobKind::BackupNow { .. }
            | JobKind::Restore(_) => None,
        };
        {
            let mut jobs = self.jobs.lock().await;
            jobs.insert(id.clone(), JobState::Queued);
            if let Some(plan_id) = applies_plan.clone() {
                self.applies.lock().await.insert(plan_id, id.clone());
            }
        }
        let sent = self
            .tx
            .send(JobRequest {
                id: id.clone(),
                kind,
                principal: principal.clone(),
                token_epoch,
                reply: reply_tx,
            })
            .await;
        if let Err(mpsc::error::SendError(not_sent)) = sent {
            if let Some(ref p) = principal {
                if let Some(key) = p.rate_limit_key() {
                    let mut rates = self.token_rates.lock().await;
                    if let Some(st) = rates.get_mut(&key) {
                        st.rollback_reserve();
                    }
                }
            }
            let mut jobs = self.jobs.lock().await;
            jobs.remove(&id);
            if let Some(plan_id) = applies_plan {
                let mut applies = self.applies.lock().await;
                if applies.get(&plan_id) == Some(&id) {
                    applies.remove(&plan_id);
                }
            }
            return Err(NotQueued {
                error: QueueError::Shutdown,
                kind: not_sent.kind,
            });
        }
        Ok((id, reply_rx))
    }

    pub async fn release_token(&self, principal: Option<&JobPrincipal>) {
        if let Some(p) = principal {
            if let Some(key) = p.rate_limit_key() {
                let mut rates = self.token_rates.lock().await;
                if let Some(st) = rates.get_mut(&key) {
                    st.complete();
                }
            }
        }
    }

    pub async fn set_state(&self, id: &str, state: JobState) {
        let mut jobs = self.jobs.lock().await;
        if matches!(state, JobState::Done | JobState::Failed) {
            jobs.remove(id);
            self.applies.lock().await.retain(|_, job_id| job_id != id);
        } else {
            jobs.insert(id.to_string(), state);
        }
    }

    /// The apply job of the plan `plan_id` that is waiting or running. `None` once the
    /// latest apply taken for the plan has ended, and for a plan no apply was taken for
    /// since the daemon started. It only reads.
    pub async fn live_apply_of(&self, plan_id: &PlanId) -> Option<LiveApply> {
        let jobs = self.jobs.lock().await;
        let applies = self.applies.lock().await;
        let job_id = applies.get(plan_id.as_str())?;
        match jobs.get(job_id)? {
            JobState::Queued => Some(LiveApply {
                job_id: job_id.clone(),
                running: false,
            }),
            JobState::Running => Some(LiveApply {
                job_id: job_id.clone(),
                running: true,
            }),
            JobState::Done | JobState::Failed => None,
        }
    }

    pub async fn depth(&self) -> u32 {
        self.jobs
            .lock()
            .await
            .values()
            .filter(|s| **s == JobState::Queued)
            .count() as u32
    }

    pub async fn active(&self) -> Option<String> {
        self.jobs
            .lock()
            .await
            .iter()
            .find(|(_, s)| **s == JobState::Running)
            .map(|(id, _)| id.clone())
    }

    pub async fn is_idle(&self) -> bool {
        self.jobs
            .lock()
            .await
            .values()
            .all(|s| !matches!(s, JobState::Queued | JobState::Running))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    Shutdown,
    RateLimit,
}

/// A job the queue did not take, handed back with the reason.
#[derive(Debug)]
pub struct NotQueued {
    pub error: QueueError,
    pub kind: JobKind,
}

pub fn field_kind_wire(w: FieldKindWire) -> kxtd1232::FieldKind {
    match w {
        FieldKindWire::CidName => kxtd1232::FieldKind::CidName,
        FieldKindWire::CidNumber => kxtd1232::FieldKind::CidNumber,
        FieldKindWire::ExtName => kxtd1232::FieldKind::ExtName,
    }
}

/// Deterministic per-token queue depth cap (used by integration tests; does not complete jobs).
#[cfg(any(feature = "test-util", test))]
pub async fn assert_writer_token_queue_depth_cap() {
    use crate::rate_limit::QUEUE_DEPTH_MAX;
    use kxprov_api::ReadFieldsParams;
    let (tx, _rx) = mpsc::channel(64);
    let q = JobQueue::new(tx);
    let now = crate::time::now_ms();
    let writer = JobPrincipal::Token(TokenId("writer".into()));
    let kind = || JobKind::ReadFields {
        params: ReadFieldsParams {
            kind: FieldKindWire::CidName,
            first: 0,
            count: 1,
        },
    };
    for _ in 0..QUEUE_DEPTH_MAX {
        q.enqueue(kind(), Some(writer.clone()), now)
            .await
            .expect("under queue depth cap");
    }
    assert!(
        matches!(
            q.enqueue(kind(), Some(writer), now).await,
            Err(QueueError::RateLimit)
        ),
        "expected queue depth rate limit at enqueue"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job_principal::JobPrincipal;
    use crate::rate_limit::QUEUE_DEPTH_MAX;
    use kxprov_api::ReadFieldsParams;

    fn apply_of(plan: &PlanId) -> JobKind {
        JobKind::ApplyPlan(ApplyRequest {
            plan_id: plan.clone(),
            diff_hash: DiffHash("d".repeat(64)),
            token_id: TokenId("writer".into()),
            approval: None,
        })
    }

    async fn queued(q: &JobQueue, kind: JobKind) -> Result<String, QueueError> {
        let root = JobPrincipal::SyntheticRoot;
        let (job_id, _reply) = q
            .enqueue_or_hand_back(kind, Some(root), crate::time::now_ms())
            .await
            .map_err(|not_queued| not_queued.error)?;
        Ok(job_id)
    }

    #[tokio::test]
    async fn the_apply_of_a_plan_is_told_while_it_waits_and_runs_and_not_once_it_has_ended(
    ) -> Result<(), QueueError> {
        let (tx, _rx) = mpsc::channel(64);
        let q = JobQueue::new(tx);
        let (a, b) = (
            PlanId::from_bytes([0xaa; 16]),
            PlanId::from_bytes([0xbb; 16]),
        );
        assert_eq!(q.live_apply_of(&a).await, None);

        let of_a = queued(&q, apply_of(&a)).await?;
        let waiting = Some(LiveApply {
            job_id: of_a.clone(),
            running: false,
        });
        assert_eq!(q.live_apply_of(&a).await, waiting);
        assert_eq!(q.live_apply_of(&a).await, waiting, "asking changes nothing");
        assert_eq!(q.live_apply_of(&b).await, None, "another plan has none");

        q.set_state(&of_a, JobState::Running).await;
        assert_eq!(
            q.live_apply_of(&a).await,
            Some(LiveApply {
                job_id: of_a.clone(),
                running: true,
            })
        );

        let of_b = queued(&q, apply_of(&b)).await?;
        q.set_state(&of_a, JobState::Failed).await;
        assert_eq!(q.live_apply_of(&a).await, None, "it ended");
        assert_eq!(
            q.live_apply_of(&b).await,
            Some(LiveApply {
                job_id: of_b.clone(),
                running: false,
            }),
            "the end of one plan's apply takes nothing from another's"
        );
        q.set_state(&of_b, JobState::Done).await;
        assert_eq!(q.live_apply_of(&b).await, None);
        assert!(
            q.applies.lock().await.is_empty(),
            "nothing is kept of either"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_later_apply_of_a_plan_is_the_one_told_and_a_job_of_another_kind_is_never_told(
    ) -> Result<(), QueueError> {
        let (tx, _rx) = mpsc::channel(64);
        let q = JobQueue::new(tx);
        let a = PlanId::from_bytes([0xaa; 16]);
        let first = queued(&q, apply_of(&a)).await?;
        let second = queued(&q, apply_of(&a)).await?;
        assert_ne!(first, second);
        assert_eq!(
            q.live_apply_of(&a).await.map(|live| live.job_id),
            Some(second.clone())
        );
        q.set_state(&first, JobState::Failed).await;
        assert_eq!(
            q.live_apply_of(&a).await.map(|live| live.job_id),
            Some(second),
            "the end of the earlier one leaves the later one told"
        );

        let (tx, _rx) = mpsc::channel(64);
        let q = JobQueue::new(tx);
        queued(
            &q,
            JobKind::ReadFields {
                params: ReadFieldsParams {
                    kind: FieldKindWire::CidName,
                    first: 0,
                    count: 1,
                },
            },
        )
        .await?;
        assert!(q.applies.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_could_not_be_queued_is_not_told() {
        let (tx, rx) = mpsc::channel(64);
        drop(rx);
        let q = JobQueue::new(tx);
        let a = PlanId::from_bytes([0xaa; 16]);
        assert_eq!(queued(&q, apply_of(&a)).await, Err(QueueError::Shutdown));
        assert_eq!(q.live_apply_of(&a).await, None);
        assert!(q.applies.lock().await.is_empty());
    }

    #[tokio::test]
    async fn a_job_that_is_not_queued_comes_back_with_the_reason() {
        let read_of = |first: u16| JobKind::ReadFields {
            params: ReadFieldsParams {
                kind: FieldKindWire::CidName,
                first,
                count: 1,
            },
        };
        let came_back_as = |not_queued: &NotQueued, error: QueueError, its_first: u16| {
            not_queued.error == error
                && matches!(
                    &not_queued.kind,
                    JobKind::ReadFields { params } if params.first == its_first
                )
        };
        let now = crate::time::now_ms();
        let writer = JobPrincipal::Token(TokenId("writer".into()));

        let (tx, rx) = mpsc::channel(64);
        let q = JobQueue::new(tx);
        for nth in 0..QUEUE_DEPTH_MAX {
            let queued = q
                .enqueue_or_hand_back(read_of(0), Some(writer.clone()), now)
                .await;
            assert!(queued.is_ok(), "{nth}: {queued:?}");
        }
        let over_the_limit = q
            .enqueue_or_hand_back(read_of(7), Some(writer.clone()), now)
            .await;
        assert!(
            matches!(&over_the_limit, Err(back) if came_back_as(back, QueueError::RateLimit, 7)),
            "{over_the_limit:?}"
        );

        drop(rx);
        let root = JobPrincipal::SyntheticRoot;
        let with_no_worker = q.enqueue_or_hand_back(read_of(9), Some(root), now).await;
        assert!(
            matches!(&with_no_worker, Err(back) if came_back_as(back, QueueError::Shutdown, 9)),
            "{with_no_worker:?}"
        );

        const CAPACITY: u32 = 32;
        let (tx, _rx) = mpsc::channel(CAPACITY as usize);
        let q = JobQueue::new(tx);
        let mut taken = 0;
        for uid in 0..8 {
            let local = JobPrincipal::SyntheticLocal { uid };
            for _ in 0..QUEUE_DEPTH_MAX {
                let queued = q
                    .enqueue_or_hand_back(read_of(0), Some(local.clone()), now)
                    .await;
                taken += u32::from(queued.is_ok());
            }
        }
        assert_eq!(
            taken,
            CAPACITY - ROOT_RESERVED_SLOTS,
            "every slot that is not kept for root is taken"
        );
        let one_with_nothing_queued = JobPrincipal::SyntheticLocal { uid: 9 };
        let with_no_slot_left = q
            .enqueue_or_hand_back(read_of(11), Some(one_with_nothing_queued), now)
            .await;
        assert!(
            matches!(&with_no_slot_left, Err(back) if came_back_as(back, QueueError::RateLimit, 11)),
            "{with_no_slot_left:?}"
        );
    }

    #[tokio::test]
    async fn writer_token_queue_depth_cap_at_enqueue() {
        assert_writer_token_queue_depth_cap().await;
    }

    #[tokio::test]
    async fn local_uids_use_separate_rate_buckets() {
        let (tx, _rx) = mpsc::channel(64);
        let q = JobQueue::new(tx);
        let now = 3_000_000u64;
        let p100 = JobPrincipal::SyntheticLocal { uid: 100 };
        let p200 = JobPrincipal::SyntheticLocal { uid: 200 };
        let kind = || JobKind::ReadFields {
            params: ReadFieldsParams {
                kind: FieldKindWire::CidName,
                first: 0,
                count: 1,
            },
        };
        for _ in 0..QUEUE_DEPTH_MAX {
            q.enqueue(kind(), Some(p100.clone()), now)
                .await
                .expect("uid 100 under cap");
        }
        assert!(matches!(
            q.enqueue(kind(), Some(p100.clone()), now).await,
            Err(QueueError::RateLimit)
        ));
        q.enqueue(kind(), Some(p200.clone()), now)
            .await
            .expect("uid 200 has its own bucket");
    }

    #[tokio::test]
    async fn root_keeps_reserved_slots_when_capped_principals_fill_the_queue() {
        let (tx, mut rx) = mpsc::channel(32);
        let q = JobQueue::new(tx);
        let now = 3_000_000u64;
        let kind = || JobKind::ReadFields {
            params: ReadFieldsParams {
                kind: FieldKindWire::CidName,
                first: 0,
                count: 1,
            },
        };
        let mut admitted = 0;
        for uid in 0..8 {
            let p = JobPrincipal::SyntheticLocal { uid };
            for _ in 0..QUEUE_DEPTH_MAX {
                if q.enqueue(kind(), Some(p.clone()), now).await.is_ok() {
                    admitted += 1;
                }
            }
        }
        assert_eq!(admitted, 32 - ROOT_RESERVED_SLOTS);
        for _ in 0..ROOT_RESERVED_SLOTS {
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                q.enqueue(kind(), Some(JobPrincipal::SyntheticRoot), now),
            )
            .await
            .expect("root send does not block")
            .expect("root uses its reserve");
        }
        let p = JobPrincipal::SyntheticLocal { uid: 0 };
        assert!(matches!(
            q.enqueue(kind(), Some(JobPrincipal::SyntheticLocal { uid: 9 }), now)
                .await,
            Err(QueueError::RateLimit)
        ));
        rx.recv().await.expect("worker takes one job");
        q.release_token(Some(&p)).await;
        q.enqueue(kind(), Some(p), now)
            .await
            .expect("released slot is reusable");
    }

    #[tokio::test]
    async fn synthetic_root_has_its_own_rate_bucket() {
        let (tx, _rx) = mpsc::channel(64);
        let q = JobQueue::new(tx);
        let now = 3_000_000u64;
        let root = JobPrincipal::SyntheticRoot;
        let local = JobPrincipal::SyntheticLocal { uid: 0 };
        let kind = || JobKind::ReadFields {
            params: ReadFieldsParams {
                kind: FieldKindWire::CidName,
                first: 0,
                count: 1,
            },
        };
        for _ in 0..QUEUE_DEPTH_MAX {
            q.enqueue(kind(), Some(root.clone()), now)
                .await
                .expect("root under cap");
        }
        assert!(matches!(
            q.enqueue(kind(), Some(root.clone()), now).await,
            Err(QueueError::RateLimit)
        ));
        q.enqueue(kind(), Some(local.clone()), now)
            .await
            .expect("local uid bucket separate from root");
    }
}
