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
        self.jobs.lock().await.insert(id.clone(), JobState::Queued);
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
            self.jobs.lock().await.remove(&id);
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
        } else {
            jobs.insert(id.to_string(), state);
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
