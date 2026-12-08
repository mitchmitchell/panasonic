//! Per-plan approvals via submit_approval (v2.6 F1).

use crate::principal::Principal;
use kxprov_api::{Approval, DiffHash, PlanId, Profile, TokenId};
use kxprov_api::{APPROVAL_SUBMIT_LIMIT_DAY, APPROVAL_SUBMIT_LIMIT_HOUR, APPROVAL_TTL_SECS};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// The window of the book's hourly limit, in milliseconds.
const APPROVAL_HOUR_MS: u64 = 3_600_000;

/// The window of the book's daily limit, in milliseconds.
const APPROVAL_DAY_MS: u64 = 86_400_000;

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found")]
    NotFound,
    #[error("already consumed")]
    Consumed,
    #[error("expired")]
    Expired,
    #[error("profile mismatch")]
    ProfileMismatch,
    #[error("same approver as requester")]
    SameApprover,
    /// The approver has submitted as many approvals as the book takes in an hour or in
    /// a day. The book takes another after `retry_after_secs`, when enough of the
    /// counted submits have left the window that is full.
    #[error("rate limit")]
    RateLimit { retry_after_secs: u64 },
}

impl ApprovalError {
    /// Whether this is the book failing to be read or written, and not the book
    /// refusing the approval. A fault is answered as an internal fault, and is not
    /// audited as a refusal.
    pub fn is_a_fault(&self) -> bool {
        match self {
            ApprovalError::Io(_) | ApprovalError::Json(_) => true,
            ApprovalError::NotFound
            | ApprovalError::Consumed
            | ApprovalError::Expired
            | ApprovalError::ProfileMismatch
            | ApprovalError::SameApprover
            | ApprovalError::RateLimit { .. } => false,
        }
    }
}

/// How many whole seconds from `now_ms` until fewer than `limit` of `times_ms` are
/// within `window_ms` of the moment, or `None` where fewer already are. A part of a
/// second is counted as a whole one, so that a caller who waits as long as it is told
/// is not refused again. A `limit` of 0 limits nothing.
fn wait_until_under(times_ms: &[u64], limit: usize, window_ms: u64, now_ms: u64) -> Option<u64> {
    let from = now_ms.saturating_sub(window_ms);
    let mut counted: Vec<u64> = times_ms.iter().copied().filter(|at| *at >= from).collect();
    counted.sort_unstable();
    let must_leave = *counted
        .len()
        .checked_sub(limit)
        .and_then(|at| counted.get(at))?;
    let leaves_at = must_leave.saturating_add(window_ms).saturating_add(1);
    Some(leaves_at.saturating_sub(now_ms).div_ceil(1000).max(1))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ApprovalStore {
    items: Vec<Approval>,
    #[serde(default)]
    submit_log: Vec<SubmitRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SubmitRecord {
    approver: TokenId,
    at_ms: u64,
}

/// What [`ApprovalBook::consume`] returns: the row it spent, and what that row was an
/// approval of. It cannot be copied, and releasing it gives it up, so one consume is
/// undone at most once.
#[derive(Debug, PartialEq, Eq)]
pub struct ConsumedApproval {
    item_index: usize,
    plan_id: PlanId,
    diff_hash: DiffHash,
    profile: Profile,
    approved_by: Principal,
}

impl ConsumedApproval {
    /// Who gave the approval this lease spent.
    pub fn approved_by(&self) -> &Principal {
        &self.approved_by
    }
}

pub struct ApprovalBook {
    path: PathBuf,
    /// Serializes all load/save paths (submit, consume, rollback, reads).
    lock: Arc<Mutex<()>>,
}

impl Clone for ApprovalBook {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            lock: Arc::clone(&self.lock),
        }
    }
}

impl ApprovalBook {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("approvals.json"),
            lock: Arc::new(Mutex::new(())),
        }
    }

    #[cfg(test)]
    fn lock_arc_ptr(&self) -> *const Mutex<()> {
        Arc::as_ptr(&self.lock)
    }

    fn load(&self) -> Result<ApprovalStore, ApprovalError> {
        if !self.path.exists() {
            return Ok(ApprovalStore::default());
        }
        let data = std::fs::read(&self.path)?;
        Ok(serde_json::from_slice(&data)?)
    }

    fn save(&self, store: &ApprovalStore) -> Result<(), ApprovalError> {
        crate::atomic_write::write(&self.path, &serde_json::to_vec_pretty(store)?)?;
        Ok(())
    }

    fn check_rate_limit(
        store: &ApprovalStore,
        approver: &TokenId,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        let times: Vec<u64> = store
            .submit_log
            .iter()
            .filter(|r| r.approver == *approver)
            .map(|r| r.at_ms)
            .collect();
        let hour = wait_until_under(
            &times,
            APPROVAL_SUBMIT_LIMIT_HOUR as usize,
            APPROVAL_HOUR_MS,
            now_ms,
        );
        let day = wait_until_under(
            &times,
            APPROVAL_SUBMIT_LIMIT_DAY as usize,
            APPROVAL_DAY_MS,
            now_ms,
        );
        match hour.max(day) {
            Some(retry_after_secs) => Err(ApprovalError::RateLimit { retry_after_secs }),
            None => Ok(()),
        }
    }

    pub fn submit(
        &self,
        plan_id: PlanId,
        diff_hash: DiffHash,
        profile: Profile,
        requester: &TokenId,
        approver: TokenId,
        now_ms: u64,
    ) -> Result<Approval, ApprovalError> {
        if requester == &approver {
            return Err(ApprovalError::SameApprover);
        }
        self.record(plan_id, diff_hash, profile, approver, None, now_ms)
    }

    /// Records an approval given on the web: by `web`, asked under the gateway's token
    /// `gateway`. The approval is the web admin's, who is never a plan's maker, since a
    /// plan is made under a token, so there is no check that the two differ. The limits
    /// of approvals count it under `gateway`, so that every web session shares one
    /// count: a session is named by the gateway and could be named anew to get a count
    /// of its own.
    ///
    /// # Errors
    ///
    /// As [`ApprovalBook::submit`], but for [`ApprovalError::SameApprover`].
    pub fn submit_on_the_web(
        &self,
        plan_id: PlanId,
        diff_hash: DiffHash,
        profile: Profile,
        gateway: TokenId,
        web: &crate::principal::WebAdmin,
        now_ms: u64,
    ) -> Result<Approval, ApprovalError> {
        let web_approver = kxprov_api::WebApprover {
            session: web.session.clone(),
            grant_id: web.grant.as_str().to_owned(),
        };
        self.record(
            plan_id,
            diff_hash,
            profile,
            gateway,
            Some(web_approver),
            now_ms,
        )
    }

    fn record(
        &self,
        plan_id: PlanId,
        diff_hash: DiffHash,
        profile: Profile,
        counted_under: TokenId,
        web_approver: Option<kxprov_api::WebApprover>,
        now_ms: u64,
    ) -> Result<Approval, ApprovalError> {
        let _guard = self.lock.lock().expect("approval book lock");
        let mut store = self.load()?;
        Self::check_rate_limit(&store, &counted_under, now_ms)?;
        let approval = Approval {
            plan_id,
            diff_hash,
            profile,
            approver_token: counted_under.clone(),
            expires_at_ms: now_ms + u64::from(APPROVAL_TTL_SECS) * 1000,
            consumed: false,
            web_approver,
        };
        store.items.push(approval.clone());
        store.submit_log.push(SubmitRecord {
            approver: counted_under,
            at_ms: now_ms,
        });
        self.save(&store)?;
        Ok(approval)
    }

    pub fn consume(
        &self,
        plan_id: &PlanId,
        diff_hash: &DiffHash,
        profile: Profile,
        now_ms: u64,
    ) -> Result<ConsumedApproval, ApprovalError> {
        let _guard = self.lock.lock().expect("approval book lock");
        let mut store = self.load()?;
        let idx = store
            .items
            .iter()
            .position(|a| {
                a.matches(plan_id, diff_hash, profile) && !a.consumed && a.active(now_ms, profile)
            })
            .ok_or(ApprovalError::NotFound)?;
        let a = &mut store.items[idx];
        if a.consumed {
            return Err(ApprovalError::Consumed);
        }
        if !a.active(now_ms, profile) {
            return Err(ApprovalError::Expired);
        }
        a.consumed = true;
        let approved_by = match &a.web_approver {
            Some(web) => Principal::WebAdmin(crate::principal::WebAdmin {
                session: web.session.clone(),
                grant: crate::grants::GrantId::as_recorded(&web.grant_id),
            }),
            None => Principal::Token(a.approver_token.clone()),
        };
        self.save(&store)?;
        Ok(ConsumedApproval {
            item_index: idx,
            plan_id: plan_id.clone(),
            diff_hash: diff_hash.clone(),
            profile,
            approved_by,
        })
    }

    /// Undoes [`Self::consume`] for an apply that sent nothing: one whose job never
    /// entered the queue, or whose job ended before its first write frame. The lease
    /// names the row by its place in the book, and rows are only ever added, so that
    /// place is the row's for as long as the book exists.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::NotFound`] when the row at the lease's place is not spent, or
    /// is not an approval of the plan, the diff hash and the profile the lease was taken
    /// for. Nothing is changed then.
    pub fn release_consumed(&self, lease: ConsumedApproval) -> Result<(), ApprovalError> {
        let _guard = self.lock.lock().expect("approval book lock");
        let mut store = self.load()?;
        let a = store
            .items
            .get_mut(lease.item_index)
            .ok_or(ApprovalError::NotFound)?;
        if !a.consumed || !a.matches(&lease.plan_id, &lease.diff_hash, lease.profile) {
            return Err(ApprovalError::NotFound);
        }
        a.consumed = false;
        self.save(&store)?;
        Ok(())
    }

    pub fn is_consumed_for_apply(
        &self,
        plan_id: &PlanId,
        diff_hash: &DiffHash,
        profile: Profile,
    ) -> bool {
        let _guard = self.lock.lock().expect("approval book lock");
        self.load().ok().is_some_and(|s| {
            s.items
                .iter()
                .any(|a| a.matches(plan_id, diff_hash, profile) && a.consumed)
        })
    }

    /// Where the approval of a plan stands at `now_ms`, for a caller that is told of it
    /// and may not spend it. It reads the book and changes nothing in it. It never says
    /// who approved.
    ///
    /// An approval an apply has taken comes first, because that is what an apply job
    /// asks about before it runs. An approval that can still be used comes next, with
    /// the time the latest such one runs out.
    ///
    /// # Errors
    ///
    /// The book is there and could not be read. An apply takes such a book for one
    /// that holds no approval, which refuses it. A caller that is only told is told
    /// that the book could not be read, and not that there is no approval.
    pub fn state_of(
        &self,
        plan_id: &PlanId,
        diff_hash: &DiffHash,
        profile: Profile,
        now_ms: u64,
    ) -> Result<kxprov_api::ApprovalState, ApprovalError> {
        use kxprov_api::ApprovalState;

        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = self.load()?;
        let of_the_plan = || {
            store
                .items
                .iter()
                .filter(|a| a.matches(plan_id, diff_hash, profile))
        };
        if of_the_plan().any(|a| a.consumed) {
            return Ok(ApprovalState::Consumed);
        }
        Ok(of_the_plan()
            .filter(|a| a.active(now_ms, profile))
            .map(|a| a.expires_at_ms)
            .max()
            .map_or(ApprovalState::None, |expires_at_ms| ApprovalState::Active {
                expires_at_ms,
            }))
    }

    /// Whether the book holds an approval of the plan, its hash and its profile that an
    /// apply may use now.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Io`] or [`ApprovalError::Json`] where the book could not be read.
    /// A book that cannot be read is a fault, and not a book that holds no approval.
    pub fn has_active(
        &self,
        plan_id: &PlanId,
        diff_hash: &DiffHash,
        profile: Profile,
        now_ms: u64,
    ) -> Result<bool, ApprovalError> {
        let _guard = self.lock.lock().expect("approval book lock");
        Ok(self
            .load()?
            .items
            .iter()
            .any(|a| a.matches(plan_id, diff_hash, profile) && a.active(now_ms, profile)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use kxprov_api::{DiffHash, PlanId};

    #[test]
    fn the_hour_is_an_hour_and_the_day_is_a_day() {
        assert_eq!(
            wait_until_under(&[0], 1, APPROVAL_HOUR_MS, 1_000),
            Some(3_600)
        );
        assert_eq!(
            wait_until_under(&[0], 1, APPROVAL_DAY_MS, 1_000),
            Some(86_400)
        );
    }

    #[test]
    fn under_the_limit_there_is_no_wait() {
        assert_eq!(
            wait_until_under(&[1_000, 2_000], 3, APPROVAL_HOUR_MS, 3_000),
            None
        );
        assert_eq!(wait_until_under(&[], 1, APPROVAL_HOUR_MS, 0), None);
        assert_eq!(wait_until_under(&[], 0, APPROVAL_HOUR_MS, 0), None);
        assert_eq!(wait_until_under(&[1_000], 0, APPROVAL_HOUR_MS, 2_000), None);
    }

    #[test]
    fn a_full_hour_waits_until_its_oldest_counted_submit_leaves_the_hour_and_no_longer() {
        let times = [10_000, 20_000, 30_000, 40_000, 50_000];
        let now = 60_000;
        let wait = wait_until_under(&times, 5, APPROVAL_HOUR_MS, now);
        assert_eq!(
            wait,
            Some((10_000 + APPROVAL_HOUR_MS + 1 - now).div_ceil(1000))
        );
        let then = now + wait.unwrap_or_default() * 1000;
        assert_eq!(wait_until_under(&times, 5, APPROVAL_HOUR_MS, then), None);
        assert_eq!(
            wait_until_under(&times, 5, APPROVAL_HOUR_MS, then - 1000),
            Some(1),
            "a second sooner it is still full"
        );
    }

    #[test]
    fn a_submit_that_has_left_the_window_is_not_counted_in_the_wait() {
        let times = [0, APPROVAL_HOUR_MS + 5_000, APPROVAL_HOUR_MS + 6_000];
        assert_eq!(
            wait_until_under(&times, 2, APPROVAL_HOUR_MS, APPROVAL_HOUR_MS + 7_000),
            Some(
                (APPROVAL_HOUR_MS + 5_000 + APPROVAL_HOUR_MS + 1 - (APPROVAL_HOUR_MS + 7_000))
                    .div_ceil(1000)
            )
        );
    }

    #[test]
    fn the_book_tells_the_day_s_wait_where_the_day_is_full_and_the_later_wait_where_both_are(
    ) -> Result<(), ApprovalError> {
        let day: Vec<u64> = (0..u64::from(APPROVAL_SUBMIT_LIMIT_DAY))
            .map(|nth| nth * 2 * APPROVAL_HOUR_MS / 3)
            .collect();
        let last = day.last().copied().unwrap_or_default();
        let now = last + APPROVAL_HOUR_MS + 1_000;
        let store = ApprovalStore {
            items: Vec::new(),
            submit_log: day
                .iter()
                .map(|at| SubmitRecord {
                    approver: TokenId("t".into()),
                    at_ms: *at,
                })
                .collect(),
        };
        let told = ApprovalBook::check_rate_limit(&store, &TokenId("t".into()), now);
        let day_wait = (day[0] + APPROVAL_DAY_MS + 1 - now).div_ceil(1000);
        assert!(
            matches!(told, Err(ApprovalError::RateLimit { retry_after_secs }) if retry_after_secs == day_wait),
            "{told:?}"
        );
        assert!(ApprovalBook::check_rate_limit(&store, &TokenId("another".into()), now).is_ok());

        let mut both = store.clone();
        for nth in 0..u64::from(APPROVAL_SUBMIT_LIMIT_HOUR) {
            both.submit_log.push(SubmitRecord {
                approver: TokenId("t".into()),
                at_ms: now - 1_000 + nth,
            });
        }
        let told = ApprovalBook::check_rate_limit(&both, &TokenId("t".into()), now);
        let mut all: Vec<u64> = both.submit_log.iter().map(|r| r.at_ms).collect();
        all.sort_unstable();
        let hour_wait = wait_until_under(
            &all,
            APPROVAL_SUBMIT_LIMIT_HOUR as usize,
            APPROVAL_HOUR_MS,
            now,
        );
        let day_wait = wait_until_under(
            &all,
            APPROVAL_SUBMIT_LIMIT_DAY as usize,
            APPROVAL_DAY_MS,
            now,
        );
        let later = hour_wait.max(day_wait).unwrap_or_default();
        assert!(hour_wait.is_some() && day_wait.is_some() && hour_wait != day_wait);
        assert!(
            matches!(told, Err(ApprovalError::RateLimit { retry_after_secs }) if retry_after_secs == later),
            "{told:?}"
        );
        Ok(())
    }

    #[test]
    fn consume_then_release_restores_active() {
        let dir = tempfile::tempdir().unwrap();
        let book = ApprovalBook::new(dir.path());
        let plan_id = PlanId::from_bytes([1; 16]);
        let diff = DiffHash("d".into());
        book.submit(
            plan_id.clone(),
            diff.clone(),
            Profile::Prod,
            &TokenId("writer".into()),
            TokenId("approver".into()),
            0,
        )
        .unwrap();
        let lease = book.consume(&plan_id, &diff, Profile::Prod, 0).unwrap();
        assert!(!book.has_active(&plan_id, &diff, Profile::Prod, 0).unwrap());
        book.release_consumed(lease).unwrap();
        assert!(book.has_active(&plan_id, &diff, Profile::Prod, 0).unwrap());
    }

    #[test]
    fn the_lease_of_a_spent_approval_names_who_gave_that_approval(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let book = ApprovalBook::new(dir.path());
        let writer = TokenId("writer".into());
        let diff = DiffHash("d".into());
        let (one, another) = (PlanId::from_bytes([1; 16]), PlanId::from_bytes([2; 16]));
        book.submit(
            one.clone(),
            diff.clone(),
            Profile::Prod,
            &writer,
            TokenId("approver".into()),
            1_000,
        )?;
        book.submit(
            another.clone(),
            diff.clone(),
            Profile::Prod,
            &writer,
            TokenId("approver-of-another".into()),
            1_000,
        )?;

        let of_another = book.consume(&another, &diff, Profile::Prod, 1_001)?;
        let of_one = book.consume(&one, &diff, Profile::Prod, 1_001)?;

        assert_eq!(
            of_one.approved_by(),
            &Principal::Token(TokenId("approver".into()))
        );
        assert_eq!(
            of_another.approved_by(),
            &Principal::Token(TokenId("approver-of-another".into()))
        );
        Ok(())
    }

    #[test]
    fn where_an_approval_stands_is_told_for_its_own_plan_and_asking_spends_nothing(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use kxprov_api::ApprovalState;

        let dir = tempfile::tempdir()?;
        let book = ApprovalBook::new(dir.path());
        let writer = TokenId("writer".into());
        let (plan, diff) = (PlanId::from_bytes([1; 16]), DiffHash("d".into()));
        let stands = |now_ms| book.state_of(&plan, &diff, Profile::Prod, now_ms);
        assert_eq!(stands(0)?, ApprovalState::None, "no book is no approval");

        let given = book.submit(
            plan.clone(),
            diff.clone(),
            Profile::Prod,
            &writer,
            TokenId("approver".into()),
            1_000,
        )?;
        let active = ApprovalState::Active {
            expires_at_ms: given.expires_at_ms,
        };
        let on_disk = || std::fs::read(dir.path().join("approvals.json"));
        let as_given = on_disk()?;
        assert_eq!(stands(1_000)?, active);
        assert_eq!(stands(given.expires_at_ms - 1)?, active);
        assert_eq!(
            stands(given.expires_at_ms)?,
            ApprovalState::None,
            "it has run out at the time it names"
        );
        for (other_plan, other_diff, other_profile) in [
            (PlanId::from_bytes([2; 16]), diff.clone(), Profile::Prod),
            (plan.clone(), DiffHash("e".into()), Profile::Prod),
            (plan.clone(), diff.clone(), Profile::Test),
        ] {
            assert_eq!(
                book.state_of(&other_plan, &other_diff, other_profile, 1_000)?,
                ApprovalState::None,
                "{other_plan:?} {other_diff:?} {other_profile:?}"
            );
        }
        assert_eq!(on_disk()?, as_given, "asking wrote nothing");
        assert!(book.has_active(&plan, &diff, Profile::Prod, 1_000).unwrap());

        let lease = book.consume(&plan, &diff, Profile::Prod, 1_000)?;
        assert_eq!(stands(1_000)?, ApprovalState::Consumed);
        assert_eq!(
            stands(given.expires_at_ms + 1)?,
            ApprovalState::Consumed,
            "an apply took it, and that does not run out"
        );
        book.release_consumed(lease)?;
        assert_eq!(stands(1_000)?, active, "given back, it can be used again");

        std::fs::write(dir.path().join("approvals.json"), b"not json")?;
        let unread = stands(1_000);
        assert!(
            matches!(unread, Err(ApprovalError::Json(_))),
            "a book that cannot be read is not a book with no approval: {unread:?}"
        );
        let active = book.has_active(&plan, &diff, Profile::Prod, 1_000);
        assert!(
            matches!(active, Err(ApprovalError::Json(_))),
            "and an apply is refused by it as by a fault, not as by a book with none: {active:?}"
        );
        Ok(())
    }

    #[test]
    fn of_two_approvals_that_can_be_used_the_one_that_runs_out_last_is_told(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use kxprov_api::ApprovalState;

        let dir = tempfile::tempdir()?;
        let book = ApprovalBook::new(dir.path());
        let (plan, diff) = (PlanId::from_bytes([1; 16]), DiffHash("d".into()));
        let given_at = |now_ms| {
            book.submit(
                plan.clone(),
                diff.clone(),
                Profile::Prod,
                &TokenId("writer".into()),
                TokenId("approver".into()),
                now_ms,
            )
        };
        let later = given_at(5_000)?;
        let earlier = given_at(1_000)?;
        assert!(later.expires_at_ms > earlier.expires_at_ms);

        let until_the_later_runs_out = ApprovalState::Active {
            expires_at_ms: later.expires_at_ms,
        };
        for now_ms in [5_000, earlier.expires_at_ms] {
            assert_eq!(
                book.state_of(&plan, &diff, Profile::Prod, now_ms)?,
                until_the_later_runs_out,
                "{now_ms}"
            );
        }
        assert_eq!(
            book.state_of(&plan, &diff, Profile::Prod, later.expires_at_ms)?,
            ApprovalState::None
        );
        Ok(())
    }

    #[test]
    fn an_approval_an_apply_took_is_told_before_one_that_can_still_be_used(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use kxprov_api::ApprovalState;

        let dir = tempfile::tempdir()?;
        let book = ApprovalBook::new(dir.path());
        let (plan, diff) = (PlanId::from_bytes([1; 16]), DiffHash("d".into()));
        for given_at in [1_000, 2_000] {
            book.submit(
                plan.clone(),
                diff.clone(),
                Profile::Prod,
                &TokenId("writer".into()),
                TokenId("approver".into()),
                given_at,
            )?;
        }
        book.consume(&plan, &diff, Profile::Prod, 2_000)?;

        assert!(
            book.has_active(&plan, &diff, Profile::Prod, 2_000).unwrap(),
            "one of the two can still be used"
        );
        assert_eq!(
            book.state_of(&plan, &diff, Profile::Prod, 2_000)?,
            ApprovalState::Consumed,
            "and the one an apply took is what is told"
        );
        Ok(())
    }

    #[test]
    fn a_lease_releases_only_the_row_it_was_taken_for_and_only_while_it_is_spent(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let book = ApprovalBook::new(dir.path());
        let writer = TokenId("writer".into());
        let approver = || TokenId("approver".into());
        let (first, its_diff) = (PlanId::from_bytes([1; 16]), DiffHash("d1".into()));
        let (second, other_diff) = (PlanId::from_bytes([2; 16]), DiffHash("d2".into()));
        book.submit(
            first.clone(),
            its_diff.clone(),
            Profile::Prod,
            &writer,
            approver(),
            0,
        )?;
        book.submit(
            second.clone(),
            other_diff.clone(),
            Profile::Prod,
            &writer,
            approver(),
            0,
        )?;
        let lease = book.consume(&first, &its_diff, Profile::Prod, 0)?;
        assert_eq!(lease.item_index, 0);

        let not_what_the_row_approves = [
            (second.clone(), other_diff.clone(), Profile::Prod),
            (second.clone(), its_diff.clone(), Profile::Prod),
            (first.clone(), other_diff.clone(), Profile::Prod),
            (first.clone(), its_diff.clone(), Profile::Test),
        ];
        for (plan_id, diff_hash, profile) in not_what_the_row_approves {
            let for_something_else = ConsumedApproval {
                item_index: 0,
                plan_id,
                diff_hash,
                profile,
                approved_by: Principal::Token(TokenId("approver".into())),
            };
            let said = format!("{for_something_else:?}");
            let refused = book.release_consumed(for_something_else);
            assert!(
                matches!(refused, Err(ApprovalError::NotFound)),
                "{said}: {refused:?}"
            );
            assert!(
                !book
                    .has_active(&first, &its_diff, Profile::Prod, 0)
                    .unwrap(),
                "{said}"
            );
            assert!(book.is_consumed_for_apply(&first, &its_diff, Profile::Prod));
        }

        let of_a_row_that_is_not_spent = ConsumedApproval {
            item_index: 1,
            plan_id: second.clone(),
            diff_hash: other_diff.clone(),
            profile: Profile::Prod,
            approved_by: Principal::Token(TokenId("approver".into())),
        };
        let refused = book.release_consumed(of_a_row_that_is_not_spent);
        assert!(
            matches!(refused, Err(ApprovalError::NotFound)),
            "{refused:?}"
        );
        assert!(book
            .has_active(&second, &other_diff, Profile::Prod, 0)
            .unwrap());

        book.release_consumed(lease)?;
        assert!(book
            .has_active(&first, &its_diff, Profile::Prod, 0)
            .unwrap());
        Ok(())
    }

    #[test]
    fn release_restores_only_the_leased_row_when_older_consumed_exists() {
        let dir = tempfile::tempdir().unwrap();
        let book = ApprovalBook::new(dir.path());
        let plan_id = PlanId::from_bytes([1; 16]);
        let diff = DiffHash("d".into());
        book.submit(
            plan_id.clone(),
            diff.clone(),
            Profile::Prod,
            &TokenId("writer".into()),
            TokenId("approver".into()),
            0,
        )
        .unwrap();
        // Spent approval left consumed (e.g. worker apply failed without rollback).
        book.consume(&plan_id, &diff, Profile::Prod, 0).unwrap();
        book.submit(
            plan_id.clone(),
            diff.clone(),
            Profile::Prod,
            &TokenId("writer".into()),
            TokenId("approver".into()),
            1,
        )
        .unwrap();
        let lease = book.consume(&plan_id, &diff, Profile::Prod, 1).unwrap();
        book.release_consumed(lease).unwrap();
        assert!(
            book.has_active(&plan_id, &diff, Profile::Prod, 1).unwrap(),
            "fresh approval must be active after enqueue rollback"
        );
        let lease_retry = book.consume(&plan_id, &diff, Profile::Prod, 2).unwrap();
        assert_eq!(
            lease_retry.item_index, 1,
            "rollback must not re-open the older spent approval row"
        );
    }

    #[test]
    fn double_consume_fails() {
        let dir = tempfile::tempdir().unwrap();
        let book = ApprovalBook::new(dir.path());
        let plan_id = PlanId::from_bytes([1; 16]);
        let diff = DiffHash("d".into());
        book.submit(
            plan_id.clone(),
            diff.clone(),
            Profile::Prod,
            &TokenId("w".into()),
            TokenId("a".into()),
            0,
        )
        .unwrap();
        book.consume(&plan_id, &diff, Profile::Prod, 0).unwrap();
        assert!(book.consume(&plan_id, &diff, Profile::Prod, 0).is_err());
    }

    #[test]
    fn clone_shares_process_wide_lock() {
        let dir = tempfile::tempdir().unwrap();
        let book = ApprovalBook::new(dir.path());
        let cloned = book.clone();
        assert_eq!(
            book.lock_arc_ptr(),
            cloned.lock_arc_ptr(),
            "worker/API clones must share one approval mutex"
        );
    }

    #[test]
    fn concurrent_submit_after_consume_keeps_first_row_consumed() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let dir = tempfile::tempdir().unwrap();
        let book = Arc::new(ApprovalBook::new(dir.path()));
        let plan_id = PlanId::from_bytes([1; 16]);
        let diff = DiffHash("d".into());
        book.submit(
            plan_id.clone(),
            diff.clone(),
            Profile::Prod,
            &TokenId("writer".into()),
            TokenId("approver".into()),
            0,
        )
        .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let plan_a = plan_id.clone();
        let diff_a = diff.clone();
        let book_consume = Arc::clone(&book);
        let b1 = Arc::clone(&barrier);
        let consume = thread::spawn(move || {
            b1.wait();
            book_consume
                .consume(&plan_a, &diff_a, Profile::Prod, 0)
                .expect("consume")
        });
        let book_submit = Arc::clone(&book);
        let b2 = Arc::clone(&barrier);
        let submit = thread::spawn(move || {
            b2.wait();
            book_submit
                .submit(
                    plan_id,
                    diff,
                    Profile::Prod,
                    &TokenId("writer".into()),
                    TokenId("approver".into()),
                    1,
                )
                .expect("submit")
        });
        consume.join().unwrap();
        submit.join().unwrap();
        let path = dir.path().join("approvals.json");
        let store: ApprovalStore = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(store.items[0].consumed, "first approval row stays consumed");
        assert!(
            !store.items[0].active(1, Profile::Prod),
            "submit must not resurrect the consumed row"
        );
        assert_eq!(store.items.len(), 2, "submit adds a new row");
    }

    #[test]
    fn same_approver_as_requester_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let book = ApprovalBook::new(dir.path());
        let err = book
            .submit(
                PlanId::from_bytes([1; 16]),
                DiffHash("d".into()),
                Profile::Sim,
                &TokenId("writer".into()),
                TokenId("writer".into()),
                0,
            )
            .unwrap_err();
        assert!(matches!(err, ApprovalError::SameApprover));
    }

    #[test]
    fn an_approval_given_on_the_web_is_by_the_web_admin_and_counts_under_the_gateway(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let book = ApprovalBook::new(dir.path());
        let gateway = TokenId("gateway".into());
        let web = crate::principal::WebAdmin {
            session: kxprov_api::SessionHash::of_session_id("s1"),
            grant: crate::grants::GrantId::for_a_test("0123456789abcdef"),
        };
        let plan = PlanId::from_bytes([1; 16]);
        let hash = DiffHash("ab".repeat(32));
        let given = book.submit_on_the_web(
            plan.clone(),
            hash.clone(),
            Profile::Prod,
            gateway.clone(),
            &web,
            1_000,
        )?;
        assert_eq!(given.approver_token, gateway);
        assert_eq!(
            given.web_approver,
            Some(kxprov_api::WebApprover {
                session: web.session.clone(),
                grant_id: "0123456789abcdef".into(),
            })
        );
        let lease = book.consume(&plan, &hash, Profile::Prod, 2_000)?;
        assert_eq!(
            lease.approved_by(),
            &crate::principal::Principal::WebAdmin(web.clone())
        );

        for nth in 1..APPROVAL_SUBMIT_LIMIT_HOUR {
            let other = kxprov_api::SessionHash::of_session_id(&format!("s{nth}x"));
            book.submit_on_the_web(
                PlanId::from_bytes([2; 16]),
                hash.clone(),
                Profile::Prod,
                gateway.clone(),
                &crate::principal::WebAdmin {
                    session: other,
                    grant: web.grant.clone(),
                },
                3_000,
            )?;
        }
        let over = book.submit_on_the_web(
            PlanId::from_bytes([3; 16]),
            hash,
            Profile::Prod,
            gateway,
            &crate::principal::WebAdmin {
                session: kxprov_api::SessionHash::of_session_id("a new name"),
                grant: web.grant.clone(),
            },
            4_000,
        );
        assert!(
            matches!(over, Err(ApprovalError::RateLimit { .. })),
            "every web session counts under the gateway: {over:?}"
        );
        Ok(())
    }
}
