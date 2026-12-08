//! What a job hands the queue to leave it.
//!
//! `apply_status` takes a plan with no job in the queue as one whose records are as
//! whole as they will be. That holds only while a job leaves the queue after its end
//! has been handed to its records. So a job leaves only by handing the queue an
//! [`EndRecorded`] ([`crate::queue::JobQueue::finish`]), and this module is the only
//! place one is made:
//!
//! - an apply's is made by what gives the end of an apply job to the apply audit, once
//!   it has ([`the_end_of_an_apply_job_recorded`]). By then the write log has the end
//!   of whatever that job began there. It is made whether or not the audit took the
//!   entry: a write to the audit that fails is logged and stops nothing;
//! - a job of any other kind has no end to record and is given one for the asking
//!   ([`EndRecorded::unless_an_apply`]), which an apply is not.

use crate::apply_audit::{ApplyAudit, ApplyJobEnded};
use crate::queue::{ApplyRequest, JobKind};
use crate::write_log::WriteLog;

/// That a job's end has been handed to its records.
///
/// For an apply it says this much and no more: the end of the job was given to the
/// apply audit, and if the audit did not take it, that was logged. A write to the
/// audit that fails stops nothing, so an apply whose entry was not written has one of
/// these all the same, and is told from the write log alone, as far as it got there.
///
/// Outside this module one cannot be made, copied, or had by default, and the one a
/// test of the queue makes is not there to be had:
///
/// ```compile_fail
/// let made = kxprovd::end_recorded::EndRecorded(());
/// ```
///
/// ```compile_fail
/// use kxprovd::end_recorded::EndRecorded;
/// fn copied(recorded: &EndRecorded) -> EndRecorded {
///     recorded.clone()
/// }
/// ```
///
/// ```compile_fail
/// let by_default = <kxprovd::end_recorded::EndRecorded as Default>::default();
/// ```
///
/// ```compile_fail
/// let as_in_a_test = kxprovd::end_recorded::EndRecorded::in_a_test();
/// ```
///
/// A job that is no apply is given one for the asking, by the same names:
///
/// ```
/// use kxprovd::end_recorded::{EndRecorded, Parted};
/// fn for_the_asking(kind: kxprovd::queue::JobKind) -> Option<EndRecorded> {
///     match EndRecorded::unless_an_apply(kind) {
///         Parted::NoApply(_, recorded) => Some(recorded),
///         Parted::AnApply(_) => None,
///     }
/// }
/// ```
#[must_use = "a job leaves the queue only by handing this to JobQueue::finish"]
#[derive(Debug)]
pub struct EndRecorded(());

/// A job, parted by whether it has an end to record.
#[derive(Debug)]
pub enum Parted {
    /// An apply, as its request. Its end has to be recorded, and the one way for it to
    /// leave the queue is [`the_end_of_an_apply_job_recorded`].
    AnApply(ApplyRequest),
    /// A job of any other kind. It has no end to record, and comes with what it leaves
    /// the queue with.
    NoApply(JobKind, EndRecorded),
}

impl EndRecorded {
    /// Parts `kind`. Only a job that is no apply is given something to leave the queue
    /// with here.
    pub fn unless_an_apply(kind: JobKind) -> Parted {
        match kind {
            JobKind::ApplyPlan(request) => Parted::AnApply(request),
            no_apply @ (JobKind::ReadFields { .. }
            | JobKind::PlanChange { .. }
            | JobKind::BackupNow { .. }
            | JobKind::Restore(_)) => Parted::NoApply(no_apply, Self(())),
        }
    }

    /// For a test of the queue itself, which has no records to write.
    #[cfg(test)]
    pub(crate) fn in_a_test() -> Self {
        Self(())
    }
}

/// Gives the end of an apply job to the apply audit, as
/// [`crate::discard::apply_audit_append_best_effort`] does, and gives what the job
/// then leaves the queue with.
pub fn the_end_of_an_apply_job_recorded(
    audit: &ApplyAudit,
    write_log: &WriteLog,
    entry: ApplyJobEnded,
) -> EndRecorded {
    crate::discard::apply_audit_append_best_effort(audit, write_log, entry);
    EndRecorded(())
}

#[cfg(test)]
mod tests {
    use super::{EndRecorded, Parted};
    use crate::queue::{ApplyRequest, JobKind};
    use kxprov_api::{DiffHash, FieldKindWire, PlanId, ReadFieldsParams, TokenId};

    #[test]
    fn an_apply_is_given_none_for_the_asking_and_a_job_of_another_kind_is() {
        let plan_id = PlanId::from_bytes([0xaa; 16]);
        let an_apply = JobKind::ApplyPlan(ApplyRequest {
            plan_id: plan_id.clone(),
            diff_hash: DiffHash("d".repeat(64)),
            token_id: TokenId("writer".into()),
            web: None,
            approval: None,
        });
        assert!(
            matches!(
                EndRecorded::unless_an_apply(an_apply),
                Parted::AnApply(request) if request.plan_id == plan_id
            ),
            "an apply gets its request back, and nothing to leave the queue with"
        );
        let a_read = JobKind::ReadFields {
            params: ReadFieldsParams {
                kind: FieldKindWire::CidName,
                first: 0,
                count: 1,
            },
        };
        assert!(matches!(
            EndRecorded::unless_an_apply(a_read),
            Parted::NoApply(JobKind::ReadFields { .. }, _)
        ));
    }
}
