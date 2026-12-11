use kxprov_api::ApplyApprovalRequiredResult;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BackendError {
    #[error("forbidden: insufficient scope")]
    ForbiddenScope,
    #[error("forbidden: admin web session required")]
    ForbiddenAdmin,
    #[error("unauthorized")]
    Unauthorized,
    #[error("approval required")]
    ApprovalRequired(ApplyApprovalRequiredResult),
    #[error("approval invalid or expired")]
    InvalidApproval,
    #[error("approver must differ from plan requester")]
    ApproverMustDiffer,
    /// The approver has submitted as many approvals as the approval book takes in an
    /// hour or a day. It says how long until the book takes another, where it said.
    #[error("approval submit rate limit exceeded")]
    ApprovalRateLimited { retry_after_secs: Option<u64> },
    #[error("invalid scope combination")]
    InvalidScopeSet,
    #[error("ambiguous plan id prefix")]
    AmbiguousPlanPrefix,
    #[error("plan not found")]
    PlanNotFound,
    #[error("plan or approval window expired")]
    PlanExpired,
    /// The daemon could not tell the plan's apply status because apply jobs of the plan
    /// kept changing while it read (`apply_status_busy`). Nothing is wrong with the
    /// request, and the same one may be sent again.
    #[error("the plan's apply changed while its status was read; ask again")]
    ApplyStatusBusy,
    #[error("live writes not approved")]
    LiveWritesBlocked,
    #[error("table {table} record {record} not returned by the phone system")]
    RecordNotFound { table: u8, record: u16 },
    #[error("job not found")]
    JobNotFound,
    #[error("invalid request: {0}")]
    BadRequest(&'static str),
    /// The daemon answered in a way the gateway does not know: a refusal whose code it
    /// does not map, a result of another request's kind, or a reply it could not read.
    /// It was `BadRequest("daemon")`, and it says what it said then, word for word, so
    /// that what a caller is told does not change with its name.
    #[error("invalid request: daemon")]
    UnexpectedReply,
    #[error(
        "the note is not a label, and no backup was taken: \
         a note is at most 30 bytes of printable ASCII"
    )]
    BadNote,
    #[error("phone system port unavailable")]
    PbxTransport,
    #[error("phone system did not complete the exchange")]
    PbxProtocol,
    #[error("call log: {0}")]
    CallLog(kxprov_api::SmdrApiError),
    /// The daemon will not check a web password for now: too many were wrong. It says
    /// how long to wait, where it said, and never which limit it was.
    #[error("too many wrong passwords: wait before trying again")]
    StepUpRateLimited { retry_after_secs: Option<u64> },
    /// The password given for a step-up is not the web login password.
    #[error("that is not the web login password")]
    WrongPassword,
    /// The grant a request carried did not let it through. Why is in the daemon's
    /// audit, and not here.
    #[error("the grant is not good for this request: step up again")]
    GrantInvalid,
    /// Web apply is off at the daemon: it names no gateway token or has no web login
    /// hash to check against.
    #[error("web apply is off at the daemon")]
    StepUpUnavailable,
    /// The daemon is checking as many web passwords as it will at once, or holds as many
    /// grants as it will. The same request may be sent again.
    #[error("the daemon is busy checking passwords; ask again")]
    StepUpBusy,
    /// The digits typed to approve a plan on the web are not the first 8 of its hash.
    /// The grant was not spent.
    #[error("the typed digits are not the first 8 of the plan's hash")]
    TypedPrefixWrong,
    /// The daemon is LOCKED, and writes nothing until a root admin unlocks it.
    #[error("the daemon is LOCKED: nothing was written")]
    Locked,
    /// Writes are blocked because the move from testing to production did not verify.
    #[error("writes are blocked until the move to production verifies: nothing was written")]
    TransitionBlocked,
    /// The plan was applied already.
    #[error("the plan was applied already")]
    PlanAlreadyApplied,
    /// The plan was made under another token, and only that token applies it.
    #[error("the plan was made under another token")]
    PlanOfAnotherToken,
    /// The plan's hash is not the hash of the plan held under its id. Plan again.
    #[error("the plan's hash does not match the plan held: plan again")]
    PlanHashMismatch,
    /// The plan is of another profile than the one asked for, or the daemon's.
    #[error("the plan is of another profile")]
    PlanProfileMismatch,
    /// The records the plan was made against have changed since. Plan again.
    #[error("the phone system's records changed since the plan was made: plan again")]
    LiveBaseChanged,
    /// The plan needs an approval, and the book holds none for it.
    #[error("no approval of this plan is held")]
    ApprovalNotFound,
    /// The plan's approval was used by another apply already.
    #[error("the plan's approval was used already")]
    ApprovalConsumed,
    /// The plan's approval's time has run out.
    #[error("the plan's approval has expired")]
    ApprovalExpired,
    /// The approval is for another profile than the plan's.
    #[error("the approval is for another profile")]
    ApprovalProfileMismatch,
    /// The daemon's queue holds as many jobs as it takes.
    #[error("the daemon has as many jobs as it takes: try again later")]
    QueueFull,
    /// Something of the daemon's own failed. Nothing about the request was wrong, and
    /// what failed is in the daemon's log.
    #[error("the daemon failed to answer: nothing about the request was wrong")]
    Internal,
}

/// How long a caller is told to wait before it sends again a request that
/// [`BackendError::ask_again_after`] says to ask again. It is whole seconds: the web
/// app's `Retry-After` and the MCP error's `retry_after_secs` are told in whole
/// seconds, and a part of a second would be dropped from them.
pub const ASK_AGAIN_AFTER: std::time::Duration = std::time::Duration::from_secs(1);

impl BackendError {
    /// How long to wait before the same request is sent again, where the daemon refused
    /// it only for something that passes in a moment: what it read was changing as it
    /// read ([`BackendError::ApplyStatusBusy`]), or it was checking as many passwords as
    /// it will at once ([`BackendError::StepUpBusy`]).
    ///
    /// `None` for every other error. That says nothing of whether one of them would
    /// pass in time (a rate limit does, and a serial port that is in use may): each is
    /// answered by its own handler, as before. Every variant is named here, so that a
    /// new one has to be placed. This is the one place that says which errors are
    /// answered as "ask again".
    pub fn ask_again_after(&self) -> Option<std::time::Duration> {
        match self {
            BackendError::ApplyStatusBusy | BackendError::StepUpBusy => Some(ASK_AGAIN_AFTER),
            BackendError::ForbiddenScope
            | BackendError::ForbiddenAdmin
            | BackendError::Unauthorized
            | BackendError::ApprovalRequired(_)
            | BackendError::InvalidApproval
            | BackendError::ApproverMustDiffer
            | BackendError::ApprovalRateLimited { .. }
            | BackendError::InvalidScopeSet
            | BackendError::AmbiguousPlanPrefix
            | BackendError::PlanNotFound
            | BackendError::PlanExpired
            | BackendError::LiveWritesBlocked
            | BackendError::RecordNotFound { .. }
            | BackendError::JobNotFound
            | BackendError::BadRequest(_)
            | BackendError::UnexpectedReply
            | BackendError::BadNote
            | BackendError::PbxTransport
            | BackendError::PbxProtocol
            | BackendError::CallLog(_)
            | BackendError::StepUpRateLimited { .. }
            | BackendError::WrongPassword
            | BackendError::GrantInvalid
            | BackendError::StepUpUnavailable
            | BackendError::TypedPrefixWrong
            | BackendError::Locked
            | BackendError::TransitionBlocked
            | BackendError::PlanAlreadyApplied
            | BackendError::PlanOfAnotherToken
            | BackendError::PlanHashMismatch
            | BackendError::PlanProfileMismatch
            | BackendError::LiveBaseChanged
            | BackendError::ApprovalNotFound
            | BackendError::ApprovalConsumed
            | BackendError::ApprovalExpired
            | BackendError::ApprovalProfileMismatch
            | BackendError::QueueFull
            | BackendError::Internal => None,
        }
    }
}

impl BackendError {
    /// The wait a rate limit told, in whole seconds, where it told one: the step-up's
    /// limit of wrong passwords and the approval book's limit. Such a refusal passes in
    /// that time, so a caller may send the same request again after it. `None` for every
    /// other error, and for a limit that told no wait. Every variant is named, so that a
    /// new one has to be placed.
    pub fn told_wait_secs(&self) -> Option<u64> {
        match self {
            BackendError::StepUpRateLimited { retry_after_secs }
            | BackendError::ApprovalRateLimited { retry_after_secs } => *retry_after_secs,
            BackendError::ForbiddenScope
            | BackendError::ForbiddenAdmin
            | BackendError::Unauthorized
            | BackendError::ApprovalRequired(_)
            | BackendError::InvalidApproval
            | BackendError::ApproverMustDiffer
            | BackendError::InvalidScopeSet
            | BackendError::AmbiguousPlanPrefix
            | BackendError::PlanNotFound
            | BackendError::PlanExpired
            | BackendError::ApplyStatusBusy
            | BackendError::LiveWritesBlocked
            | BackendError::RecordNotFound { .. }
            | BackendError::JobNotFound
            | BackendError::BadRequest(_)
            | BackendError::UnexpectedReply
            | BackendError::BadNote
            | BackendError::PbxTransport
            | BackendError::PbxProtocol
            | BackendError::CallLog(_)
            | BackendError::WrongPassword
            | BackendError::GrantInvalid
            | BackendError::StepUpUnavailable
            | BackendError::StepUpBusy
            | BackendError::TypedPrefixWrong
            | BackendError::Locked
            | BackendError::TransitionBlocked
            | BackendError::PlanAlreadyApplied
            | BackendError::PlanOfAnotherToken
            | BackendError::PlanHashMismatch
            | BackendError::PlanProfileMismatch
            | BackendError::LiveBaseChanged
            | BackendError::ApprovalNotFound
            | BackendError::ApprovalConsumed
            | BackendError::ApprovalExpired
            | BackendError::ApprovalProfileMismatch
            | BackendError::QueueFull
            | BackendError::Internal => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BackendError, ASK_AGAIN_AFTER};

    #[test]
    fn only_a_rate_limit_tells_a_wait_of_its_own_and_only_the_wait_it_was_told() {
        for (limit, told) in [
            (
                BackendError::ApprovalRateLimited {
                    retry_after_secs: Some(1_234),
                },
                Some(1_234),
            ),
            (
                BackendError::StepUpRateLimited {
                    retry_after_secs: Some(60),
                },
                Some(60),
            ),
            (
                BackendError::ApprovalRateLimited {
                    retry_after_secs: None,
                },
                None,
            ),
        ] {
            assert_eq!(limit.told_wait_secs(), told, "{limit:?}");
        }
        for none in [
            BackendError::ApplyStatusBusy,
            BackendError::StepUpBusy,
            BackendError::InvalidApproval,
            BackendError::UnexpectedReply,
        ] {
            assert_eq!(none.told_wait_secs(), None, "{none:?}");
        }
    }

    /// A reply the gateway did not know is told in the words it was told in as
    /// `BadRequest("daemon")`: the MCP error's message is this text.
    #[test]
    fn an_unexpected_reply_says_what_a_bad_request_of_the_daemon_said() {
        assert_eq!(
            BackendError::UnexpectedReply.to_string(),
            BackendError::BadRequest("daemon").to_string()
        );
        assert_eq!(
            BackendError::UnexpectedReply.to_string(),
            "invalid request: daemon"
        );
    }

    #[test]
    fn only_a_refusal_that_passes_in_a_moment_is_one_to_ask_again() {
        assert_eq!(
            BackendError::ApplyStatusBusy.ask_again_after(),
            Some(ASK_AGAIN_AFTER)
        );
        assert_eq!(
            BackendError::StepUpBusy.ask_again_after(),
            Some(ASK_AGAIN_AFTER)
        );
        assert_eq!(
            ASK_AGAIN_AFTER,
            std::time::Duration::from_secs(1),
            "whole seconds, since that is how the wait is told"
        );
        for stays in [
            BackendError::PlanNotFound,
            BackendError::UnexpectedReply,
            BackendError::ForbiddenScope,
            BackendError::PlanExpired,
            BackendError::ApprovalRateLimited {
                retry_after_secs: Some(60),
            },
            BackendError::PbxTransport,
            BackendError::TypedPrefixWrong,
            BackendError::StepUpRateLimited {
                retry_after_secs: Some(60),
            },
        ] {
            assert_eq!(stays.ask_again_after(), None, "{stays:?}");
        }
        assert_eq!(
            BackendError::ApplyStatusBusy.to_string(),
            "the plan's apply changed while its status was read; ask again"
        );
    }
}
