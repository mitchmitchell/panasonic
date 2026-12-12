//! The codes of the daemon's refusals: every code `kxprovd` puts in an
//! [`crate::ApiErrorBody`], and the one a client makes where a refusal has no body.
//!
//! On the wire, and in every file, a code stays a string: [`crate::ApiErrorBody::code`]
//! is a `String`, so a code from a newer daemon reads, and is answered as one the reader
//! does not know. [`ApiErrorCode::from_code`] gives `None` for it. Where a code is made
//! and where it is read, it is this enum, so that a code the daemon may send and the
//! gateway does not map fails to compile rather than reaching a caller as an unexpected
//! reply.
//!
//! The enum is not `#[non_exhaustive]`: the gateway matches on it with no `_` arm, and
//! a new code is meant to stop that match from compiling until it is mapped.

use crate::SmdrApiError;

/// Who a code is answered to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    /// The gateway may be answered with it, and maps it to an error of its own.
    Gateway,
    /// Only the admin CLI's requests are answered with it; the gateway sends none of
    /// them, and takes it for a reply it does not know.
    Admin,
    /// The daemon never sends it: a client makes it ([`ApiErrorCode::Unknown`]).
    Client,
}

/// One table declares each code once: its variant, its spelling on the wire and who it
/// is answered to. The enum, [`ApiErrorCode::as_str`], [`ApiErrorCode::from_code`],
/// [`ApiErrorCode::ALL`] and [`ApiErrorCode::audience`] are all made from it, so that
/// none of them can leave a code out.
macro_rules! api_error_codes {
    ($( $(#[$doc:meta])* $variant:ident = $spelling:literal, $audience:ident; )*) => {
        /// The code of a refusal of the daemon's: see the module's doc.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ApiErrorCode {
            $( $(#[$doc])* $variant, )*
            /// A refusal of a call-log request, by [`SmdrApiError`]'s own code. Its
            /// spellings are that type's: see [`SmdrApiError::code`]. The wire body
            /// carries the code alone, so the fields of the variant read back are
            /// [`SmdrApiError::from_code`]'s.
            CallLog(SmdrApiError),
        }

        impl ApiErrorCode {
            /// Every code of the table, each once. The call log's codes are
            /// [`SmdrApiError`]'s and are not listed.
            pub const ALL: &'static [ApiErrorCode] = &[ $( ApiErrorCode::$variant, )* ];

            /// The code as it is spelled on the wire.
            pub fn as_str(self) -> &'static str {
                match self {
                    $( ApiErrorCode::$variant => $spelling, )*
                    ApiErrorCode::CallLog(e) => e.code(),
                }
            }

            /// The code spelled `code`, or `None` for a spelling this build does not
            /// know, as a code from a newer daemon may be. A call-log code is tried
            /// first; [`SmdrApiError::from_code`] owns no spelling of the table's.
            ///
            /// One call-log code shares a spelling with the table:
            /// [`SmdrApiError::ScopeDenied`] is spelled `forbidden`, and reads back as
            /// [`ApiErrorCode::Forbidden`], which the gateway answers as it did before
            /// there was an enum. Every other code reads back by its spelling. A
            /// call-log code reads back with [`SmdrApiError::from_code`]'s own field
            /// values, and the wire carries the spelling alone: a `CorruptRow`'s id, or
            /// a limit the peer's build has, is not carried.
            pub fn from_code(code: &str) -> Option<Self> {
                if let Some(e) = SmdrApiError::from_code(code) {
                    return Some(ApiErrorCode::CallLog(e));
                }
                match code {
                    $( $spelling => Some(ApiErrorCode::$variant), )*
                    _ => None,
                }
            }

            /// Whether the gateway may be answered with the code, and so maps it to an
            /// error of its own: [`Audience::Gateway`].
            pub fn to_the_gateway(self) -> bool {
                self.audience() == Audience::Gateway
            }

            /// Who the code is answered to.
            pub fn audience(self) -> Audience {
                match self {
                    $( ApiErrorCode::$variant => Audience::$audience, )*
                    ApiErrorCode::CallLog(_) => Audience::Gateway,
                }
            }
        }
    };
}

api_error_codes! {
    /// The token may not make the request.
    Forbidden = "forbidden", Gateway;
    /// The request carried no token where one is needed.
    TokenRequired = "token_required", Gateway;
    /// The token is not one the daemon holds.
    Unauthorized = "unauthorized", Gateway;
    /// The token could not be checked: a job refused for its token when it ran.
    Token = "token", Gateway;
    /// The token was revoked.
    TokenRevoked = "token_revoked", Gateway;
    /// The request was not well formed.
    BadRequest = "bad_request", Gateway;
    /// A read or a plan of a record the table has not.
    Range = "range", Gateway;
    /// A write the table does not allow.
    NotAllowed = "not_allowed", Gateway;
    /// A field the phone system did not answer as expected.
    Field = "field", Gateway;
    /// The line to the phone system did not open. Nothing was read or written.
    Transport = "transport", Gateway;
    /// The phone system did not answer as expected. Nothing was written.
    Protocol = "protocol", Gateway;
    /// A backup could not be taken or stood behind a write.
    Backup = "backup", Gateway;
    /// A file of the daemon's could not be read or written.
    Io = "io", Gateway;
    /// A plan of a change whose value the field cannot take. No plan was made.
    BadValue = "bad_value", Gateway;
    /// A `backup_now` whose note is not a label. No backup was taken, and none queued.
    BadNote = "bad_note", Gateway;
    /// The daemon's queue holds as many jobs as it takes, from the caller's token or
    /// in all.
    QueueFull = "rate_limit", Gateway;
    /// The daemon is shutting down.
    ShuttingDown = "queue", Gateway;
    /// Something of the daemon's own failed: a file it keeps could not be read or
    /// written, or a task of it ended. The message is fixed and says nothing of the
    /// fault, which the daemon logs. Nothing about the request was wrong.
    Internal = "internal", Gateway;
    /// A request names a plan by something that is not a plan id, or, for an
    /// approval, by something that is neither a plan id nor a prefix of one.
    InvalidPlanId = "invalid_plan_id", Gateway;
    /// A request names a plan the daemon does not hold. A plan that is held and could
    /// not be read is another code, so a caller tells the two apart by the code and
    /// never by the words of the message.
    PlanNotFound = "plan_not_found", Gateway;
    /// A request names a plan by a prefix that more than one plan held has.
    AmbiguousPlanPrefix = "ambiguous_prefix", Gateway;
    /// A request on a plan whose time has run out. Plan again.
    PlanExpired = "plan_expired", Gateway;
    /// An apply, or a step-up for one, on a plan that was applied already.
    PlanAlreadyApplied = "plan_already_applied", Gateway;
    /// An apply of a plan another token made. A plan is applied only under the token
    /// that made it.
    PlanOfAnotherToken = "plan_of_another_token", Gateway;
    /// A plan hash that is not the hash of the plan the daemon holds under that id.
    /// Plan again.
    PlanHashMismatch = "plan_hash_mismatch", Gateway;
    /// A plan of another profile than the one asked for, or than the daemon's.
    PlanProfileMismatch = "plan_profile_mismatch", Gateway;
    /// An apply refused because the records the plan was made against have changed on
    /// the phone system since. Nothing was written. Plan again.
    LiveBaseChanged = "live_base_changed", Gateway;
    /// A write refused because the daemon is LOCKED. Nothing was written. A root admin
    /// unlocks it.
    Locked = "locked", Gateway;
    /// A write refused because the move from testing to production did not verify, and
    /// writes are blocked until it does. Nothing was written.
    TransitionBlocked = "transition_blocked", Gateway;
    /// A write refused because live writes are not approved for this daemon. Nothing
    /// was written.
    LiveWritesOff = "live_writes_off", Gateway;
    /// An apply that needs an approval, where the book holds none for the plan, its
    /// hash and its profile.
    ApprovalNotFound = "approval_not_found", Gateway;
    /// An apply whose approval was used by another apply already.
    ApprovalConsumed = "approval_consumed", Gateway;
    /// An apply whose approval's time has run out.
    ApprovalExpired = "approval_expired", Gateway;
    /// An approval, or an apply on one, for another profile than the plan's.
    ApprovalProfileMismatch = "approval_profile_mismatch", Gateway;
    /// An approval by the token that made the plan. The one who approves a plan is
    /// never the one who made it.
    ApproverMustDiffer = "approver_must_differ", Gateway;
    /// An approval refused because its approver has submitted as many approvals as
    /// the approval book takes in an hour or in a day. No approval was recorded. It is
    /// not the code of a step-up's wrong passwords, which is [`Self::RateLimited`].
    ApprovalRateLimited = "approval_rate_limited", Gateway;
    /// An `apply_status` that got no answer because apply jobs of the plan kept
    /// coming, beginning or ending while the plan's records were read. Nothing is wrong
    /// with the records, and the same request may be sent again.
    ApplyStatusBusy = "apply_status_busy", Gateway;
    /// A step-up refused for now because of the wrong passwords before it. The error
    /// says how long to wait, in `retry_after_secs`, and nothing of which limit made it.
    /// No password was checked.
    RateLimited = "rate_limited", Gateway;
    /// A step-up whose password is not the web login's.
    WrongPassword = "wrong_password", Gateway;
    /// A request whose grant is not one the daemon holds for exactly that act: one it
    /// never gave, one that was used or whose time is over, or one given for another
    /// act, plan or session.
    GrantInvalid = "grant_invalid", Gateway;
    /// A step-up, or a request that carries a grant, at a daemon where web apply is
    /// off. `status` says why, under `web_apply`. No password was checked and none was
    /// counted as wrong.
    StepUpUnavailable = "step_up_unavailable", Gateway;
    /// A step-up that came while the daemon was checking as many passwords as it holds
    /// at once. No password was checked and none was counted as wrong; the same request
    /// may be sent again. It is also the admin CLI's code of a mode change refused while
    /// a job runs.
    Busy = "busy", Gateway;
    /// A web approval whose typed digits are not the first 8 of the plan's hash. The
    /// grant is not spent, and may be used again with the right digits.
    TypedPrefix = "typed_prefix", Gateway;
    /// A mode change the daemon would not make.
    Mode = "mode", Admin;
    /// A move to production refused for a reason other than its two below.
    Transition = "transition", Admin;
    /// A move to production whose digest does not match the backup's.
    TransitionMismatch = "transition_mismatch", Admin;
    /// A move to production with no backup to check against.
    TransitionNoBackup = "transition_no_backup", Admin;
    /// Never sent by the daemon: a client makes it where a refusal came with no body.
    Unknown = "unknown", Client;
}

impl std::fmt::Display for ApiErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::{ApiErrorCode, Audience};
    use crate::SmdrApiError;

    #[test]
    fn every_code_reads_back_from_its_spelling() {
        for code in ApiErrorCode::ALL {
            assert_eq!(
                ApiErrorCode::from_code(code.as_str()),
                Some(*code),
                "{code:?}"
            );
        }
    }

    #[test]
    fn no_two_codes_share_a_spelling_and_none_is_the_call_log_s() {
        let mut seen = std::collections::BTreeSet::new();
        for code in ApiErrorCode::ALL {
            assert!(seen.insert(code.as_str()), "{code:?} twice");
            assert!(
                SmdrApiError::from_code(code.as_str()).is_none(),
                "{code:?} is read as the call log's"
            );
        }
    }

    /// Every call-log code reads back by its spelling as the call log's, but its scope
    /// refusal, which is spelled as the table's `forbidden` and reads back as that. The
    /// fields of a call-log code are not carried: a `CorruptRow` of id 7 reads back as
    /// `SmdrApiError::from_code` makes it, so the two are compared by their spelling.
    #[test]
    fn a_call_log_code_reads_back_by_its_spelling_and_its_forbidden_as_the_table_s() {
        let every = [
            SmdrApiError::ScopeDenied,
            SmdrApiError::RangeTooLarge { max_days: 1 },
            SmdrApiError::BadRange,
            SmdrApiError::BadLimit { max: 1 },
            SmdrApiError::BadCursor,
            SmdrApiError::StoreUnavailable,
            SmdrApiError::StoreFailed,
            SmdrApiError::Disabled,
            SmdrApiError::CorruptRow { id: 7 },
        ];
        for e in every {
            let read = ApiErrorCode::from_code(ApiErrorCode::CallLog(e).as_str());
            assert_eq!(read.map(ApiErrorCode::as_str), Some(e.code()), "{e:?}");
            let is_the_call_log_s = matches!(read, Some(ApiErrorCode::CallLog(_)));
            match e {
                SmdrApiError::ScopeDenied => {
                    assert_eq!(read, Some(ApiErrorCode::Forbidden));
                }
                SmdrApiError::RangeTooLarge { .. }
                | SmdrApiError::BadRange
                | SmdrApiError::BadLimit { .. }
                | SmdrApiError::BadCursor
                | SmdrApiError::StoreUnavailable
                | SmdrApiError::StoreFailed
                | SmdrApiError::Disabled
                | SmdrApiError::CorruptRow { .. } => assert!(is_the_call_log_s, "{e:?}"),
            }
            assert_eq!(
                ApiErrorCode::CallLog(e).audience(),
                Audience::Gateway,
                "{e:?}"
            );
        }
    }

    #[test]
    fn a_spelling_no_code_has_is_none() {
        for unknown in ["", "locked_out", "gate", "Internal", "internal "] {
            assert_eq!(ApiErrorCode::from_code(unknown), None, "{unknown:?}");
        }
    }

    /// The spelling of every code, pinned: a rename fails here, and is a change of the
    /// wire.
    #[test]
    fn every_code_is_spelled_as_it_was() {
        let spelled: Vec<(ApiErrorCode, &str)> = ApiErrorCode::ALL
            .iter()
            .map(|code| (*code, code.as_str()))
            .collect();
        assert_eq!(
            spelled.iter().map(|(_, s)| *s).collect::<Vec<_>>(),
            [
                "forbidden",
                "token_required",
                "unauthorized",
                "token",
                "token_revoked",
                "bad_request",
                "range",
                "not_allowed",
                "field",
                "transport",
                "protocol",
                "backup",
                "io",
                "bad_value",
                "bad_note",
                "rate_limit",
                "queue",
                "internal",
                "invalid_plan_id",
                "plan_not_found",
                "ambiguous_prefix",
                "plan_expired",
                "plan_already_applied",
                "plan_of_another_token",
                "plan_hash_mismatch",
                "plan_profile_mismatch",
                "live_base_changed",
                "locked",
                "transition_blocked",
                "live_writes_off",
                "approval_not_found",
                "approval_consumed",
                "approval_expired",
                "approval_profile_mismatch",
                "approver_must_differ",
                "approval_rate_limited",
                "apply_status_busy",
                "rate_limited",
                "wrong_password",
                "grant_invalid",
                "step_up_unavailable",
                "busy",
                "typed_prefix",
                "mode",
                "transition",
                "transition_mismatch",
                "transition_no_backup",
                "unknown",
            ]
        );
    }

    #[test]
    fn only_the_mode_change_s_codes_are_the_admin_s_and_only_unknown_is_a_client_s() {
        let of = |audience| {
            ApiErrorCode::ALL
                .iter()
                .filter(|code| code.audience() == audience)
                .map(|code| code.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            of(Audience::Admin),
            [
                "mode",
                "transition",
                "transition_mismatch",
                "transition_no_backup"
            ]
        );
        assert_eq!(of(Audience::Client), ["unknown"]);
    }
}
