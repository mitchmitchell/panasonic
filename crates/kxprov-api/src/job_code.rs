//! The codes a job ends with: [`JobErrorCode`], and [`PlanRefused`] for a plan the store
//! would not make.
//!
//! A job makes its code as a [`JobErrorCode`]. It is kept as a string only where it is
//! written to a record on disk (the apply audit, the write log) or sent on the wire
//! ([`crate::ApplyJobStatus::code`]), and it is read back by
//! [`crate::ApplyJobStatus::code_kind`] alone. A spelling this build does not know is
//! kept as it came.
//!
//! A spelling is declared once. The six codes only a job has carry theirs here; every
//! other code is spelled, and answered to a caller, as the [`ApiErrorCode`] of the same
//! name, so the two tables cannot drift. A caller that is answered by a job (a read, a
//! plan, a backup, a restore) gets a code only a job has as `internal`, with the reason
//! in the message; an apply's status carries the job's own spelling. Neither enum is `#[non_exhaustive]`: a new code
//! is meant to stop every match on it from compiling until it is placed.

use crate::ApiErrorCode;

/// One table declares each code a plan the store refuses is answered with, by the name
/// of its [`ApiErrorCode`].
macro_rules! plan_refused_codes {
    ($( $(#[$doc:meta])* $variant:ident; )*) => {
        /// Why the store would not make a plan: the job of a plan ends with
        /// [`JobErrorCode::Plan`] of it. Nothing records it; it answers the plan's
        /// caller, by the [`ApiErrorCode`] of its name.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum PlanRefused {
            $( $(#[$doc])* $variant, )*
        }

        impl PlanRefused {
            /// Every code, each once.
            pub const ALL: &'static [PlanRefused] = &[ $( PlanRefused::$variant, )* ];

            /// The code a caller is answered with.
            pub fn to_api(self) -> ApiErrorCode {
                match self {
                    $( PlanRefused::$variant => ApiErrorCode::$variant, )*
                }
            }
        }
    };
}

plan_refused_codes! {
    /// The plan id is not one.
    InvalidPlanId;
    /// No plan is held under the id.
    PlanNotFound;
    /// More than one plan held has the prefix.
    AmbiguousPlanPrefix;
    /// The plan's time has run out.
    PlanExpired;
    /// The plan was applied already.
    PlanAlreadyApplied;
    /// Another token made the plan.
    PlanOfAnotherToken;
    /// The hash is not the plan's.
    PlanHashMismatch;
    /// The plan is of another profile.
    PlanProfileMismatch;
}

impl PlanRefused {
    /// The code as it is spelled on the wire: its [`ApiErrorCode`]'s.
    pub fn as_str(self) -> &'static str {
        self.to_api().as_str()
    }
}

/// One table declares each code a job ends with: the job's own, each with its
/// spelling, and the codes it shares with the API, each by the name of its
/// [`ApiErrorCode`] and with no spelling of its own.
macro_rules! job_error_codes {
    (
        own { $( $(#[$own_doc:meta])* $own:ident = $spelling:literal; )* }
        shared { $( $(#[$shared_doc:meta])* $shared:ident; )* }
    ) => {
        /// The code a job ends with. See the module's doc.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum JobErrorCode {
            $( $(#[$own_doc])* $own, )*
            $( $(#[$shared_doc])* $shared, )*
            /// A plan the store would not make. Only a plan's job ends with it, and
            /// nothing records it.
            Plan(PlanRefused),
        }

        impl JobErrorCode {
            /// Every code but [`JobErrorCode::Plan`]'s, each once; those are
            /// [`PlanRefused::ALL`].
            pub const ALL: &'static [JobErrorCode] = &[
                $( JobErrorCode::$own, )*
                $( JobErrorCode::$shared, )*
            ];

            /// The code as it is spelled on disk and on the wire.
            pub fn as_str(self) -> &'static str {
                match self {
                    $( JobErrorCode::$own => $spelling, )*
                    $( JobErrorCode::$shared => ApiErrorCode::$shared.as_str(), )*
                    JobErrorCode::Plan(refused) => refused.as_str(),
                }
            }

            /// The code the job's caller is answered with, where a job answers one: a
            /// read, a plan, a backup, a restore. A code only a job has is answered
            /// [`ApiErrorCode::Internal`], with the job's reason in the message; an
            /// apply's status carries it by its own spelling.
            pub fn to_api(self) -> ApiErrorCode {
                match self {
                    $( JobErrorCode::$own => ApiErrorCode::Internal, )*
                    $( JobErrorCode::$shared => ApiErrorCode::$shared, )*
                    JobErrorCode::Plan(refused) => refused.to_api(),
                }
            }

            /// Whether only a job has the code: it has its own spelling, and no
            /// [`ApiErrorCode`] of its name.
            pub fn is_the_job_s_own(self) -> bool {
                match self {
                    $( JobErrorCode::$own => true, )*
                    $( JobErrorCode::$shared => false, )*
                    JobErrorCode::Plan(_) => false,
                }
            }
        }
    };
}

job_error_codes! {
    own {
        /// A gate was shut when the job ran. Since #197 that is a restore refused because
        /// writes are blocked until the move to production is verified. It is on disk,
        /// so it keeps its spelling.
        Gate = "gate";
        /// The write log could not be written, so nothing was sent.
        WriteLog = "write_log";
        /// The apply failed.
        Apply = "apply";
        /// The journal could not be written.
        Journal = "journal";
        /// The restore failed.
        Restore = "restore";
        /// The apply's approval was not taken before the job ran.
        Approval = "approval";
    }
    shared {
        /// The daemon is LOCKED.
        Locked;
        /// Writes are blocked until the move to production verifies.
        TransitionBlocked;
        /// The line to the phone system did not open.
        Transport;
        /// The phone system did not answer as expected.
        Protocol;
        /// A field the phone system did not answer as expected.
        Field;
        /// A write the table does not allow.
        NotAllowed;
        /// A record the table has not.
        Range;
        /// A value the field cannot take.
        BadValue;
        /// No backup could be taken, or stood behind a write.
        Backup;
        /// A file of the daemon's could not be read or written.
        Io;
        /// The token could not be checked.
        Token;
        /// The token was revoked.
        TokenRevoked;
        /// Something of the daemon's own failed.
        Internal;
    }
}

impl JobErrorCode {
    /// The code spelled `code`, or `None` for a spelling this build does not know.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|known| known.as_str() == code)
            .or_else(|| {
                PlanRefused::ALL
                    .iter()
                    .copied()
                    .find(|refused| refused.as_str() == code)
                    .map(Self::Plan)
            })
    }

    /// Every code, [`JobErrorCode::Plan`]'s included.
    pub fn every() -> impl Iterator<Item = JobErrorCode> {
        Self::ALL
            .iter()
            .copied()
            .chain(PlanRefused::ALL.iter().copied().map(Self::Plan))
    }
}

impl std::fmt::Display for JobErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::{JobErrorCode, PlanRefused};
    use crate::ApiErrorCode;

    #[test]
    fn every_code_reads_back_from_its_spelling_and_none_shares_one() {
        let mut seen = std::collections::BTreeSet::new();
        for code in JobErrorCode::every() {
            assert!(seen.insert(code.as_str()), "{code:?} twice");
            assert_eq!(
                JobErrorCode::from_code(code.as_str()),
                Some(code),
                "{code:?}"
            );
        }
        for unknown in [
            "",
            "live_writes_off",
            "Gate",
            "gate ",
            "unknown",
            "forbidden",
        ] {
            assert_eq!(JobErrorCode::from_code(unknown), None, "{unknown:?}");
        }
    }

    /// Both ways: a code only a job has is answered `internal` (with its reason in the
    /// message) and is not spelled so; every other code is answered by the API's code
    /// of its own spelling.
    #[test]
    fn a_code_is_answered_internal_exactly_where_only_a_job_has_it() {
        for code in JobErrorCode::every() {
            if code.is_the_job_s_own() {
                assert_eq!(code.to_api(), ApiErrorCode::Internal, "{code:?}");
                assert_ne!(code.as_str(), ApiErrorCode::Internal.as_str(), "{code:?}");
                assert_eq!(ApiErrorCode::from_code(code.as_str()), None, "{code:?}");
            } else {
                assert_eq!(code.to_api().as_str(), code.as_str(), "{code:?}");
            }
        }
        for refused in PlanRefused::ALL {
            assert_eq!(refused.to_api().as_str(), refused.as_str(), "{refused:?}");
        }
    }

    /// The spelling of every code, pinned: a rename fails here, and is a change of
    /// what is on disk and on the wire.
    #[test]
    fn every_code_is_spelled_as_it_was() {
        assert_eq!(
            JobErrorCode::every()
                .map(JobErrorCode::as_str)
                .collect::<Vec<_>>(),
            [
                "gate",
                "write_log",
                "apply",
                "journal",
                "restore",
                "approval",
                "locked",
                "transition_blocked",
                "transport",
                "protocol",
                "field",
                "not_allowed",
                "range",
                "bad_value",
                "backup",
                "io",
                "token",
                "token_revoked",
                "internal",
                "invalid_plan_id",
                "plan_not_found",
                "ambiguous_prefix",
                "plan_expired",
                "plan_already_applied",
                "plan_of_another_token",
                "plan_hash_mismatch",
                "plan_profile_mismatch",
            ]
        );
    }

    /// A job answers its caller only by a code the gateway may be told: a code the
    /// admin CLI or a client keeps to itself never comes from a job, even if one is
    /// added to the shared table.
    #[test]
    fn every_code_a_job_answers_with_is_one_the_gateway_may_be_told() {
        for code in JobErrorCode::every() {
            assert!(
                code.to_api().to_the_gateway(),
                "{code:?}: {:?}",
                code.to_api()
            );
        }
    }

    #[test]
    fn only_six_codes_are_the_job_s_own() {
        assert_eq!(
            JobErrorCode::every()
                .filter(|code| code.is_the_job_s_own())
                .map(JobErrorCode::as_str)
                .collect::<Vec<_>>(),
            [
                "gate",
                "write_log",
                "apply",
                "journal",
                "restore",
                "approval"
            ]
        );
    }
}
