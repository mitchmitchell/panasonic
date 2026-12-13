use kxprov_api::Profile;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GateConfig {
    /// Gates nothing since the owner asked for the slowdowns to go (#197): writes go ahead
    /// whether it is true or false. It is still read, so that a config file that sets it
    /// keeps loading, and still told in `status` for older clients. To be deleted with
    /// the approval book (#197 PR C).
    pub live_writes_approved: bool,
}

#[derive(Debug, Clone, Default)]
pub struct GateState {
    pub config: GateConfig,
}

/// Write gates: LOCKED applies on every profile, because LOCKED means read-only whichever
/// profile the daemon runs; the transition check applies on the Prod profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProdWriteGate {
    /// G2
    Locked,
    /// G4
    TransitionMismatch,
}

/// How a gate's refusal of a write is told. The one place that names it, so that a
/// request and a job cannot tell one refusal two ways that drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateRefused {
    /// The code of a request the daemon refuses at the gate, as the caller is answered.
    pub request_code: kxprov_api::ApiErrorCode,
    /// The code of a job that ends at the gate, as the apply journal, the apply audit
    /// and a job's status keep it. It is the code these have always kept, so that what
    /// was written before reads as it did. For the live-writes gate it is not the
    /// request's spelling: a request is told `live_writes_off`, a job's record keeps
    /// `gate` ([`kxprov_api::JobErrorCode::Gate`]). Both stay, since `gate` is on disk;
    /// they are not to be made one.
    pub job_code: kxprov_api::JobErrorCode,
    /// The message of the refusal, which names the gate and nothing else.
    pub message: &'static str,
}

impl ProdWriteGate {
    /// How this gate's refusal of a write is told, to a caller and in a job's record.
    pub fn refused(self) -> GateRefused {
        match self {
            ProdWriteGate::Locked => GateRefused {
                request_code: kxprov_api::ApiErrorCode::Locked,
                job_code: kxprov_api::JobErrorCode::Locked,
                message: "daemon is LOCKED",
            },
            ProdWriteGate::TransitionMismatch => GateRefused {
                request_code: kxprov_api::ApiErrorCode::TransitionBlocked,
                job_code: kxprov_api::JobErrorCode::TransitionBlocked,
                message: "writes blocked after testing→production mismatch",
            },
        }
    }
}

/// Returns the first write gate that blocks a write, or `None` when writes may run.
///
/// A locked daemon writes nothing, on any profile and any line. On the Prod profile a
/// switch to Production that did not match blocks writes too.
pub fn prod_write_gate(
    profile: Profile,
    locked: bool,
    transition_blocked: bool,
) -> Option<ProdWriteGate> {
    if locked {
        return Some(ProdWriteGate::Locked);
    }
    if profile == Profile::Prod && transition_blocked {
        return Some(ProdWriteGate::TransitionMismatch);
    }
    None
}

/// The gate of a restore from a verified backup. A restore is the one write a LOCKED
/// daemon may make, so it does not go through the `Locked` arm of [`prod_write_gate`]:
/// every other gate stands as it does for an apply.
pub fn restore_write_gate(profile: Profile, transition_blocked: bool) -> Option<ProdWriteGate> {
    prod_write_gate(profile, false, transition_blocked)
}

#[cfg(test)]
mod tests {
    use super::{prod_write_gate, restore_write_gate, ProdWriteGate};
    use kxprov_api::Profile;

    const EVERY_PROFILE: [Profile; 3] = [Profile::Prod, Profile::Test, Profile::Sim];

    #[test]
    fn an_unlocked_daemon_writes_on_every_profile_with_no_switch_to_turn_on() {
        for profile in EVERY_PROFILE {
            assert_eq!(prod_write_gate(profile, false, false), None, "{profile:?}");
        }
    }

    #[test]
    fn a_locked_daemon_writes_nothing_on_any_profile() {
        for profile in EVERY_PROFILE {
            for transition_blocked in [false, true] {
                assert_eq!(
                    prod_write_gate(profile, true, transition_blocked),
                    Some(ProdWriteGate::Locked),
                    "{profile:?} transition_blocked={transition_blocked}"
                );
            }
        }
    }

    #[test]
    fn a_mismatched_switch_to_production_blocks_writes_on_prod_only() {
        assert_eq!(
            prod_write_gate(Profile::Prod, false, true),
            Some(ProdWriteGate::TransitionMismatch)
        );
        for profile in [Profile::Test, Profile::Sim] {
            assert_eq!(prod_write_gate(profile, false, true), None, "{profile:?}");
        }
    }

    #[test]
    fn a_restore_is_gated_like_a_write_in_all_but_the_lock() {
        for profile in EVERY_PROFILE {
            for blocked in [false, true] {
                assert_eq!(
                    restore_write_gate(profile, blocked),
                    prod_write_gate(profile, false, blocked),
                    "{profile:?} blocked={blocked}"
                );
            }
        }
    }
}
