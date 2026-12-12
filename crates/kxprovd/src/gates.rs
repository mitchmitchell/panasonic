use kxprov_api::Profile;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GateConfig {
    pub live_writes_approved: bool,
}

#[derive(Debug, Clone, Default)]
pub struct GateState {
    pub config: GateConfig,
}

/// Write gates (v2.11): G2 applies on every profile, because LOCKED means read-only
/// whichever profile the daemon runs; G1 applies on the Prod profile and on every
/// profile that uses a serial transport (#61); G4 applies on the Prod profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProdWriteGate {
    /// G1
    LiveWrites,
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
            ProdWriteGate::LiveWrites => GateRefused {
                request_code: kxprov_api::ApiErrorCode::LiveWritesOff,
                job_code: kxprov_api::JobErrorCode::Gate,
                message: "live_writes_approved is false",
            },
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
/// A locked daemon writes nothing, on any profile and any transport: `locked` is looked
/// at before the profile is.
///
/// `serial_transport` is true when the daemon talks to a real unit over a serial line.
/// `live_writes_approved` gates such a daemon on every profile, so a Test or Sim profile
/// pointed at real hardware cannot write while the gate is false.
pub fn prod_write_gate(
    profile: Profile,
    serial_transport: bool,
    locked: bool,
    live_writes_approved: bool,
    transition_blocked: bool,
) -> Option<ProdWriteGate> {
    if locked {
        return Some(ProdWriteGate::Locked);
    }
    if profile != Profile::Prod {
        if serial_transport && !live_writes_approved {
            return Some(ProdWriteGate::LiveWrites);
        }
        return None;
    }
    if !live_writes_approved {
        return Some(ProdWriteGate::LiveWrites);
    }
    if transition_blocked {
        return Some(ProdWriteGate::TransitionMismatch);
    }
    None
}

/// The gate of a restore from a verified backup. A restore is the one write a LOCKED
/// daemon may make, so it does not go through the `Locked` arm of [`prod_write_gate`]:
/// every other gate stands as it does for an apply.
pub fn restore_write_gate(
    profile: Profile,
    serial_transport: bool,
    live_writes_approved: bool,
    transition_blocked: bool,
) -> Option<ProdWriteGate> {
    prod_write_gate(
        profile,
        serial_transport,
        false,
        live_writes_approved,
        transition_blocked,
    )
}

#[cfg(test)]
mod tests {
    use super::{prod_write_gate, restore_write_gate, ProdWriteGate};
    use kxprov_api::Profile;

    #[test]
    fn live_writes_gate_covers_every_profile_on_serial_transport() {
        for profile in [Profile::Prod, Profile::Test, Profile::Sim] {
            assert_eq!(
                prod_write_gate(profile, true, false, false, false),
                Some(ProdWriteGate::LiveWrites),
                "{profile:?}"
            );
        }
    }

    #[test]
    fn serial_non_prod_profile_writes_when_approved() {
        for profile in [Profile::Test, Profile::Sim] {
            assert_eq!(prod_write_gate(profile, true, false, true, true), None);
        }
    }

    #[test]
    fn sim_transport_non_prod_profile_is_not_gated_while_unlocked() {
        for profile in [Profile::Test, Profile::Sim] {
            assert_eq!(prod_write_gate(profile, false, false, false, true), None);
        }
    }

    #[test]
    fn a_locked_daemon_writes_nothing_on_any_profile_or_transport() {
        const EITHER: [bool; 2] = [false, true];
        for profile in [Profile::Prod, Profile::Test, Profile::Sim] {
            for serial_transport in EITHER {
                for live_writes_approved in EITHER {
                    for transition_blocked in EITHER {
                        assert_eq!(
                            prod_write_gate(
                                profile,
                                serial_transport,
                                true,
                                live_writes_approved,
                                transition_blocked
                            ),
                            Some(ProdWriteGate::Locked),
                            "{profile:?} serial={serial_transport} \
                             live_writes={live_writes_approved} \
                             transition_blocked={transition_blocked}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn prod_profile_gates_on_sim_transport_too() {
        assert_eq!(
            prod_write_gate(Profile::Prod, false, false, false, false),
            Some(ProdWriteGate::LiveWrites)
        );
        assert_eq!(
            prod_write_gate(Profile::Prod, false, true, true, false),
            Some(ProdWriteGate::Locked)
        );
    }

    #[test]
    fn a_restore_is_gated_like_a_write_in_all_but_the_lock() {
        const EITHER: [bool; 2] = [false, true];
        for profile in [Profile::Prod, Profile::Test, Profile::Sim] {
            for serial in EITHER {
                for live in EITHER {
                    for blocked in EITHER {
                        assert_eq!(
                            restore_write_gate(profile, serial, live, blocked),
                            prod_write_gate(profile, serial, false, live, blocked),
                            "{profile:?} serial={serial} live={live} blocked={blocked}"
                        );
                        assert_ne!(
                            restore_write_gate(profile, serial, live, blocked),
                            Some(ProdWriteGate::Locked)
                        );
                    }
                }
            }
        }
        assert_eq!(
            restore_write_gate(Profile::Prod, false, false, false),
            Some(ProdWriteGate::LiveWrites)
        );
    }
}
