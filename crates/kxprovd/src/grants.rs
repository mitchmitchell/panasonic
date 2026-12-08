//! Step-up grants: what the web login password, checked once more, buys.
//!
//! A grant is for one act. It names the act (an approval or an apply), the web session
//! it was given to, the plan, the plan's diff hash and the profile, and it is good for
//! [`GRANT_LIFETIME`]. A request that carries a grant is let through on it only if the
//! request is that act, from that session, for that plan, hash and profile.
//!
//! The grants are kept in memory and nowhere else, so a daemon that restarts holds
//! none. A grant is kept by the hash of its secret, never by the secret. Its end is
//! counted on the clock that only runs forward ([`Instant`]), so setting the wall clock
//! neither lengthens a grant nor brings one back.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kxprov_api::{DiffHash, PlanId, Profile, SessionHash, TokenId};
use sha2::{Digest, Sha256};

/// How long a grant is good for.
pub const GRANT_LIFETIME: Duration = Duration::from_secs(120);

/// The most grants that are held at once.
pub const GRANTS_OUTSTANDING_MAX: usize = 8;

/// The act a grant is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// Approving a plan for a prod apply.
    Approve,
    /// Applying a plan.
    Apply,
}

/// What a grant is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// The gateway's token the grant was given under. A request under another token
    /// does not match, so a grant is never used under a token it was not given under,
    /// whenever a change of the gateway's token is seen.
    pub gateway: TokenId,
    pub purpose: Purpose,
    pub session: SessionHash,
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub profile: Profile,
}

impl Binding {
    /// Whether `other` is for the same act on the same plan from the same session. A
    /// new grant takes the place of an older one that is.
    fn is_for_the_same_act_as(&self, other: &Self) -> bool {
        self.purpose == other.purpose
            && self.session == other.session
            && self.plan_id == other.plan_id
    }
}

/// The secret of a grant, as it is given to the caller once: 64 hex digits of 32 random
/// bytes. It is not printed, by `Debug` either.
pub struct Grant(String);

impl Grant {
    /// The secret, for the one reply that gives it to the caller.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Grant(..)")
    }
}

/// A name for a grant that may be written down, in the audit and in an approval. It is
/// random and is no part of the grant or of its hash, so whoever reads it learns
/// nothing that helps to use the grant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GrantId(String);

impl GrantId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The id as a record names it.
    pub(crate) fn as_recorded(id: &str) -> Self {
        Self(id.to_owned())
    }

    #[cfg(test)]
    pub(crate) fn for_a_test(id: &str) -> Self {
        Self(id.to_owned())
    }
}

/// Why a request was not let through on the grant it carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantRefused {
    /// No such grant is held: it was never given, was spent, was dropped, or the
    /// daemon restarted.
    Unknown,
    /// The grant is held and is for another act, session, plan, hash or profile. It is
    /// taken away: a grant used for what it is not for is a fault or an attack.
    NotForThis,
    /// The grant is held and its time is over. It is taken away.
    Expired,
}

/// Why no grant was given.
#[derive(Debug, PartialEq, Eq)]
pub enum NotGranted {
    /// [`GRANTS_OUTSTANDING_MAX`] grants are held, and the new one takes no one's place.
    TooManyOutstanding,
    /// The system gave no random bytes.
    NoRandom(getrandom::Error),
}

struct Held {
    id: GrantId,
    binding: Binding,
    expires: Instant,
}

/// A grant that was spent: it is in the store no longer, and no request can use it. If
/// the act it was spent for did not begin after all, it can be put back as it was
/// ([`GrantStore::give_back`]).
pub struct GrantLease {
    key: [u8; 32],
    held: Held,
}

impl GrantLease {
    pub fn id(&self) -> &GrantId {
        &self.held.id
    }

    pub fn binding(&self) -> &Binding {
        &self.held.binding
    }
}

impl std::fmt::Debug for GrantLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantLease")
            .field("id", &self.held.id)
            .field("binding", &self.held.binding)
            .finish_non_exhaustive()
    }
}

fn key_of(grant: &str) -> [u8; 32] {
    Sha256::digest(grant.as_bytes()).into()
}

fn random_hex<const N: usize>() -> Result<String, NotGranted> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(NotGranted::NoRandom)?;
    Ok(hex::encode(bytes))
}

/// The grants the daemon holds.
#[derive(Default)]
pub struct GrantStore {
    held: Mutex<HashMap<[u8; 32], Held>>,
}

impl GrantStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn held(&self) -> MutexGuard<'_, HashMap<[u8; 32], Held>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives a grant bound to `binding`, good until [`GRANT_LIFETIME`] after `now`.
    ///
    /// Grants whose time is over are forgotten first. A grant that is held for the
    /// same act on the same plan from the same session is replaced, whatever hash or
    /// profile it had.
    ///
    /// # Errors
    ///
    /// [`NotGranted::TooManyOutstanding`] where [`GRANTS_OUTSTANDING_MAX`] others are
    /// held; nothing is taken away to make room. [`NotGranted::NoRandom`] where the
    /// system gave no random bytes.
    pub fn grant(&self, binding: Binding, now: Instant) -> Result<(Grant, GrantId), NotGranted> {
        let grant = Grant(random_hex::<32>()?);
        let id = GrantId(random_hex::<8>()?);
        let mut held = self.held();
        held.retain(|_, other| {
            other.expires > now && !other.binding.is_for_the_same_act_as(&binding)
        });
        if held.len() >= GRANTS_OUTSTANDING_MAX {
            return Err(NotGranted::TooManyOutstanding);
        }
        held.insert(
            key_of(grant.expose()),
            Held {
                id: id.clone(),
                binding,
                expires: now + GRANT_LIFETIME,
            },
        );
        Ok((grant, id))
    }

    /// Whether a request that is `asked` may go on, on the grant it carries. Nothing is
    /// spent: a request that is then refused for another reason leaves the grant as it
    /// was.
    ///
    /// # Errors
    ///
    /// [`GrantRefused`]. A grant that is held and is not for `asked`, or whose time is
    /// over, is taken away.
    pub fn check(
        &self,
        grant: &str,
        asked: &Binding,
        now: Instant,
    ) -> Result<GrantId, GrantRefused> {
        let key = key_of(grant);
        let mut held = self.held();
        Self::good_for(&mut held, &key, asked, now)?;
        held.get(&key)
            .map(|grant| grant.id.clone())
            .ok_or(GrantRefused::Unknown)
    }

    /// Spends the grant on a request that is `asked`: it is taken out of the store in
    /// one step, so of two requests that carry it one gets the lease and the other
    /// finds no grant.
    ///
    /// # Errors
    ///
    /// As [`GrantStore::check`].
    pub fn spend(
        &self,
        grant: &str,
        asked: &Binding,
        now: Instant,
    ) -> Result<GrantLease, GrantRefused> {
        let key = key_of(grant);
        let mut held = self.held();
        Self::good_for(&mut held, &key, asked, now)?;
        held.remove(&key)
            .map(|held| GrantLease { key, held })
            .ok_or(GrantRefused::Unknown)
    }

    /// Takes away the grant under `key` unless it is good for `asked` at `now`.
    fn good_for(
        held: &mut HashMap<[u8; 32], Held>,
        key: &[u8; 32],
        asked: &Binding,
        now: Instant,
    ) -> Result<(), GrantRefused> {
        let refused = match held.get(key) {
            None => return Err(GrantRefused::Unknown),
            Some(grant) if grant.binding != *asked => GrantRefused::NotForThis,
            Some(grant) if grant.expires <= now => GrantRefused::Expired,
            Some(_) => return Ok(()),
        };
        held.remove(key);
        Err(refused)
    }

    /// Puts a spent grant back, for a request that was not queued after all. It has the
    /// end it had: it is not given more time. It is not put back, and is gone, if its
    /// time is over by `now`, if a newer grant has taken its place meanwhile, or if
    /// [`GRANTS_OUTSTANDING_MAX`] others are held by now.
    pub fn give_back(&self, lease: GrantLease, now: Instant) {
        let mut held = self.held();
        let its_time_is_over = lease.held.expires <= now;
        let replaced = held
            .values()
            .any(|other| other.binding.is_for_the_same_act_as(&lease.held.binding));
        if its_time_is_over || replaced || held.len() >= GRANTS_OUTSTANDING_MAX {
            return;
        }
        held.insert(lease.key, lease.held);
    }

    /// Forgets every grant, and says how many there were. For when the gateway's token
    /// is revoked or is gone: what was granted under it is good no longer.
    pub fn drop_all(&self) -> usize {
        let mut held = self.held();
        let dropped = held.len();
        held.clear();
        dropped
    }

    /// How many grants are held whose time is not over at `now`.
    pub fn outstanding(&self, now: Instant) -> usize {
        self.held()
            .values()
            .filter(|grant| grant.expires > now)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Binding, GrantRefused, GrantStore, NotGranted, Purpose, GRANTS_OUTSTANDING_MAX,
        GRANT_LIFETIME,
    };
    use kxprov_api::{DiffHash, PlanId, Profile, SessionHash, TokenId};
    use std::time::{Duration, Instant};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn bound() -> Binding {
        Binding {
            gateway: TokenId("gateway".into()),
            purpose: Purpose::Apply,
            session: SessionHash::of_session_id("a session"),
            plan_id: PlanId::from_bytes([0xaa; 16]),
            diff_hash: DiffHash("d".repeat(64)),
            profile: Profile::Prod,
        }
    }

    /// Each binding that differs from [`bound`] in one thing, with what that is.
    fn every_other_binding() -> Vec<(&'static str, Binding)> {
        vec![
            (
                "the gateway's token",
                Binding {
                    gateway: TokenId("another gateway".into()),
                    ..bound()
                },
            ),
            (
                "the purpose",
                Binding {
                    purpose: Purpose::Approve,
                    ..bound()
                },
            ),
            (
                "the session",
                Binding {
                    session: SessionHash::of_session_id("another session"),
                    ..bound()
                },
            ),
            (
                "the plan",
                Binding {
                    plan_id: PlanId::from_bytes([0xbb; 16]),
                    ..bound()
                },
            ),
            (
                "the diff hash",
                Binding {
                    diff_hash: DiffHash("e".repeat(64)),
                    ..bound()
                },
            ),
            (
                "the profile",
                Binding {
                    profile: Profile::Test,
                    ..bound()
                },
            ),
        ]
    }

    #[test]
    fn a_grant_is_good_for_what_it_is_bound_to_and_is_spent_once() -> TestResult {
        let store = GrantStore::new();
        let now = Instant::now();
        let (grant, id) = store.grant(bound(), now).map_err(|e| format!("{e:?}"))?;
        assert_eq!(grant.expose().len(), 64);
        assert_eq!(id.as_str().len(), 16);
        assert!(
            !grant.expose().contains(id.as_str()),
            "the id is no part of the grant"
        );

        assert_eq!(store.check(grant.expose(), &bound(), now), Ok(id.clone()));
        assert_eq!(
            store.check(grant.expose(), &bound(), now),
            Ok(id.clone()),
            "a check spends nothing"
        );
        let lease = store
            .spend(grant.expose(), &bound(), now)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(lease.id(), &id);
        assert_eq!(lease.binding(), &bound());

        assert_eq!(
            store.check(grant.expose(), &bound(), now),
            Err(GrantRefused::Unknown)
        );
        assert_eq!(
            store.spend(grant.expose(), &bound(), now).map(|_| ()),
            Err(GrantRefused::Unknown),
            "used twice: the second finds no grant"
        );
        assert_eq!(store.outstanding(now), 0);
        Ok(())
    }

    #[test]
    fn a_grant_used_for_anything_it_is_not_bound_to_is_refused_and_taken_away() -> TestResult {
        for by_spending in [false, true] {
            for (what, other) in every_other_binding() {
                let store = GrantStore::new();
                let now = Instant::now();
                let (grant, _) = store.grant(bound(), now).map_err(|e| format!("{e:?}"))?;

                let refused = if by_spending {
                    store.spend(grant.expose(), &other, now).map(|_| ())
                } else {
                    store.check(grant.expose(), &other, now).map(|_| ())
                };

                assert_eq!(refused, Err(GrantRefused::NotForThis), "{what}");
                assert_eq!(
                    store.check(grant.expose(), &bound(), now),
                    Err(GrantRefused::Unknown),
                    "{what}: it is gone, for what it was bound to as well"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_grant_is_good_until_its_time_is_over_and_is_then_taken_away() -> TestResult {
        let store = GrantStore::new();
        let given = Instant::now();
        let (grant, id) = store.grant(bound(), given).map_err(|e| format!("{e:?}"))?;
        let a_moment_before = given + GRANT_LIFETIME - Duration::from_millis(1);
        assert_eq!(GRANT_LIFETIME, Duration::from_secs(120));

        assert_eq!(
            store.check(grant.expose(), &bound(), a_moment_before),
            Ok(id)
        );
        assert_eq!(store.outstanding(a_moment_before), 1);
        assert_eq!(store.outstanding(given + GRANT_LIFETIME), 0);
        assert_eq!(
            store
                .spend(grant.expose(), &bound(), given + GRANT_LIFETIME)
                .map(|_| ()),
            Err(GrantRefused::Expired)
        );
        assert_eq!(
            store.check(grant.expose(), &bound(), given),
            Err(GrantRefused::Unknown),
            "once its time was over it was taken away, and an earlier time does not \
             bring it back"
        );
        Ok(())
    }

    #[test]
    fn a_grant_no_one_was_given_is_unknown_and_takes_nothing_away() -> TestResult {
        let store = GrantStore::new();
        let now = Instant::now();
        let (grant, id) = store.grant(bound(), now).map_err(|e| format!("{e:?}"))?;

        for never_given in ["", "0", &"0".repeat(64), &grant.expose()[1..]] {
            assert_eq!(
                store.check(never_given, &bound(), now),
                Err(GrantRefused::Unknown)
            );
            assert_eq!(
                store.spend(never_given, &bound(), now).map(|_| ()),
                Err(GrantRefused::Unknown)
            );
        }
        assert_eq!(store.check(grant.expose(), &bound(), now), Ok(id));

        let after_a_restart = GrantStore::new();
        assert_eq!(
            after_a_restart.check(grant.expose(), &bound(), now),
            Err(GrantRefused::Unknown),
            "a store that was made anew holds no grant of the one before it"
        );
        Ok(())
    }

    #[test]
    fn a_grant_that_is_given_back_has_the_end_it_had() -> TestResult {
        let store = GrantStore::new();
        let given = Instant::now();
        let (grant, id) = store.grant(bound(), given).map_err(|e| format!("{e:?}"))?;
        let later = given + Duration::from_secs(100);
        let lease = store
            .spend(grant.expose(), &bound(), later)
            .map_err(|e| format!("{e:?}"))?;

        store.give_back(lease, later);

        assert_eq!(store.check(grant.expose(), &bound(), later), Ok(id));
        assert_eq!(
            store.check(grant.expose(), &bound(), given + GRANT_LIFETIME),
            Err(GrantRefused::Expired),
            "it was not given more time"
        );

        let (grant, _) = store.grant(bound(), given).map_err(|e| format!("{e:?}"))?;
        let lease = store
            .spend(grant.expose(), &bound(), later)
            .map_err(|e| format!("{e:?}"))?;
        store.give_back(lease, given + GRANT_LIFETIME);
        assert_eq!(
            store.check(grant.expose(), &bound(), later),
            Err(GrantRefused::Unknown),
            "one given back when its time was over is not put back"
        );
        Ok(())
    }

    #[test]
    fn a_new_grant_for_the_same_act_takes_the_place_of_the_old_one() -> TestResult {
        let store = GrantStore::new();
        let now = Instant::now();
        let (old, _) = store.grant(bound(), now).map_err(|e| format!("{e:?}"))?;
        let (for_an_approval, approval_id) = store
            .grant(
                Binding {
                    purpose: Purpose::Approve,
                    ..bound()
                },
                now,
            )
            .map_err(|e| format!("{e:?}"))?;
        let of_another_session = Binding {
            session: SessionHash::of_session_id("another session"),
            ..bound()
        };
        let (anothers, anothers_id) = store
            .grant(of_another_session.clone(), now)
            .map_err(|e| format!("{e:?}"))?;
        let with_another_hash = Binding {
            diff_hash: DiffHash("e".repeat(64)),
            ..bound()
        };

        let (new, new_id) = store
            .grant(with_another_hash.clone(), now)
            .map_err(|e| format!("{e:?}"))?;

        assert_eq!(
            store.check(old.expose(), &bound(), now),
            Err(GrantRefused::Unknown),
            "same purpose, session and plan: the old one is gone, whatever hash it had"
        );
        assert_eq!(
            store.check(new.expose(), &with_another_hash, now),
            Ok(new_id)
        );
        assert_eq!(
            store.check(
                for_an_approval.expose(),
                &Binding {
                    purpose: Purpose::Approve,
                    ..bound()
                },
                now
            ),
            Ok(approval_id),
            "a grant for the other act on the same plan is another grant"
        );
        assert_eq!(
            store.check(anothers.expose(), &of_another_session, now),
            Ok(anothers_id),
            "and so is a grant another session holds for the same act on the same plan"
        );
        assert_eq!(store.outstanding(now), 3);

        let lease = store
            .spend(new.expose(), &with_another_hash, now)
            .map_err(|e| format!("{e:?}"))?;
        let (newer, newer_id) = store.grant(bound(), now).map_err(|e| format!("{e:?}"))?;
        store.give_back(lease, now);
        assert_eq!(
            store.check(new.expose(), &with_another_hash, now),
            Err(GrantRefused::Unknown),
            "one given back after a newer one took its place is not put back"
        );
        assert_eq!(store.check(newer.expose(), &bound(), now), Ok(newer_id));
        Ok(())
    }

    fn for_plan(plan: u8) -> Binding {
        Binding {
            plan_id: PlanId::from_bytes([plan; 16]),
            ..bound()
        }
    }

    #[test]
    fn no_more_than_the_most_are_held_and_none_is_taken_away_to_make_room() -> TestResult {
        let store = GrantStore::new();
        let now = Instant::now();
        let most = u8::try_from(GRANTS_OUTSTANDING_MAX)?;
        assert_eq!(most, 8);
        let mut given = Vec::new();
        for plan in 0..most {
            given.push(
                store
                    .grant(for_plan(plan), now + Duration::from_secs(u64::from(plan)))
                    .map_err(|e| format!("{e:?}"))?,
            );
        }
        let one_more = store.grant(for_plan(most), now + Duration::from_secs(10));
        assert_eq!(one_more.map(|_| ()), Err(NotGranted::TooManyOutstanding));
        assert_eq!(store.outstanding(now + Duration::from_secs(10)), 8);
        for (plan, (grant, id)) in (0..most).zip(&given) {
            assert_eq!(
                store.check(
                    grant.expose(),
                    &for_plan(plan),
                    now + Duration::from_secs(10)
                ),
                Ok(id.clone()),
                "plan {plan} still has its grant"
            );
        }

        let (replacing, _) = store
            .grant(for_plan(3), now + Duration::from_secs(10))
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            store.outstanding(now + Duration::from_secs(10)),
            8,
            "one that takes another's place is given while the most are held"
        );

        let the_first_is_over = now + GRANT_LIFETIME;
        store
            .grant(for_plan(most), the_first_is_over)
            .map_err(|e| format!("room is made by a grant whose time is over: {e:?}"))?;
        assert_eq!(store.outstanding(the_first_is_over), 8);

        let lease = store
            .spend(replacing.expose(), &for_plan(3), the_first_is_over)
            .map_err(|e| format!("{e:?}"))?;
        store
            .grant(for_plan(most + 1), the_first_is_over)
            .map_err(|e| format!("{e:?}"))?;
        store.give_back(lease, the_first_is_over);
        assert_eq!(
            store.outstanding(the_first_is_over),
            8,
            "one given back while the most are held is not put back"
        );
        assert_eq!(
            store.check(replacing.expose(), &for_plan(3), the_first_is_over),
            Err(GrantRefused::Unknown)
        );
        Ok(())
    }

    #[test]
    fn of_two_that_spend_one_grant_at_once_one_gets_it() -> TestResult {
        for _ in 0..50 {
            let store = std::sync::Arc::new(GrantStore::new());
            let now = Instant::now();
            let (grant, _) = store.grant(bound(), now).map_err(|e| format!("{e:?}"))?;
            let start = std::sync::Arc::new(std::sync::Barrier::new(2));
            let spenders: Vec<_> = (0..2)
                .map(|_| {
                    let (store, start) = (store.clone(), start.clone());
                    let grant = grant.expose().to_owned();
                    std::thread::spawn(move || {
                        start.wait();
                        store.spend(&grant, &bound(), now).is_ok()
                    })
                })
                .collect();
            let mut got_it = 0;
            for spender in spenders {
                if spender.join().map_err(|_| "a spender panicked")? {
                    got_it += 1;
                }
            }
            assert_eq!(got_it, 1);
        }
        Ok(())
    }

    #[test]
    fn dropping_all_leaves_none_and_says_how_many_there_were() -> TestResult {
        let store = GrantStore::new();
        let now = Instant::now();
        let (grant, _) = store.grant(bound(), now).map_err(|e| format!("{e:?}"))?;
        store
            .grant(for_plan(1), now)
            .map_err(|e| format!("{e:?}"))?;

        assert_eq!(store.drop_all(), 2);

        assert_eq!(store.outstanding(now), 0);
        assert_eq!(
            store.check(grant.expose(), &bound(), now),
            Err(GrantRefused::Unknown)
        );
        assert_eq!(store.drop_all(), 0);
        Ok(())
    }

    #[test]
    fn neither_a_grant_nor_its_lease_prints_the_secret() -> TestResult {
        let store = GrantStore::new();
        let now = Instant::now();
        let (grant, id) = store.grant(bound(), now).map_err(|e| format!("{e:?}"))?;
        assert_eq!(format!("{grant:?}"), "Grant(..)");
        let secret = grant.expose().to_owned();
        let lease = store
            .spend(&secret, &bound(), now)
            .map_err(|e| format!("{e:?}"))?;
        let shown = format!("{lease:?}");
        assert!(!shown.contains(&secret), "{shown}");
        assert!(shown.contains(id.as_str()), "{shown}");
        let its_hash = hex::encode(super::key_of(&secret));
        assert!(!shown.contains(&its_hash), "{shown}");
        Ok(())
    }
}
