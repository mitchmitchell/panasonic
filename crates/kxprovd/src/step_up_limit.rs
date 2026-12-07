//! How many wrong passwords a step-up may see.
//!
//! Only a wrong password counts. A step-up that is refused before its password is
//! checked, or that finds no hash to check it against, is not counted.
//!
//! Three limits hold at once:
//!
//! - **one session**: at the [`SESSION_WRONG_MAX`]th wrong password within
//!   [`SESSION_WINDOW`], that session is refused for [`SESSION_WINDOW`] from then. A
//!   right password clears that session's count.
//! - **all sessions**: at the [`ALL_WRONG_MAX`]th wrong password within
//!   [`ALL_WINDOW`], whichever sessions they came from, every step-up is refused for
//!   [`ALL_WINDOW`] from then.
//! - **the latch**: at the [`LATCH_WRONG`]th wrong password within [`LATCH_WINDOW`],
//!   every step-up is refused until root lifts it ([`StepUpLimiter::reset`]).
//!
//! The session a step-up names is whatever the gateway says it is, and a gateway that
//! has been taken over can name a new one each time. So the limit on one session bounds
//! only an honest gateway's one browser, and the two limits on all sessions are the
//! bound that cannot be got round. A right password does not clear those.
//!
//! The counts are kept in memory, on the clock that only runs forward, and are gone
//! when the daemon restarts. The latch is kept in a file in the data directory and
//! outlasts a restart. A latch file that cannot be read is a latch.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kxprov_api::bounded_read::{read_regular_file_not_a_link, ReadRefused};
use kxprov_api::SessionHash;
use serde::{Deserialize, Serialize};

/// The wrong passwords of one session within [`SESSION_WINDOW`] at which it is refused.
pub const SESSION_WRONG_MAX: usize = 5;

/// The time one session's wrong passwords are counted over, and the time it is then
/// refused for.
pub const SESSION_WINDOW: Duration = Duration::from_secs(15 * 60);

/// The wrong passwords of all sessions within [`ALL_WINDOW`] at which every step-up is
/// refused.
pub const ALL_WRONG_MAX: usize = 10;

/// The time all sessions' wrong passwords are counted over, and the time every step-up
/// is then refused for.
pub const ALL_WINDOW: Duration = Duration::from_secs(60 * 60);

/// The wrong passwords of all sessions within [`LATCH_WINDOW`] at which the latch is
/// set.
pub const LATCH_WRONG: usize = 30;

/// The time the wrong passwords that set the latch are counted over.
pub const LATCH_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// What a step-up refused by the latch is told to wait. The latch does not lift by
/// waiting; the number is here so that the refusal reads like every other and does not
/// say which limit made it.
pub const LATCHED_RETRY_AFTER_SECS: u64 = 24 * 60 * 60;

/// The name of the latch's file in the data directory.
pub const LATCH_FILE: &str = "step-up-latch.json";

/// The most that is read of the latch's file. A latch is a few dozen bytes.
const LATCH_READ_LIMIT: usize = 4096;

/// A step-up is refused for now. It says how long to wait and never which limit made
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimited {
    pub retry_after_secs: u64,
}

/// What a wrong password set off. More than one may be set off by the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetOff {
    /// Its session is refused for [`SESSION_WINDOW`] from now.
    pub session: bool,
    /// Every step-up is refused for [`ALL_WINDOW`] from now.
    pub all: bool,
    /// The latch is set.
    pub latch: bool,
}

/// The latch could not be lifted, and still holds.
#[derive(Debug, thiserror::Error)]
pub enum NotReset {
    #[error("the latch's file could not be written: {0}")]
    Io(#[from] std::io::Error),
    #[error("the latch could not be put into words: {0}")]
    Json(#[from] serde_json::Error),
}

/// The latch as it is kept on file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Latch {
    latched: bool,
    since_ms: u64,
}

#[derive(Default)]
struct OfSession {
    wrong: VecDeque<Instant>,
    refused_until: Option<Instant>,
}

#[derive(Default)]
struct Counted {
    latched: bool,
    by_session: HashMap<SessionHash, OfSession>,
    /// The wrong passwords of all sessions within [`LATCH_WINDOW`], oldest first.
    all: VecDeque<Instant>,
    all_refused_until: Option<Instant>,
}

/// The whole seconds still to wait at `now` for `until`, and at least one.
fn secs_until(until: Instant, now: Instant) -> u64 {
    let left = until.saturating_duration_since(now);
    (left.as_secs() + u64::from(left.subsec_nanos() > 0)).max(1)
}

fn forget_older_than(window: Duration, times: &mut VecDeque<Instant>, now: Instant) {
    while times
        .front()
        .is_some_and(|then| now.saturating_duration_since(*then) >= window)
    {
        times.pop_front();
    }
}

fn within(window: Duration, times: &VecDeque<Instant>, now: Instant) -> usize {
    times
        .iter()
        .filter(|then| now.saturating_duration_since(**then) < window)
        .count()
}

impl Counted {
    /// Drops what no longer counts at `now`: wrong passwords older than their window,
    /// refusals whose time is over, and sessions that are left with neither.
    fn forget_the_past(&mut self, now: Instant) {
        forget_older_than(LATCH_WINDOW, &mut self.all, now);
        if self.all_refused_until.is_some_and(|until| until <= now) {
            self.all_refused_until = None;
        }
        self.by_session.retain(|_, of| {
            forget_older_than(SESSION_WINDOW, &mut of.wrong, now);
            if of.refused_until.is_some_and(|until| until <= now) {
                of.refused_until = None;
            }
            !of.wrong.is_empty() || of.refused_until.is_some()
        });
    }
}

/// The count of wrong step-up passwords and the latch.
pub struct StepUpLimiter {
    latch_file: PathBuf,
    counted: Mutex<Counted>,
}

impl StepUpLimiter {
    /// The limiter of the daemon whose data directory is `data_dir`, with nothing
    /// counted and the latch as it is on file.
    ///
    /// Only a path with nothing at it is "no latch". A latch file that cannot be read,
    /// or that does not say what a latch file says, is a latch, and why it was not read
    /// is logged: nobody can say the latch is off, so it is on.
    pub fn open(data_dir: &Path) -> Self {
        let latch_file = data_dir.join(LATCH_FILE);
        let latched = match Self::on_file(&latch_file) {
            Ok(latch) => latch.latched,
            Err(why) => {
                tracing::warn!(
                    error = %why,
                    "the step-up latch cannot be read, so step-up counts as latched"
                );
                true
            }
        };
        Self {
            latch_file,
            counted: Mutex::new(Counted {
                latched,
                ..Counted::default()
            }),
        }
    }

    fn on_file(latch_file: &Path) -> Result<Latch, String> {
        match read_regular_file_not_a_link(latch_file, LATCH_READ_LIMIT) {
            Ok(data) => serde_json::from_slice(&data).map_err(|e| e.to_string()),
            Err(ReadRefused::Unreadable(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(Latch::default())
            }
            Err(refused) => Err(refused.to_string()),
        }
    }

    fn counted(&self) -> MutexGuard<'_, Counted> {
        self.counted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `session` may have a password checked at `now`.
    ///
    /// # Errors
    ///
    /// When the latch is set, when every step-up is refused for now, or when this
    /// session is. Where more than one holds, the wait is the longest of them.
    pub fn may_try(&self, session: &SessionHash, now: Instant) -> Result<(), RateLimited> {
        let mut counted = self.counted();
        counted.forget_the_past(now);
        if counted.latched {
            return Err(RateLimited {
                retry_after_secs: LATCHED_RETRY_AFTER_SECS,
            });
        }
        let of_session = counted
            .by_session
            .get(session)
            .and_then(|of| of.refused_until);
        match [counted.all_refused_until, of_session]
            .into_iter()
            .flatten()
            .max()
        {
            Some(until) => Err(RateLimited {
                retry_after_secs: secs_until(until, now),
            }),
            None => Ok(()),
        }
    }

    /// Counts a wrong password from `session` at `now`, and says what it set off.
    ///
    /// A latch that this sets is written to its file so that it outlasts a restart. If
    /// it cannot be written it holds all the same for as long as this daemon runs, and
    /// that it was not written is logged.
    pub fn wrong(&self, session: &SessionHash, now: Instant, now_ms: u64) -> SetOff {
        let mut set_off = SetOff::default();
        let mut counted = self.counted();
        counted.forget_the_past(now);

        let of = counted.by_session.entry(session.clone()).or_default();
        of.wrong.push_back(now);
        if of.wrong.len() >= SESSION_WRONG_MAX {
            of.refused_until = Some(now + SESSION_WINDOW);
            set_off.session = true;
        }

        counted.all.push_back(now);
        if within(ALL_WINDOW, &counted.all, now) >= ALL_WRONG_MAX {
            counted.all_refused_until = Some(now + ALL_WINDOW);
            set_off.all = true;
        }
        if counted.all.len() >= LATCH_WRONG && !counted.latched {
            counted.latched = true;
            set_off.latch = true;
            let latch = Latch {
                latched: true,
                since_ms: now_ms,
            };
            if let Err(why) = self.commit(latch) {
                tracing::error!(
                    error = %why,
                    "the step-up latch is set but could not be written, so a restart would lift it"
                );
            }
        }
        set_off
    }

    /// Clears the count of `session`, whose password was right. What is counted for all
    /// sessions stays.
    pub fn right(&self, session: &SessionHash) {
        self.counted().by_session.remove(session);
    }

    /// Whether the latch is set.
    pub fn latched(&self) -> bool {
        self.counted().latched
    }

    fn commit(&self, latch: Latch) -> Result<(), NotReset> {
        crate::atomic_write::write_committed(
            &self.latch_file,
            &serde_json::to_vec_pretty(&latch)?,
        )?;
        Ok(())
    }

    /// Lifts the latch, durably, and forgets everything counted: the wrong passwords
    /// that set it would otherwise set it again at the next one.
    ///
    /// # Errors
    ///
    /// When the latch's file cannot be written. The latch then holds and nothing is
    /// forgotten.
    pub fn reset(&self) -> Result<(), NotReset> {
        let mut counted = self.counted();
        self.commit(Latch::default())?;
        *counted = Counted::default();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        RateLimited, SetOff, StepUpLimiter, ALL_WINDOW, ALL_WRONG_MAX, LATCHED_RETRY_AFTER_SECS,
        LATCH_FILE, LATCH_WINDOW, LATCH_WRONG, SESSION_WINDOW, SESSION_WRONG_MAX,
    };
    use kxprov_api::SessionHash;
    use std::time::{Duration, Instant};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const SECOND: Duration = Duration::from_secs(1);
    const HOUR: Duration = Duration::from_secs(60 * 60);

    fn session(n: usize) -> SessionHash {
        SessionHash::of_session_id(&format!("session {n}"))
    }

    fn refused(secs: u64) -> Result<(), RateLimited> {
        Err(RateLimited {
            retry_after_secs: secs,
        })
    }

    /// `count` wrong passwords at `at`, each from a session of its own numbered from
    /// `first`. Gives what the last of them set off.
    fn wrong_from_new_sessions(
        limiter: &StepUpLimiter,
        first: usize,
        count: usize,
        at: Instant,
    ) -> SetOff {
        let mut last = SetOff::default();
        for n in first..first + count {
            last = limiter.wrong(&session(n), at, 0);
        }
        last
    }

    #[test]
    fn the_numbers_are_the_ruled_ones() {
        assert_eq!(SESSION_WRONG_MAX, 5);
        assert_eq!(SESSION_WINDOW, Duration::from_secs(900));
        assert_eq!(ALL_WRONG_MAX, 10);
        assert_eq!(ALL_WINDOW, Duration::from_secs(3600));
        assert_eq!(LATCH_WRONG, 30);
        assert_eq!(LATCH_WINDOW, Duration::from_secs(86_400));
    }

    #[test]
    fn the_fifth_wrong_password_refuses_that_session_for_fifteen_minutes_from_then() -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        let start = Instant::now();
        let ours = session(1);
        let theirs = session(2);

        for n in 0..4 {
            let at = start + SECOND * n;
            assert_eq!(limiter.may_try(&ours, at), Ok(()));
            assert_eq!(limiter.wrong(&ours, at, 0), SetOff::default());
        }
        let fifth = start + Duration::from_secs(600);
        assert_eq!(limiter.may_try(&ours, fifth), Ok(()), "four is not five");
        assert_eq!(
            limiter.wrong(&ours, fifth, 0),
            SetOff {
                session: true,
                all: false,
                latch: false
            }
        );

        assert_eq!(limiter.may_try(&ours, fifth), refused(900));
        assert_eq!(
            limiter.may_try(&ours, fifth + Duration::from_millis(500)),
            refused(900),
            "a part of a second still to wait is a second"
        );
        assert_eq!(
            limiter.may_try(&ours, start + SESSION_WINDOW + SECOND),
            refused(599),
            "counted from the fifth, not from the first"
        );
        assert_eq!(
            limiter.may_try(&ours, fifth + SESSION_WINDOW - SECOND),
            refused(1)
        );
        assert_eq!(limiter.may_try(&ours, fifth + SESSION_WINDOW), Ok(()));
        assert_eq!(
            limiter.may_try(&theirs, fifth),
            Ok(()),
            "another session is not refused for this one's"
        );
        assert!(!limiter.latched());

        let after = fifth + SESSION_WINDOW;
        for _ in 0..4 {
            assert_eq!(limiter.wrong(&ours, after, 0), SetOff::default());
        }
        assert_eq!(
            limiter.may_try(&ours, after),
            Ok(()),
            "the five that refused it are fifteen minutes old and count no more"
        );
        Ok(())
    }

    #[test]
    fn four_wrong_passwords_and_a_fifth_after_the_window_refuse_nobody() -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        let start = Instant::now();
        let ours = session(1);
        limiter.wrong(&ours, start, 0);
        for n in 1..4 {
            limiter.wrong(&ours, start + SECOND * n, 0);
        }
        let late = start + SESSION_WINDOW;
        assert_eq!(
            limiter.wrong(&ours, late, 0),
            SetOff::default(),
            "the first is fifteen minutes old by now"
        );
        assert_eq!(limiter.may_try(&ours, late), Ok(()));
        assert_eq!(
            limiter.wrong(&ours, late + SECOND, 0),
            SetOff::default(),
            "nor is the second counted any more"
        );
        assert_eq!(
            limiter.wrong(&ours, late + SECOND + Duration::from_millis(1), 0),
            SetOff {
                session: true,
                all: false,
                latch: false
            },
            "the third still is, and with the fourth and these three makes five"
        );
        Ok(())
    }

    #[test]
    fn a_right_password_clears_its_session_and_nothing_counted_for_all() -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        let now = Instant::now();
        let ours = session(1);
        for _ in 0..4 {
            limiter.wrong(&ours, now, 0);
        }
        limiter.right(&ours);
        for _ in 0..4 {
            assert_eq!(
                limiter.wrong(&ours, now, 0),
                SetOff::default(),
                "the four before the right one are forgotten for this session"
            );
        }
        limiter.right(&ours);
        assert_eq!(limiter.wrong(&ours, now, 0), SetOff::default());
        assert_eq!(
            limiter.wrong(&ours, now, 0),
            SetOff {
                session: false,
                all: true,
                latch: false
            },
            "the tenth of all is the tenth whatever was right in between"
        );
        assert_eq!(limiter.may_try(&ours, now), refused(3600));
        Ok(())
    }

    #[test]
    fn ten_wrong_passwords_refuse_every_session_for_an_hour_whatever_sessions_they_name(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        let start = Instant::now();

        assert_eq!(
            wrong_from_new_sessions(&limiter, 0, 9, start),
            SetOff::default()
        );
        assert_eq!(limiter.may_try(&session(100), start), Ok(()));
        let tenth = start + Duration::from_secs(1800);
        assert_eq!(
            limiter.wrong(&session(9), tenth, 0),
            SetOff {
                session: false,
                all: true,
                latch: false
            }
        );

        for n in [0, 9, 100, 101] {
            assert_eq!(
                limiter.may_try(&session(n), tenth),
                refused(3600),
                "session {n}: one that was wrong, one that was not, and one never seen"
            );
        }
        assert_eq!(
            limiter.may_try(&session(100), start + ALL_WINDOW + SECOND),
            refused(1799),
            "an hour from the tenth, not from the first"
        );
        assert_eq!(
            limiter.may_try(&session(100), tenth + ALL_WINDOW - SECOND),
            refused(1)
        );
        assert_eq!(limiter.may_try(&session(100), tenth + ALL_WINDOW), Ok(()));
        assert!(!limiter.latched());
        Ok(())
    }

    #[test]
    fn nine_wrong_passwords_and_a_tenth_after_the_hour_refuse_nobody() -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        let start = Instant::now();
        limiter.wrong(&session(0), start, 0);
        wrong_from_new_sessions(&limiter, 1, 8, start + SECOND);
        assert_eq!(
            limiter.wrong(&session(50), start + ALL_WINDOW, 0),
            SetOff::default(),
            "the first is an hour old by now"
        );
        assert_eq!(limiter.may_try(&session(51), start + ALL_WINDOW), Ok(()));
        Ok(())
    }

    #[test]
    fn where_a_session_and_all_are_refused_the_wait_is_the_longer_one() -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        let start = Instant::now();
        let ours = session(1);
        wrong_from_new_sessions(&limiter, 10, 5, start);
        for _ in 0..4 {
            limiter.wrong(&ours, start, 0);
        }
        assert_eq!(
            limiter.wrong(&ours, start, 0),
            SetOff {
                session: true,
                all: true,
                latch: false
            }
        );
        assert_eq!(limiter.may_try(&ours, start), refused(3600));
        assert_eq!(limiter.may_try(&session(2), start), refused(3600));
        Ok(())
    }

    /// Thirty wrong passwords in three hours, ten at a time with the hour's refusal
    /// waited out between them. Gives the time of the thirtieth and what it set off.
    fn thirty_wrong(limiter: &StepUpLimiter, start: Instant, now_ms: u64) -> (Instant, SetOff) {
        wrong_from_new_sessions(limiter, 0, 10, start);
        wrong_from_new_sessions(limiter, 10, 10, start + HOUR);
        let last = start + HOUR * 2;
        wrong_from_new_sessions(limiter, 20, 9, last);
        (last, limiter.wrong(&session(29), last, now_ms))
    }

    #[test]
    fn the_thirtieth_wrong_password_in_a_day_latches_until_reset_and_through_a_restart(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        let start = Instant::now();
        assert!(!dir.path().join(LATCH_FILE).exists());

        wrong_from_new_sessions(&limiter, 0, 10, start);
        wrong_from_new_sessions(&limiter, 10, 10, start + HOUR);
        let last = start + HOUR * 2;
        assert_eq!(
            wrong_from_new_sessions(&limiter, 20, 9, last),
            SetOff::default()
        );
        assert!(!limiter.latched(), "twenty-nine is not thirty");
        assert!(!dir.path().join(LATCH_FILE).exists());
        assert_eq!(
            limiter.wrong(&session(29), last, 1_796_000_000_000),
            SetOff {
                session: false,
                all: true,
                latch: true
            }
        );
        assert!(limiter.latched());
        assert!(
            !limiter.wrong(&session(30), last, 5).latch,
            "a latch that is set is not set again"
        );

        for later in [Duration::ZERO, HOUR * 2, HOUR * 48, HOUR * 24 * 365] {
            assert_eq!(
                limiter.may_try(&session(500), last + later),
                refused(LATCHED_RETRY_AFTER_SECS),
                "waiting {later:?} lifts no latch"
            );
        }
        assert_eq!(LATCHED_RETRY_AFTER_SECS, 86_400);

        let on_file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join(LATCH_FILE))?)?;
        assert_eq!(
            on_file,
            serde_json::json!({ "latched": true, "since_ms": 1_796_000_000_000_u64 })
        );

        let restarted = StepUpLimiter::open(dir.path());
        assert!(restarted.latched(), "the latch outlasts a restart");
        assert_eq!(
            restarted.may_try(&session(1), Instant::now()),
            refused(LATCHED_RETRY_AFTER_SECS)
        );

        restarted.reset()?;
        assert!(!restarted.latched());
        assert_eq!(restarted.may_try(&session(1), Instant::now()), Ok(()));
        assert!(
            !StepUpLimiter::open(dir.path()).latched(),
            "and lifted, it stays lifted through the next restart"
        );
        assert!(
            limiter.latched(),
            "a limiter is told of a reset by being reset, not by the file"
        );
        Ok(())
    }

    #[test]
    fn a_reset_forgets_what_was_counted_so_the_next_wrong_password_latches_nothing() -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        let (last, set_off) = thirty_wrong(&limiter, Instant::now(), 0);
        assert!(set_off.latch);

        limiter.reset()?;
        assert!(!limiter.latched());
        assert_eq!(
            limiter.may_try(&session(29), last),
            Ok(()),
            "nor is anybody still refused for the hour"
        );
        assert_eq!(limiter.wrong(&session(29), last, 0), SetOff::default());
        assert!(!limiter.latched());
        assert_eq!(
            wrong_from_new_sessions(&limiter, 600, 8, last),
            SetOff::default(),
            "nine since the reset"
        );
        Ok(())
    }

    #[test]
    fn wrong_passwords_older_than_a_day_do_not_count_toward_the_latch() -> TestResult {
        let start = Instant::now();
        let twenty_seven = |limiter: &StepUpLimiter| {
            wrong_from_new_sessions(limiter, 0, 9, start);
            wrong_from_new_sessions(limiter, 10, 9, start + HOUR * 2);
            wrong_from_new_sessions(limiter, 20, 9, start + HOUR * 4);
        };

        let dir = tempfile::tempdir()?;
        let within_the_day = StepUpLimiter::open(dir.path());
        twenty_seven(&within_the_day);
        let at = start + LATCH_WINDOW - SECOND;
        wrong_from_new_sessions(&within_the_day, 30, 2, at);
        assert!(
            within_the_day.wrong(&session(32), at, 0).latch,
            "thirty within the day"
        );

        let dir = tempfile::tempdir()?;
        let past_the_day = StepUpLimiter::open(dir.path());
        twenty_seven(&past_the_day);
        let at = start + LATCH_WINDOW;
        assert_eq!(
            wrong_from_new_sessions(&past_the_day, 30, 3, at),
            SetOff::default(),
            "the first nine are a day old by now"
        );
        assert!(!past_the_day.latched());
        Ok(())
    }

    #[test]
    fn a_latch_file_that_cannot_be_read_is_a_latch() -> TestResult {
        let garbage = tempfile::tempdir()?;
        std::fs::write(garbage.path().join(LATCH_FILE), b"{ not a latch")?;
        let limiter = StepUpLimiter::open(garbage.path());
        assert!(limiter.latched());
        assert_eq!(
            limiter.may_try(&session(1), Instant::now()),
            refused(LATCHED_RETRY_AFTER_SECS)
        );
        limiter.reset()?;
        assert!(
            !StepUpLimiter::open(garbage.path()).latched(),
            "a reset writes a latch file that reads"
        );

        let other_words = tempfile::tempdir()?;
        std::fs::write(other_words.path().join(LATCH_FILE), br#"{"locked":true}"#)?;
        assert!(
            StepUpLimiter::open(other_words.path()).latched(),
            "a file that says something else is not a latch that is off"
        );

        let a_link = tempfile::tempdir()?;
        let elsewhere = a_link.path().join("elsewhere.json");
        std::fs::write(&elsewhere, br#"{"latched":false,"since_ms":0}"#)?;
        std::os::unix::fs::symlink(&elsewhere, a_link.path().join(LATCH_FILE))?;
        assert!(
            StepUpLimiter::open(a_link.path()).latched(),
            "a link is not followed to a latch that is off"
        );

        let a_directory = tempfile::tempdir()?;
        std::fs::create_dir(a_directory.path().join(LATCH_FILE))?;
        let limiter = StepUpLimiter::open(a_directory.path());
        assert!(limiter.latched());
        assert!(
            limiter.reset().is_err(),
            "a latch that cannot be written off is not off"
        );
        assert!(limiter.latched());

        let off = tempfile::tempdir()?;
        std::fs::write(
            off.path().join(LATCH_FILE),
            br#"{"latched":false,"since_ms":0}"#,
        )?;
        assert!(!StepUpLimiter::open(off.path()).latched());
        Ok(())
    }

    #[test]
    fn a_latch_that_cannot_be_written_holds_while_the_daemon_runs() -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        assert!(!limiter.latched());
        std::fs::create_dir(dir.path().join(LATCH_FILE))?;
        let (last, set_off) = thirty_wrong(&limiter, Instant::now(), 0);
        assert!(set_off.latch);
        assert!(limiter.latched());
        assert_eq!(
            limiter.may_try(&session(1), last + HOUR * 3),
            refused(LATCHED_RETRY_AFTER_SECS)
        );
        assert!(
            limiter.reset().is_err(),
            "and it is not lifted by a reset that cannot be written either"
        );
        assert!(limiter.latched());
        Ok(())
    }

    #[test]
    fn a_session_with_nothing_left_to_count_is_not_kept() -> TestResult {
        let dir = tempfile::tempdir()?;
        let limiter = StepUpLimiter::open(dir.path());
        let start = Instant::now();
        wrong_from_new_sessions(&limiter, 0, 9, start);
        assert_eq!(limiter.counted().by_session.len(), 9);
        limiter.right(&session(0));
        assert_eq!(limiter.counted().by_session.len(), 8);
        assert_eq!(limiter.may_try(&session(1), start + SESSION_WINDOW), Ok(()));
        assert_eq!(
            limiter.counted().by_session.len(),
            0,
            "their wrong passwords are fifteen minutes old"
        );
        assert_eq!(
            limiter.counted().all.len(),
            9,
            "and still count for all, for a day"
        );
        assert_eq!(limiter.may_try(&session(1), start + LATCH_WINDOW), Ok(()));
        assert_eq!(limiter.counted().all.len(), 0);
        Ok(())
    }
}
