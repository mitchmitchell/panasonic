//! One check of the web login password at a time.
//!
//! Checking a password does the work of an argon2 hash, with the memory and the time
//! the hash names. On the small host the daemon runs on, two at once would be most of
//! what it has. So one check runs at a time, on a thread that may block and never on
//! the runtime's own, and a few more may wait their turn. A check that would have to
//! wait behind those is told so at once: it is not queued.
//!
//! A check that has begun keeps its turn and its place until its work is done, also
//! where whoever asked has gone away meanwhile: an abandoned check never runs beside
//! the next one, and is counted for as long as it runs.
//!
//! What is done in a turn is for the caller to say ([`PasswordGate::in_turn`]), so that
//! what has to be decided just before a check, and what has to be counted just after
//! it, happen in the same turn and one check at a time. [`check_now`] is the check.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::admin_hash::{AdminHash, NoAdminHash};

/// How many checks may wait while one runs.
pub const CHECKS_WAITING_MAX: usize = 2;

/// What a check of a password came to.
#[derive(Debug)]
pub enum Checked {
    /// It is the web login password.
    Right,
    /// It is not.
    Wrong,
    /// There is no hash to check it against. This is not a wrong password.
    NoHash(NoAdminHash),
}

/// Checks `password` against the hash in the file at `hash_file`, as the file is now.
///
/// This does the work of an argon2 hash and takes as long. It is for a turn of the
/// [`PasswordGate`] and for nowhere else.
pub fn check_now(hash_file: &Path, password: &str) -> Checked {
    match AdminHash::read(hash_file) {
        Ok(hash) if hash.accepts(password) => Checked::Right,
        Ok(_) => Checked::Wrong,
        Err(none) => Checked::NoHash(none),
    }
}

/// What became of work that asked for a turn.
#[derive(Debug)]
pub enum Turn<T> {
    /// Its turn came, and this is what it came to.
    Done(T),
    /// One check runs and [`CHECKS_WAITING_MAX`] wait. The work was not begun.
    Busy,
    /// The work did not finish. Nothing is known of what it would have come to.
    Failed,
}

/// The one place a password is checked.
pub struct PasswordGate {
    one_at_a_time: Arc<Semaphore>,
    /// The checks that run or wait.
    in_the_gate: Arc<AtomicUsize>,
}

impl Default for PasswordGate {
    fn default() -> Self {
        Self {
            one_at_a_time: Arc::new(Semaphore::new(1)),
            in_the_gate: Arc::new(AtomicUsize::new(0)),
        }
    }
}

/// A place among the checks that run or wait, given back when it is dropped.
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl PasswordGate {
    pub fn new() -> Self {
        Self::default()
    }

    fn a_place(&self) -> Option<Place> {
        let before = self.in_the_gate.fetch_add(1, Ordering::SeqCst);
        let place = Place(Arc::clone(&self.in_the_gate));
        (before <= CHECKS_WAITING_MAX).then_some(place)
    }

    /// Does `work` when its turn comes, on a thread that may block, and gives what it
    /// came to. [`Turn::Busy`] at once, with `work` never begun, where one check runs
    /// and [`CHECKS_WAITING_MAX`] already wait.
    pub async fn in_turn<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Turn<T> {
        let Some(place) = self.a_place() else {
            return Turn::Busy;
        };
        let Ok(turn) = Arc::clone(&self.one_at_a_time).acquire_owned().await else {
            return Turn::Failed;
        };
        let done = tokio::task::spawn_blocking(move || {
            let answer = work();
            drop(turn);
            drop(place);
            answer
        });
        done.await.map_or(Turn::Failed, Turn::Done)
    }

    #[cfg(test)]
    fn running_or_waiting(&self) -> usize {
        self.in_the_gate.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::{PasswordGate, Turn, CHECKS_WAITING_MAX};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const LONG: Duration = Duration::from_secs(20);

    /// Counts how many pieces of work run at once, and remembers the most.
    #[derive(Default)]
    struct AtOnce {
        now: AtomicUsize,
        most: AtomicUsize,
    }

    impl AtOnce {
        fn enter(&self) {
            let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
        }

        fn leave(&self) {
            self.now.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Work that says it has started, waits to be let go, and says whether both went
    /// well.
    fn held(
        at_once: &Arc<AtOnce>,
    ) -> (
        impl FnOnce() -> bool + Send + 'static,
        mpsc::Receiver<()>,
        mpsc::Sender<()>,
    ) {
        let (started, has_started) = mpsc::channel();
        let (let_go, go) = mpsc::channel::<()>();
        let at_once = Arc::clone(at_once);
        let work = move || {
            at_once.enter();
            let said = started.send(());
            let gone = go.recv_timeout(LONG);
            at_once.leave();
            said.is_ok() && gone.is_ok()
        };
        (work, has_started, let_go)
    }

    async fn until(what: &str, mut is_so: impl FnMut() -> bool) -> TestResult {
        let deadline = tokio::time::Instant::now() + LONG;
        while !is_so() {
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("never came: {what}").into());
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_check_runs_two_wait_and_one_more_is_told_busy_without_being_run() -> TestResult {
        assert_eq!(CHECKS_WAITING_MAX, 2);
        let gate = Arc::new(PasswordGate::new());
        let at_once = Arc::new(AtOnce::default());
        let mut checks = Vec::new();
        let mut started = Vec::new();
        let mut let_go = Vec::new();
        for _ in 0..3 {
            let (work, has_started, go) = held(&at_once);
            let gate = Arc::clone(&gate);
            checks.push(tokio::spawn(async move { gate.in_turn(work).await }));
            started.push(has_started);
            let_go.push(go);
        }
        until("three in the gate", || gate.running_or_waiting() == 3).await?;
        until("one of them running", || {
            at_once.now.load(Ordering::SeqCst) == 1
        })
        .await?;

        let was_run = Arc::new(AtomicBool::new(false));
        let ran = Arc::clone(&was_run);
        let one_more = tokio::time::timeout(
            LONG,
            gate.in_turn(move || ran.store(true, Ordering::SeqCst)),
        )
        .await?;
        assert!(matches!(one_more, Turn::Busy), "{one_more:?}");
        assert!(!was_run.load(Ordering::SeqCst));
        assert_eq!(
            gate.running_or_waiting(),
            3,
            "the one that was told busy took no place"
        );

        for go in &let_go {
            go.send(())?;
        }
        for check in checks {
            let answer = check.await?;
            assert!(matches!(answer, Turn::Done(true)), "{answer:?}");
        }
        assert_eq!(
            at_once.most.load(Ordering::SeqCst),
            1,
            "never more than one at once"
        );
        assert_eq!(gate.running_or_waiting(), 0);
        for has_started in started {
            assert!(has_started.try_recv().is_ok(), "each of the three was run");
        }

        let after = gate.in_turn(|| 7).await;
        assert!(
            matches!(after, Turn::Done(7)),
            "the gate takes a check again: {after:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_check_whose_asker_went_away_keeps_its_turn_and_its_place_until_its_work_is_done(
    ) -> TestResult {
        let gate = Arc::new(PasswordGate::new());
        let at_once = Arc::new(AtOnce::default());
        let (work, has_started, let_go) = held(&at_once);
        let abandoned = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.in_turn(work).await })
        };
        until("the first to run", || has_started.try_recv().is_ok()).await?;
        abandoned.abort();
        assert!(abandoned.await.is_err(), "nobody waits for its answer now");
        assert_eq!(gate.running_or_waiting(), 1, "it runs, and is counted");

        let (next, next_started, next_go) = held(&at_once);
        let waiting = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.in_turn(next).await })
        };
        until("the next in the gate", || gate.running_or_waiting() == 2).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            next_started.try_recv().is_err(),
            "the work of the one that was abandoned is not done, and the next has not begun"
        );

        let_go.send(())?;
        until("the next to run", || next_started.try_recv().is_ok()).await?;
        next_go.send(())?;
        let answer = waiting.await?;
        assert!(matches!(answer, Turn::Done(true)), "{answer:?}");
        assert_eq!(at_once.most.load(Ordering::SeqCst), 1);
        assert_eq!(gate.running_or_waiting(), 0);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_that_stops_waiting_gives_its_place_to_another() -> TestResult {
        let gate = Arc::new(PasswordGate::new());
        let at_once = Arc::new(AtOnce::default());
        let (work, has_started, let_go) = held(&at_once);
        let running = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.in_turn(work).await })
        };
        until("the first to run", || has_started.try_recv().is_ok()).await?;
        let mut waiting = Vec::new();
        for _ in 0..CHECKS_WAITING_MAX {
            let gate = Arc::clone(&gate);
            waiting.push(tokio::spawn(async move { gate.in_turn(|| 2).await }));
        }
        until("two waiting", || gate.running_or_waiting() == 3).await?;
        let full = tokio::time::timeout(LONG, gate.in_turn(|| 0)).await?;
        assert!(matches!(full, Turn::Busy), "{full:?}");

        if let Some(gone) = waiting.pop() {
            gone.abort();
        }
        until("a place free", || gate.running_or_waiting() == 2).await?;
        let taken = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.in_turn(|| 3).await })
        };
        until("the place taken", || gate.running_or_waiting() == 3).await?;

        let_go.send(())?;
        assert!(matches!(running.await?, Turn::Done(true)));
        assert!(matches!(taken.await?, Turn::Done(3)));
        for check in waiting {
            assert!(matches!(check.await?, Turn::Done(2)));
        }
        assert_eq!(gate.running_or_waiting(), 0);
        Ok(())
    }

    /// Needs `test_util`, which is there only with the `test-util` feature.
    #[cfg(feature = "test-util")]
    mod by_the_file_as_it_is {
        use super::super::{check_now, Checked};
        use super::TestResult;

        fn hash_of(password: &str) -> Result<String, Box<dyn std::error::Error>> {
            use argon2::password_hash::{PasswordHasher, SaltString};
            let cheap = argon2::Params::new(16, 1, 1, None).map_err(|e| e.to_string())?;
            let argon2id =
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, cheap);
            let salt = SaltString::encode_b64(b"a salt for tests").map_err(|e| e.to_string())?;
            Ok(argon2id
                .hash_password(password.as_bytes(), &salt)
                .map_err(|e| e.to_string())?
                .to_string())
        }

        #[test]
        fn a_password_is_right_or_wrong_by_the_file_as_it_is_and_no_file_is_neither() -> TestResult
        {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("admin-password.hash");

            let with_no_file = check_now(&path, "the password");
            assert!(
                matches!(with_no_file, Checked::NoHash(_)),
                "{with_no_file:?}"
            );

            crate::test_util::replace_file_by_rename(
                &path,
                hash_of("the password")?.as_bytes(),
                0o600,
            )?;
            let right = check_now(&path, "the password");
            assert!(matches!(right, Checked::Right), "{right:?}");
            let wrong = check_now(&path, "another");
            assert!(matches!(wrong, Checked::Wrong), "{wrong:?}");

            crate::test_util::replace_file_by_rename(&path, hash_of("another")?.as_bytes(), 0o600)?;
            let changed = check_now(&path, "another");
            assert!(matches!(changed, Checked::Right), "{changed:?}");
            let the_old_one = check_now(&path, "the password");
            assert!(matches!(the_old_one, Checked::Wrong), "{the_old_one:?}");

            crate::test_util::replace_file_by_rename(&path, hash_of("another")?.as_bytes(), 0o644)?;
            let badly_moded = check_now(&path, "another");
            assert!(
                matches!(badly_moded, Checked::NoHash(_)),
                "a file others can read is no hash, and is not a wrong password: {badly_moded:?}"
            );
            Ok(())
        }
    }
}
