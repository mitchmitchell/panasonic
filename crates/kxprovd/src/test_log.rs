//! Log capture for this crate's unit tests.

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keeps one dispatcher that does nothing registered for as long as the tests run, so
/// that a capture is never the only dispatcher registered. While only one is
/// registered, `tracing` works out a new callsite's interest from the default of
/// whichever thread meets the callsite first, and a test thread with no subscriber
/// answers "never". That answer is cached for the callsite, and the thread that is
/// capturing then loses the event. With more than one registered, `tracing` asks every
/// one of them. One kept dispatcher is enough for that, and it has to stay alive: a
/// dispatcher that has been dropped no longer counts.
fn a_capture_is_never_the_only_dispatcher() {
    static KEPT: OnceLock<tracing::Dispatch> = OnceLock::new();
    KEPT.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
}

/// What `run` logs on this thread, as text without timestamps or colours.
pub(crate) fn logged<T>(run: impl FnOnce() -> T) -> (T, String) {
    a_capture_is_never_the_only_dispatcher();
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    let ran = tracing::subscriber::with_default(subscriber, run);
    let text = String::from_utf8_lossy(&lines.0.lock().unwrap_or_else(PoisonError::into_inner))
        .into_owned();
    (ran, text)
}
