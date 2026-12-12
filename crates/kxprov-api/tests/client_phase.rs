//! How a call to the daemon fails, by when the socket failed: before the request was
//! written ([`ApiError::NotSent`]), after ([`ApiError::Lost`]), or with a line that is
//! not a reply ([`ApiError::Json`]).

use kxprov_api::{ApiClient, ApiError, RequestBody};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A daemon at a new socket in `dir` that takes one connection and does `then` with it.
async fn a_daemon_that<F, Fut>(dir: &std::path::Path, then: F) -> std::path::PathBuf
where
    F: FnOnce(tokio::net::UnixStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    let sock = dir.join("kxprovd.sock");
    let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            then(stream).await;
        }
    });
    sock
}

#[tokio::test]
async fn a_socket_that_is_not_there_is_not_sent_to() -> TestResult {
    let dir = tempfile::tempdir()?;
    let missing = ApiClient::connect(dir.path().join("no-daemon.sock")).await;
    assert!(
        matches!(missing, Err(ApiError::NotSent(ref e)) if e.kind() == std::io::ErrorKind::NotFound),
        "{:?}",
        missing.err()
    );
    Ok(())
}

/// A daemon gone before the request was written: the write fails, and the request
/// reached nothing that could act on it.
#[tokio::test]
async fn a_daemon_gone_before_the_write_is_not_sent_to() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (gone_tx, gone_rx) = tokio::sync::oneshot::channel();
    let sock = a_daemon_that(dir.path(), |stream| async move {
        drop(stream);
        let _ = gone_tx.send(());
    })
    .await;
    let mut client = ApiClient::connect(&sock).await?;
    gone_rx.await?;
    let called = client.call(RequestBody::Status).await;
    assert!(
        matches!(called, Err(ApiError::NotSent(_))),
        "{:?}",
        called.err()
    );
    Ok(())
}

/// A daemon that read the request and closed without a reply: the reply is lost, as
/// an end of the stream, and never a line that does not parse.
#[tokio::test]
async fn a_daemon_that_reads_and_closes_loses_the_reply_and_it_is_no_json_error() -> TestResult {
    let dir = tempfile::tempdir()?;
    let sock = a_daemon_that(dir.path(), |stream| async move {
        let mut lines = BufReader::new(stream).lines();
        let _request = lines.next_line().await;
    })
    .await;
    let mut client = ApiClient::connect(&sock).await?;
    let called = client.call(RequestBody::Status).await;
    assert!(
        matches!(called, Err(ApiError::Lost(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
        "{:?}",
        called.err()
    );
    Ok(())
}

/// A reply cut off before its newline by the end of the connection is a reply lost,
/// not a line that does not parse: the daemon read the request.
#[tokio::test]
async fn a_reply_cut_off_before_its_newline_is_lost() -> TestResult {
    let dir = tempfile::tempdir()?;
    let sock = a_daemon_that(dir.path(), |stream| async move {
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let _request = lines.next_line().await;
        let _ = write.write_all(br#"{"id":"1","ok":true"#).await;
    })
    .await;
    let mut client = ApiClient::connect(&sock).await?;
    let called = client.call(RequestBody::Status).await;
    assert!(
        matches!(&called, Err(ApiError::Lost(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
        "{:?}",
        called.err()
    );
    Ok(())
}

/// A line that came back and is not a reply is the one [`ApiError::Json`].
#[tokio::test]
async fn a_line_that_is_not_a_reply_is_json() -> TestResult {
    let dir = tempfile::tempdir()?;
    let sock = a_daemon_that(dir.path(), |stream| async move {
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let _request = lines.next_line().await;
        let _ = write.write_all(b"not a reply\n").await;
        let _ = lines.next_line().await;
    })
    .await;
    let mut client = ApiClient::connect(&sock).await?;
    let called = client.call(RequestBody::Status).await;
    assert!(
        matches!(called, Err(ApiError::Json(_))),
        "{:?}",
        called.err()
    );
    Ok(())
}

/// A request reaches the daemon as a whole line, ended by its newline: the daemon
/// reads it as one line and parses it. Without the newline the daemon would wait on
/// the line and the client on the reply, so the call is timed, and a hang fails.
#[tokio::test]
async fn a_request_reaches_the_daemon_as_a_whole_line() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (line_tx, line_rx) = tokio::sync::oneshot::channel();
    let sock = a_daemon_that(dir.path(), |stream| async move {
        let mut lines = BufReader::new(stream).lines();
        let _ = line_tx.send(lines.next_line().await.ok().flatten());
    })
    .await;
    let mut client = ApiClient::connect(&sock).await?;
    let in_time = std::time::Duration::from_secs(5);
    let _ = tokio::time::timeout(in_time, client.call(RequestBody::Status)).await?;
    let line = tokio::time::timeout(in_time, line_rx)
        .await??
        .ok_or("no line was read")?;
    let sent: serde_json::Value = serde_json::from_str(&line)?;
    assert_eq!(sent["id"], "1");
    Ok(())
}
