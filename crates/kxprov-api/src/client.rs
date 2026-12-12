use crate::{RequestBody, RequestEnvelope, Response, ResponseResult};
use std::path::Path;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// How a call to the daemon failed.
///
/// A failure of the socket is told by when it came, since that says what the daemon
/// may have done: [`ApiError::NotSent`] before the whole request was written, so no
/// daemon could act on it, and [`ApiError::Lost`] after, so it may have been carried
/// out. [`ApiError::Json`] is only a line that came back and did not parse.
#[derive(Debug, Error)]
pub enum ApiError {
    /// The socket could not be connected to, or the request could not be written:
    /// nothing reached a daemon that could act on it.
    #[error("not sent: {0}")]
    NotSent(std::io::Error),
    /// The request was written, and no reply came: the socket failed while it was
    /// read, or closed (`UnexpectedEof`). The daemon may have carried it out.
    #[error("reply lost: {0}")]
    Lost(std::io::Error),
    /// A line came back and is not a reply, or the request could not be made one.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("api {code}: {message}")]
    Remote {
        code: String,
        message: String,
        /// How long the daemon says to wait, where the refusal lifts by waiting.
        retry_after_secs: Option<u64>,
    },
    /// A reply came back under another id than the request's.
    #[error("a reply to another request")]
    IdMismatch,
    /// A reply came back whole, of a kind the request does not answer with.
    #[error("a reply of another kind")]
    WrongResultKind,
}

impl ApiError {
    /// The kind of the socket's failure, for [`ApiError::NotSent`] and
    /// [`ApiError::Lost`]: what may be logged of it, since the kind holds nothing of
    /// what was sent or received.
    pub fn io_kind(&self) -> Option<std::io::ErrorKind> {
        match self {
            Self::NotSent(e) | Self::Lost(e) => Some(e.kind()),
            Self::Json(_) | Self::Remote { .. } | Self::IdMismatch | Self::WrongResultKind => None,
        }
    }
}

/// Whether what `read_line` gave, `read` bytes into `line`, is a whole line to take: one
/// ended by its newline. A reply cut off by the end of the connection is a reply lost,
/// not a reply that does not parse, since the daemon may have carried out the request.
fn is_a_whole_reply(read: usize, line: &str) -> bool {
    read > 0 && line.ends_with('\n')
}

pub struct ApiClient {
    write: tokio::net::unix::OwnedWriteHalf,
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    next_id: u64,
}

impl ApiClient {
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, ApiError> {
        let stream = UnixStream::connect(path).await.map_err(ApiError::NotSent)?;
        let (read, write) = stream.into_split();
        Ok(Self {
            write,
            reader: BufReader::new(read),
            next_id: 1,
        })
    }

    pub async fn call(&mut self, body: RequestBody) -> Result<ResponseResult, ApiError> {
        self.call_auth(body, None).await
    }

    pub async fn call_auth(
        &mut self,
        body: RequestBody,
        auth: Option<crate::RequestAuth>,
    ) -> Result<ResponseResult, ApiError> {
        self.call_auth_audit(body, auth, None).await
    }

    pub async fn call_auth_audit(
        &mut self,
        body: RequestBody,
        auth: Option<crate::RequestAuth>,
        audit: Option<String>,
    ) -> Result<ResponseResult, ApiError> {
        let id = format!("{}", self.next_id);
        self.next_id += 1;
        let env = RequestEnvelope {
            id: id.clone(),
            auth,
            audit,
            body,
        };
        let mut line = serde_json::to_string(&env)?;
        line.push('\n');
        self.write
            .write_all(line.as_bytes())
            .await
            .map_err(ApiError::NotSent)?;
        self.write.flush().await.map_err(ApiError::NotSent)?;

        let mut buf = String::new();
        let read = self
            .reader
            .read_line(&mut buf)
            .await
            .map_err(ApiError::Lost)?;
        if !is_a_whole_reply(read, &buf) {
            return Err(ApiError::Lost(std::io::ErrorKind::UnexpectedEof.into()));
        }
        let resp: Response = serde_json::from_str(buf.trim())?;
        if resp.id != id {
            return Err(ApiError::IdMismatch);
        }
        resp.into_result().map_err(|e| ApiError::Remote {
            code: e.code,
            message: e.message,
            retry_after_secs: e.retry_after_secs,
        })
    }
}

/// A connection turned into a call-log event stream by [`ApiClient::subscribe_smdr`].
pub struct SmdrEventStream {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    _write: tokio::net::unix::OwnedWriteHalf,
    line: String,
}

impl SmdrEventStream {
    /// Next event, or `Ok(None)` when the daemon closed the stream.
    pub async fn next_event(&mut self) -> Result<Option<crate::SmdrStreamEvent>, ApiError> {
        self.line.clear();
        let read = self
            .reader
            .read_line(&mut self.line)
            .await
            .map_err(ApiError::Lost)?;
        if read == 0 {
            return Ok(None);
        }
        if !is_a_whole_reply(read, &self.line) {
            return Err(ApiError::Lost(std::io::ErrorKind::UnexpectedEof.into()));
        }
        Ok(Some(serde_json::from_str(self.line.trim())?))
    }
}

impl ApiClient {
    /// Sends `SmdrSubscribe` and hands the connection over to the event stream it becomes.
    pub async fn subscribe_smdr(
        mut self,
        since_id: Option<i64>,
        auth: Option<crate::RequestAuth>,
        audit: Option<String>,
    ) -> Result<(crate::SmdrSubscribed, SmdrEventStream), ApiError> {
        match self
            .call_auth_audit(RequestBody::SmdrSubscribe { since_id }, auth, audit)
            .await?
        {
            ResponseResult::SmdrSubscribed(ack) => Ok((
                ack,
                SmdrEventStream {
                    reader: self.reader,
                    _write: self.write,
                    line: String::new(),
                },
            )),
            _not_a_subscription_ack => Err(ApiError::WrongResultKind),
        }
    }
}
