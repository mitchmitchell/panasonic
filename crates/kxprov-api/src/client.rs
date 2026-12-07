use crate::{RequestBody, RequestEnvelope, Response, ResponseResult};
use std::path::Path;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("api {code}: {message}")]
    Remote {
        code: String,
        message: String,
        /// How long the daemon says to wait, where the refusal lifts by waiting.
        retry_after_secs: Option<u64>,
    },
    #[error("unexpected response")]
    Unexpected,
}

pub struct ApiClient {
    write: tokio::net::unix::OwnedWriteHalf,
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    next_id: u64,
}

impl ApiClient {
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, ApiError> {
        let stream = UnixStream::connect(path).await?;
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
        let line = serde_json::to_string(&env)?;
        self.write.write_all(line.as_bytes()).await?;
        self.write.write_all(b"\n").await?;
        self.write.flush().await?;

        let mut buf = String::new();
        self.reader.read_line(&mut buf).await?;
        let resp: Response = serde_json::from_str(buf.trim())?;
        if resp.id != id {
            return Err(ApiError::Unexpected);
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
        if self.reader.read_line(&mut self.line).await? == 0 {
            return Ok(None);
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
            _not_a_subscription_ack => Err(ApiError::Unexpected),
        }
    }
}
