//! The answer to a request the daemon refused only because what it read was changing
//! as it read.
//!
//! Such a refusal is not the caller's fault and is not a fault of the daemon: the same
//! request may be sent again a moment later. It is answered 503 with `Retry-After`,
//! and never as a bad request. Which refusals these are is said in one place,
//! [`BackendError::ask_again_after`].
//!
//! The first of them is `apply_status_busy`. No page asks for a plan's apply status
//! yet. The page that applies a plan will ask for it again and again, and answers
//! through here.

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use kxprov_mock::BackendError;

/// What is said to a person or a script that is told to ask again.
pub const ASK_AGAIN_MESSAGE: &str = "That changed while it was being read. Ask again in a moment.";

/// The response to `err` where [`BackendError::ask_again_after`] says to ask again:
/// 503, with `Retry-After` in whole seconds. `None` for every other error, which its
/// handler answers as it does.
pub fn ask_again(err: &BackendError) -> Option<Response> {
    let wait = err.ask_again_after()?;
    Some(
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, wait.as_secs().to_string())],
            ASK_AGAIN_MESSAGE,
        )
            .into_response(),
    )
}

#[cfg(test)]
mod tests {
    use super::{ask_again, ASK_AGAIN_MESSAGE};
    use axum::http::{header, StatusCode};
    use http_body_util::BodyExt;
    use kxprov_mock::BackendError;

    #[tokio::test]
    async fn a_plan_that_would_not_hold_still_is_answered_503_with_retry_after_and_not_400(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let answer = ask_again(&BackendError::ApplyStatusBusy).ok_or("no answer")?;
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            answer
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let body = answer.into_body().collect().await?.to_bytes();
        assert_eq!(body, ASK_AGAIN_MESSAGE.as_bytes());
        Ok(())
    }

    #[test]
    fn an_error_that_would_come_again_is_not_answered_here() {
        for stays in [
            BackendError::PlanNotFound,
            BackendError::UnexpectedReply,
            BackendError::DaemonUnreachable,
            BackendError::ReplyLost,
            BackendError::ForbiddenScope,
            BackendError::PbxTransport,
        ] {
            assert!(ask_again(&stays).is_none(), "{stays:?}");
        }
    }
}
