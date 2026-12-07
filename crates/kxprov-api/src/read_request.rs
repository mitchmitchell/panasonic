//! Reading one request line, as the daemon does.
//!
//! A line is read in two steps, so that a request that is refused is answered under
//! its own id wherever it has one. First the envelope: is this an object with an `id`?
//! Then the request in it, into the types of its method. A request that names a plan
//! by its whole id and gives something else is told apart from every other request
//! that does not read, by [`PlanId`]'s own parser and never by the text of an error.

use std::fmt;

use serde::Deserialize;

use crate::{NotAPlanId, PlanId, RequestEnvelope};

/// Why a request line was not taken.
#[derive(Debug)]
#[non_exhaustive]
pub enum RequestRefused {
    /// The line is not an envelope: it is not JSON, it is not an object, or it has no
    /// `id` that is a string. There is no id to answer under.
    Envelope(serde_json::Error),
    /// The envelope read. Its request names a plan by its whole id, and what it gives
    /// as `plan_id` is not one.
    PlanId { id: String, refused: NotAPlanId },
    /// The envelope read, and its method or its params did not.
    Request {
        id: String,
        cause: serde_json::Error,
    },
}

impl RequestRefused {
    /// The id of the request that was refused, where the line gave one.
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Envelope(_) => None,
            Self::PlanId { id, .. } | Self::Request { id, .. } => Some(id),
        }
    }
}

impl fmt::Display for RequestRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Envelope(_) => f.write_str("the line is not a request envelope"),
            Self::PlanId { .. } => f.write_str("plan_id is not a plan id"),
            Self::Request { .. } => f.write_str("the request does not read"),
        }
    }
}

impl std::error::Error for RequestRefused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Envelope(cause) | Self::Request { cause, .. } => Some(cause),
            Self::PlanId { refused, .. } => Some(refused),
        }
    }
}

#[derive(Deserialize)]
struct Head {
    id: String,
}

/// The requests that name a plan by its whole id, read so that whatever they give as
/// `plan_id` reads. These are the variants of [`crate::RequestBody`] whose params hold
/// a [`PlanId`]. `submit_approval` is not one of them: its `plan_id` may be a prefix.
#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
enum NamesAPlan {
    ApplyPlan {
        params: ThePlanNamed,
    },
    ApplyStatus {
        params: ThePlanNamed,
    },
    StepUp {
        params: ThePlanNamed,
    },
    #[serde(other)]
    AnotherRequest,
}

#[derive(Deserialize)]
struct ThePlanNamed {
    plan_id: serde_json::Value,
}

/// [`NotAPlanId`] where `line` is a request that names a plan by its whole id and what
/// it gives as `plan_id` is not one.
fn the_plan_id_refused(line: &str) -> Option<NotAPlanId> {
    let named = match serde_json::from_str::<NamesAPlan>(line) {
        Ok(
            NamesAPlan::ApplyPlan { params }
            | NamesAPlan::ApplyStatus { params }
            | NamesAPlan::StepUp { params },
        ) => params.plan_id,
        Ok(NamesAPlan::AnotherRequest) | Err(_) => return None,
    };
    match named {
        serde_json::Value::String(text) => text.parse::<PlanId>().err(),
        _ => Some(NotAPlanId),
    }
}

/// Reads one request line.
///
/// # Errors
///
/// [`RequestRefused::Envelope`] where the line has no id to answer under. Where it has
/// one, [`RequestRefused::PlanId`] for a request that names a plan by something that is
/// not a plan id, and [`RequestRefused::Request`] for any other request that does not
/// read: a method this build does not know, or params that are not that method's.
pub fn read_request(line: &str) -> Result<RequestEnvelope, RequestRefused> {
    let Head { id } = serde_json::from_str(line).map_err(RequestRefused::Envelope)?;
    match serde_json::from_str::<RequestEnvelope>(line) {
        Ok(envelope) => Ok(envelope),
        Err(cause) => Err(match the_plan_id_refused(line) {
            Some(refused) => RequestRefused::PlanId { id, refused },
            None => RequestRefused::Request { id, cause },
        }),
    }
}
