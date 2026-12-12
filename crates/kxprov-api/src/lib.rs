//! Unix-socket API types and client for [`kxprovd`](../../kxprovd/README.md).
//!
//! v2.3: per-plan [`Approval`] (no daemon-wide arm), immutable plans tied to [`TokenId`],
//! [`PlanId`] + [`DiffHash`] + [`Profile`]; daemon enforces scope from SO_PEERCRED.

mod apply_status;
pub mod bounded_read;
mod client;
mod error_code;
mod ids;
mod job_code;
mod paths;
mod plan_hash;
mod protocol;
mod read_request;
mod smdr;
mod smdr_relay;
mod step_up;
mod surface;
mod tokens;
mod types;

pub use apply_status::{
    ApplyEnd, ApplyGates, ApplyJobState, ApplyJobStatus, ApplyStatusParams, ApplyStatusResult,
    ApprovalState, ApprovalStatus, B0Backup, B0Expected, B0Refusal, GateRefusal, PlanStatus,
};
pub use client::{ApiClient, ApiError, SmdrEventStream};
pub use error_code::{ApiErrorCode, Audience};
pub use ids::{
    Approval, DiffHash, NotAPlanId, NotASessionHash, PlanId, Profile, SessionHash, TokenId,
    WebApprover, PLAN_ID_HEX_DIGITS, SESSION_HASH_HEX_DIGITS, SESSION_HASH_SHOWN_HEX_DIGITS,
};
pub use job_code::{JobErrorCode, PlanRefused};
pub use paths::{
    goliath_dir, mode_counter_path, production_layout, profile_data_dir, profile_dir_name,
    profile_epoch_counter_path, resolve_profile_data_dir, sim_passed_path, ADMIN_PASSWORD_HASH,
    DAEMON_ETC_CONFIG, DAEMON_RUNTIME_DIR, DAEMON_SOCKET, DATA_DIR, EPOCH_DIR_NAME,
    GATEWAY_RUNTIME_DIR, GATEWAY_WEB_SERVE_SOCKET, MODE_COUNTER, SIM_PASSED_JSON, TOKENS_JSON,
};
pub use plan_hash::{diff_hash, CanonicalPlan, CanonicalWrite};
pub use protocol::*;
pub use read_request::{read_request, RequestRefused};
pub use smdr::{
    CallDirection, CtsStatus, DownReason, GapWindow, PortModeView, QueryLimit, SmdrAlert,
    SmdrAlertKind, SmdrAlertState, SmdrApiError, SmdrCallView, SmdrCounters, SmdrCursor, SmdrPage,
    SmdrQueryParams, SmdrStatus, SmdrStreamEvent, SmdrSubscribed, DEFAULT_RANGE_MS, GAP_TRACKING,
    MAX_RANGE_DAYS, MCP_QUERY_LIMIT_MAX, QUERY_LIMIT_DEFAULT, QUERY_LIMIT_MAX, SMDR_BUS_CAPACITY,
    SMDR_HEARTBEAT_SECS, SMDR_STREAMS_PER_SESSION,
};
pub use smdr_relay::{spawn_smdr_relay, spawn_smdr_relay_with_alerts, SMDR_RELAY_BUFFER};
pub use step_up::{
    CarriedApprovalGrant, CarriedGrant, GrantToken, StepUpParams, StepUpPassword, StepUpPurpose,
    StepUpResetResult, StepUpResult, WebApply, WebApplyOff, TYPED_PREFIX_HEX_DIGITS,
};
pub use surface::*;
pub use tokens::{
    gateway_token_of, hash_bearer_secret, token_id_is_reserved, validate_tokens_file, GatewayToken,
    TokenEntry, TokenValidationError, TokensFile, TOKEN_JOBS_PER_MINUTE, TOKEN_QUEUE_DEPTH_MAX,
};
pub use types::*;
