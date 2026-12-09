//! In-memory daemon backend for gateway integration tests and local preview.

mod backend;
mod error;
mod identity;
mod mock;
mod plan;
mod read_only;
mod route_table;
mod scope;
mod types;
mod write_gates;

pub use backend::{DaemonBackend, SmdrSubscription, StepUpRequest};
pub use error::{BackendError, ASK_AGAIN_AFTER};
pub use identity::{CallerIdentity, McpTokenIdentity, WebSessionIdentity};
pub use mock::{
    MockDaemon, StatusShownAs, WebCall, APPROVAL_SUBMIT_LIMIT_PER_DAY,
    APPROVAL_SUBMIT_LIMIT_PER_HOUR,
};
pub use plan::{canonical_diff_hash, diff_hash_from_hex, plan_id_from_hex};
pub use read_only::ReadOnlyPbxClient;
pub use route_table::{
    concrete_uri, http_route_mutates_mode_or_profile, mcp_tool_mutates_mode_or_profile, HttpRoute,
    A_PLAN_ID_FOR_TESTS, FORBIDDEN_MODE_PROFILE_PATHS, MCP_APPROVAL_TOOLS, MCP_TOOLS,
    WEB_APPROVAL_APPLY_HTTP_PATHS, WEB_ROUTES,
};
pub use scope::{scopes_for_role, scopes_for_role_on, validate_scopes_for_profile, ScopeSet};
pub use types::{
    ApplyJob, BackupInfo, BackupList, BackupNowRequest, DaemonStatus, FieldValue, JobId, JobState,
    PlanChangeRequest, PlanSummary, ReadFieldsRequest, ReadFieldsResponse,
};
pub use write_gates::prod_profile_write_gates_active;
