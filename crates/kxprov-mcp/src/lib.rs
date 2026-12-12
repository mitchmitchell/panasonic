use std::borrow::Cow;
use std::sync::Arc;

use kxprov_api::{
    ApplyApprovalRequiredResult, CallDirection, JobRef, Profile, QueryLimit, SmdrCursor,
    SmdrQueryParams, TokenId,
};
use kxprov_mock::{diff_hash_from_hex, plan_id_from_hex};
use kxprov_mock::{
    BackendError, BackupNowRequest, CallerIdentity, DaemonBackend, JobId, McpTokenIdentity,
    PlanChangeRequest, ReadFieldsRequest, ScopeSet,
};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, ErrorCode, ErrorData, ListToolsResult, ServerCapabilities,
    ServerInfo, Tool,
};
use rmcp::service::RequestContext;
use rmcp::tool;
use rmcp::tool_handler;
use rmcp::tool_router;
use rmcp::RoleServer;
use rmcp::ServerHandler;
use schemars::JsonSchema;
use serde::Deserialize;

tokio::task_local! {
    pub static MCP_CALLER: CallerIdentity;
}

#[derive(Clone)]
pub struct KxMcpServer {
    backend: Arc<dyn DaemonBackend>,
    tool_router: ToolRouter<Self>,
}

impl KxMcpServer {
    pub fn new(backend: Arc<dyn DaemonBackend>) -> Self {
        Self {
            backend,
            tool_router: Self::tool_router(),
        }
    }

    /// Tool names registered on this server (for route-table contract tests).
    pub fn registered_tool_names(&self) -> Vec<String> {
        self.tool_router
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect()
    }

    fn caller() -> Result<CallerIdentity, ErrorData> {
        MCP_CALLER.try_with(|c| c.clone()).map_err(|_| ErrorData {
            code: ErrorCode::INVALID_REQUEST,
            message: Cow::Borrowed("missing MCP identity"),
            data: None,
        })
    }

    /// Whether `tools/list` should expose a tool for the given MCP token scopes.
    pub fn tool_visible_for_scopes(tool_name: &str, scopes: &ScopeSet) -> bool {
        match tool_name {
            "apply_plan" | "rollback" => scopes.allows_write(),
            "submit_approval" => scopes.allows_approve(),
            "backup_now" | "plan_change" => scopes.allows_plan(),
            "read_fields" | "list_backups" | "status" => scopes.allows_read(),
            "smdr_query" | "smdr_status" => scopes.allows_call_log(),
            _ => false,
        }
    }

    fn filter_tools_by_scopes(tools: Vec<Tool>, scopes: &ScopeSet) -> Vec<Tool> {
        tools
            .into_iter()
            .filter(|t| Self::tool_visible_for_scopes(t.name.as_ref(), scopes))
            .collect()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct BackupNowToolParams {
    /// A label for the backup file: at most 30 bytes of printable ASCII.
    /// Not for secrets. Leave it out for the default label.
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PlanChangeParams {
    table: u8,
    record: u16,
    field: String,
    value: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ReadFieldsParams {
    table: u8,
    record: u16,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ApplyPlanParams {
    plan_id: String,
    diff_hash: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SubmitApprovalParams {
    plan_id: String,
    diff_hash: String,
    profile: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum SmdrDirectionParam {
    Incoming,
    Outgoing,
}

/// Call-log query. Times are Unix milliseconds; the window is `[since_ms, until_ms)`.
#[derive(Debug, Deserialize, JsonSchema)]
struct SmdrQueryToolParams {
    /// Window start; defaults to 24 hours before `until_ms`.
    since_ms: Option<i64>,
    /// Window end (exclusive); defaults to now.
    until_ms: Option<i64>,
    /// Extension label to match exactly.
    ext: Option<String>,
    direction: Option<SmdrDirectionParam>,
    /// Page size, 1 to 100; defaults to 50.
    limit: Option<u16>,
    /// `next` value from the previous page.
    cursor: Option<String>,
}

impl SmdrQueryToolParams {
    fn into_query(self, now_ms: i64) -> Result<SmdrQueryParams, BackendError> {
        let limit = match self.limit {
            Some(n) => QueryLimit::mcp(n).map_err(BackendError::CallLog)?,
            None => QueryLimit::default(),
        };
        let cursor = self
            .cursor
            .as_deref()
            .map(SmdrCursor::decode)
            .transpose()
            .map_err(BackendError::CallLog)?;
        Ok(SmdrQueryParams {
            ext: self.ext,
            direction: self.direction.map(|d| match d {
                SmdrDirectionParam::Incoming => CallDirection::Incoming,
                SmdrDirectionParam::Outgoing => CallDirection::Outgoing,
            }),
            limit,
            cursor,
            ..SmdrQueryParams::with_defaults(self.since_ms, self.until_ms, now_ms)
        })
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct RollbackParams {
    job_id: String,
}

#[tool_router]
impl KxMcpServer {
    #[tool(description = "Daemon status")]
    async fn status(&self) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        let status = self.backend.status(&caller).await.map_err(api_err)?;
        Ok(text_json(status))
    }

    #[tool(description = "List backups")]
    async fn list_backups(&self) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        let list = self.backend.list_backups(&caller).await.map_err(api_err)?;
        Ok(text_json(list))
    }

    #[tool(
        description = "Take a backup (plan scope). An optional note is written into the backup file as its label. A note is stored in the clear, in the file and in its off-site copy: never put a password or any other secret in it. A note that is not a label is refused, and no backup is taken. If a backup of the same tables is already stored, that file is kept with the label it has and the note is not applied. `label` in the reply is the label the stored file holds: compare it with the note to see whether the note was applied."
    )]
    async fn backup_now(
        &self,
        Parameters(params): Parameters<BackupNowToolParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        let info = self
            .backend
            .backup_now(&caller, BackupNowRequest { note: params.note })
            .await
            .map_err(api_err)?;
        Ok(text_json(info))
    }

    #[tool(description = "Read table fields")]
    async fn read_fields(
        &self,
        Parameters(params): Parameters<ReadFieldsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        let resp = self
            .backend
            .read_fields(
                &caller,
                ReadFieldsRequest {
                    table: params.table,
                    record: params.record,
                },
            )
            .await
            .map_err(api_err)?;
        Ok(text_json(resp))
    }

    #[tool(description = "Plan a dry-run change")]
    async fn plan_change(
        &self,
        Parameters(params): Parameters<PlanChangeParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        let summary = self
            .backend
            .plan_change(
                &caller,
                PlanChangeRequest {
                    table: params.table,
                    record: params.record,
                    field: params.field,
                    new_value: params.value,
                    base_bytes: Vec::new(),
                    new_bytes: Vec::new(),
                },
            )
            .await
            .map_err(api_err)?;
        Ok(text_json(summary))
    }

    #[tool(description = "Apply a plan (prod profile requires MCP approval)")]
    async fn apply_plan(
        &self,
        Parameters(params): Parameters<ApplyPlanParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        let plan_id = plan_id_from_hex(&params.plan_id).map_err(api_err)?;
        let diff_hash = diff_hash_from_hex(&params.diff_hash).map_err(api_err)?;
        match self.backend.apply_plan(&caller, plan_id, diff_hash).await {
            Ok(job) => Ok(text_json(JobRef {
                job_id: job.job_id.0,
            })),
            Err(BackendError::ApprovalRequired(body)) => {
                Ok(text_json(ApplyApprovalRequiredResult {
                    plan_id: body.plan_id,
                    diff_hash: body.diff_hash,
                    status: body.status,
                }))
            }
            Err(e) => Err(api_err(e)),
        }
    }

    #[tool(
        description = "Submit approval (approve scope; plan id or 8-hex prefix, diff_hash, profile)"
    )]
    async fn submit_approval(
        &self,
        Parameters(params): Parameters<SubmitApprovalParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        let diff_hash = diff_hash_from_hex(&params.diff_hash).map_err(api_err)?;
        let profile = parse_profile(&params.profile).map_err(api_err)?;
        let approval = self
            .backend
            .submit_approval(&caller, &params.plan_id, diff_hash, profile)
            .await
            .map_err(api_err)?;
        Ok(text_json(approval))
    }

    #[tool(description = "Rollback a job (write scope)")]
    async fn rollback(
        &self,
        Parameters(params): Parameters<RollbackParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        let job = self
            .backend
            .rollback(&caller, JobId(params.job_id))
            .await
            .map_err(api_err)?;
        Ok(text_json(job))
    }

    #[tool(
        description = "Read stored phone call records (call-log scope; read-only, newest first, at most 31 days and 100 rows per call)"
    )]
    async fn smdr_query(
        &self,
        Parameters(params): Parameters<SmdrQueryToolParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        if !caller.scopes().allows_call_log() {
            return Err(api_err(BackendError::ForbiddenScope));
        }
        let now_ms =
            i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
                .map_err(|_| api_err(BackendError::BadRequest("clock")))?;
        let query = params.into_query(now_ms).map_err(api_err)?;
        let page = kxprov_mock::ReadOnlyPbxClient::new(self.backend.clone())
            .smdr_query(&caller, query)
            .await
            .map_err(api_err)?;
        Ok(text_json(page))
    }

    #[tool(
        description = "Call-log reader status: whether the port is listening, paused for a programming session, disabled or down, plus counters (call-log scope; read-only)"
    )]
    async fn smdr_status(&self) -> Result<CallToolResult, ErrorData> {
        let caller = Self::caller()?;
        if !caller.scopes().allows_call_log() {
            return Err(api_err(BackendError::ForbiddenScope));
        }
        let status = kxprov_mock::ReadOnlyPbxClient::new(self.backend.clone())
            .smdr_status(&caller)
            .await
            .map_err(api_err)?;
        Ok(text_json(status))
    }
}

fn text_json<T: serde::Serialize>(value: T) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string(&value).unwrap_or_else(|_| "{}".into()),
    )])
}

fn parse_profile(raw: &str) -> Result<Profile, BackendError> {
    serde_json::from_value(serde_json::Value::String(raw.trim().to_string()))
        .map_err(|_| BackendError::BadRequest("profile"))
}

/// The error a tool answers with. A refusal the daemon gives only because what it read
/// was changing as it read ([`BackendError::ask_again_after`]) says so in its data, as
/// `retryable` and `retry_after_secs`, so that an agent can tell that it is to ask
/// again. So does a rate limit that told how long to wait
/// ([`BackendError::told_wait_secs`]), with that wait. No other error has data.
///
/// Every error the backend gives a tool goes out with the one code,
/// [`ErrorCode::INTERNAL_ERROR`], and that refusal does too, on purpose: the data, and
/// not the code, says to ask again. JSON-RPC has no code for it, and an agent that goes
/// by the code alone reads this refusal as it reads every other.
fn api_err(err: BackendError) -> ErrorData {
    let data = err
        .ask_again_after()
        .map(|wait| wait.as_secs())
        .or_else(|| err.told_wait_secs())
        .map(|wait| serde_json::json!({ "retryable": true, "retry_after_secs": wait }));
    ErrorData {
        code: ErrorCode::INTERNAL_ERROR,
        message: Cow::Owned(err.to_string()),
        data,
    }
}

#[tool_handler]
impl ServerHandler for KxMcpServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("KX-TD1232 provisioning MCP (simulator)")
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let caller = Self::caller().unwrap_or_else(|_| {
            CallerIdentity::Mcp(McpTokenIdentity {
                token_id: TokenId("unknown".into()),
                agent_name: "unknown".into(),
                scopes: ScopeSet::empty(),
                bearer: String::new(),
            })
        });
        let tools = Self::filter_tools_by_scopes(self.tool_router.list_all(), &caller.scopes());
        Ok(ListToolsResult {
            tools,
            next_cursor: None,
            meta: None,
        })
    }
}

#[cfg(test)]
mod smdr_tool_tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test setup failures should abort the test"
    )]
    use super::*;
    use async_trait::async_trait;
    use kxprov_api::{Scope, SmdrCallView, SmdrPage};
    use kxprov_mock::{scopes_for_role, BackendError, DaemonBackend, MockDaemon};

    struct CallLogScopeBypass(MockDaemon);

    #[async_trait]
    impl DaemonBackend for CallLogScopeBypass {
        async fn step_up(
            &self,
            web: &kxprov_mock::WebSessionIdentity,
            req: kxprov_mock::StepUpRequest,
        ) -> Result<kxprov_api::StepUpResult, BackendError> {
            self.0.step_up(web, req).await
        }

        async fn submit_approval_on_grant(
            &self,
            web: &kxprov_mock::WebSessionIdentity,
            plan_id: kxprov_api::PlanId,
            diff_hash: kxprov_api::DiffHash,
            profile: kxprov_api::Profile,
            grant: kxprov_api::GrantToken,
            typed_diff_prefix: String,
        ) -> Result<kxprov_api::Approval, BackendError> {
            self.0
                .submit_approval_on_grant(
                    web,
                    plan_id,
                    diff_hash,
                    profile,
                    grant,
                    typed_diff_prefix,
                )
                .await
        }

        async fn apply_plan_on_grant(
            &self,
            web: &kxprov_mock::WebSessionIdentity,
            plan_id: kxprov_api::PlanId,
            diff_hash: kxprov_api::DiffHash,
            grant: kxprov_api::GrantToken,
        ) -> Result<kxprov_mock::ApplyJob, BackendError> {
            self.0
                .apply_plan_on_grant(web, plan_id, diff_hash, grant)
                .await
        }

        async fn status(
            &self,
            caller: &CallerIdentity,
        ) -> Result<kxprov_mock::DaemonStatus, BackendError> {
            self.0.status(caller).await
        }

        async fn list_backups(
            &self,
            caller: &CallerIdentity,
        ) -> Result<kxprov_mock::BackupList, BackendError> {
            self.0.list_backups(caller).await
        }

        async fn apply_status(
            &self,
            caller: &CallerIdentity,
            plan_id: kxprov_api::PlanId,
        ) -> Result<kxprov_api::ApplyStatusResult, BackendError> {
            self.0.apply_status(caller, plan_id).await
        }

        async fn backup_now(
            &self,
            caller: &CallerIdentity,
            req: kxprov_mock::BackupNowRequest,
        ) -> Result<kxprov_mock::BackupInfo, BackendError> {
            self.0.backup_now(caller, req).await
        }

        async fn read_fields(
            &self,
            caller: &CallerIdentity,
            req: kxprov_mock::ReadFieldsRequest,
        ) -> Result<kxprov_mock::ReadFieldsResponse, BackendError> {
            self.0.read_fields(caller, req).await
        }

        async fn plan_change(
            &self,
            caller: &CallerIdentity,
            req: kxprov_mock::PlanChangeRequest,
        ) -> Result<kxprov_mock::PlanSummary, BackendError> {
            self.0.plan_change(caller, req).await
        }

        async fn submit_approval(
            &self,
            caller: &CallerIdentity,
            plan_id_or_prefix: &str,
            diff_hash: kxprov_api::DiffHash,
            profile: kxprov_api::Profile,
        ) -> Result<kxprov_api::Approval, BackendError> {
            self.0
                .submit_approval(caller, plan_id_or_prefix, diff_hash, profile)
                .await
        }

        async fn apply_plan(
            &self,
            caller: &CallerIdentity,
            plan_id: kxprov_api::PlanId,
            diff_hash: kxprov_api::DiffHash,
        ) -> Result<kxprov_mock::ApplyJob, BackendError> {
            self.0.apply_plan(caller, plan_id, diff_hash).await
        }

        async fn rollback(
            &self,
            caller: &CallerIdentity,
            job_id: kxprov_mock::JobId,
        ) -> Result<kxprov_mock::ApplyJob, BackendError> {
            self.0.rollback(caller, job_id).await
        }

        async fn smdr_query(
            &self,
            _caller: &CallerIdentity,
            params: SmdrQueryParams,
        ) -> Result<SmdrPage, BackendError> {
            params.validate().map_err(BackendError::CallLog)?;
            Ok(SmdrPage {
                calls: Vec::new(),
                next: None,
                gaps: Vec::new(),
            })
        }

        async fn smdr_status(
            &self,
            caller: &CallerIdentity,
        ) -> Result<kxprov_api::SmdrStatus, BackendError> {
            self.0.smdr_status(caller).await
        }

        async fn smdr_subscribe(
            &self,
            caller: &CallerIdentity,
            since_id: Option<i64>,
        ) -> Result<kxprov_mock::SmdrSubscription, BackendError> {
            self.0.smdr_subscribe(caller, since_id).await
        }
    }

    fn caller(scopes: ScopeSet) -> CallerIdentity {
        CallerIdentity::Mcp(McpTokenIdentity {
            token_id: TokenId("bots".into()),
            agent_name: "bots".into(),
            scopes,
            bearer: String::new(),
        })
    }

    fn params(limit: Option<u16>, cursor: Option<String>) -> SmdrQueryToolParams {
        SmdrQueryToolParams {
            since_ms: Some(0),
            until_ms: Some(1_000_000),
            ext: None,
            direction: None,
            limit,
            cursor,
        }
    }

    async fn server_with_calls(n: i64) -> KxMcpServer {
        let mock = MockDaemon::new();
        for i in 1..=n {
            mock.test_add_call(
                i * 1000,
                SmdrCallView {
                    id: i,
                    rx_ts_utc: format!("1970-01-01T00:00:{:02}.000Z", i % 60),
                    pbx_local: String::new(),
                    ext: "101".into(),
                    co: "01".into(),
                    direction: CallDirection::Incoming,
                    number: format!("555{i:04}"),
                    cid_text: None,
                    ring_s: None,
                    duration_s: Some(10),
                    acc: None,
                    raw: Some(format!("RAW LINE {i}")),
                },
            )
            .await;
        }
        KxMcpServer::new(Arc::new(mock))
    }

    fn page(r: CallToolResult) -> SmdrPage {
        let text = serde_json::to_value(&r.content).unwrap()[0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn into_query_maps_direction_params_to_call_direction() {
        let now = 1_800_000_000_000_i64;
        let with_direction = |direction: Option<SmdrDirectionParam>| SmdrQueryToolParams {
            since_ms: None,
            until_ms: None,
            ext: None,
            direction,
            limit: None,
            cursor: None,
        };
        assert_eq!(
            with_direction(None).into_query(now).unwrap().direction,
            None
        );
        assert_eq!(
            with_direction(Some(SmdrDirectionParam::Incoming))
                .into_query(now)
                .unwrap()
                .direction,
            Some(CallDirection::Incoming)
        );
        assert_eq!(
            with_direction(Some(SmdrDirectionParam::Outgoing))
                .into_query(now)
                .unwrap()
                .direction,
            Some(CallDirection::Outgoing)
        );
    }

    #[test]
    fn tool_is_listed_only_with_call_log() {
        let bots = scopes_for_role("bots");
        assert!(KxMcpServer::tool_visible_for_scopes("smdr_query", &bots));
        for role in ["tester", "communications", "approver"] {
            assert!(
                !KxMcpServer::tool_visible_for_scopes("smdr_query", &scopes_for_role(role)),
                "{role}"
            );
        }
        let read_only = ScopeSet::empty().with(Scope::Read);
        assert!(!KxMcpServer::tool_visible_for_scopes(
            "smdr_query",
            &read_only
        ));
        for write_tool in [
            "apply_plan",
            "plan_change",
            "backup_now",
            "submit_approval",
            "rollback",
        ] {
            assert!(
                !KxMcpServer::tool_visible_for_scopes(write_tool, &bots),
                "{write_tool}"
            );
        }
    }

    #[tokio::test]
    async fn call_without_call_log_is_refused() {
        let server = server_with_calls(3).await;
        let r = MCP_CALLER
            .scope(
                caller(ScopeSet::empty().with(Scope::Read).with(Scope::Plan)),
                server.smdr_query(Parameters(params(None, None))),
            )
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn smdr_query_tool_checks_call_log_scope_before_a_permissive_backend() {
        let server = KxMcpServer::new(Arc::new(CallLogScopeBypass(MockDaemon::new())));
        let r = MCP_CALLER
            .scope(
                caller(ScopeSet::empty().with(Scope::Read).with(Scope::Plan)),
                server.smdr_query(Parameters(params(None, None))),
            )
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn mcp_caps_the_page_at_100_and_pages_by_cursor() {
        let server = server_with_calls(5).await;
        let who = caller(scopes_for_role("bots"));
        let over = MCP_CALLER
            .scope(
                who.clone(),
                server.smdr_query(Parameters(params(Some(101), None))),
            )
            .await;
        assert!(over.is_err());
        let first = page(
            MCP_CALLER
                .scope(
                    who.clone(),
                    server.smdr_query(Parameters(params(Some(2), None))),
                )
                .await
                .unwrap(),
        );
        let ids: Vec<i64> = first.calls.iter().map(|c| c.id).collect();
        assert_eq!(ids, [5, 4]);
        let cursor = first.next.unwrap().encode();
        let second = page(
            MCP_CALLER
                .scope(
                    who.clone(),
                    server.smdr_query(Parameters(params(Some(2), Some(cursor)))),
                )
                .await
                .unwrap(),
        );
        assert_eq!(
            second.calls.iter().map(|c| c.id).collect::<Vec<_>>(),
            [3, 2]
        );
        let bad = MCP_CALLER
            .scope(
                who,
                server.smdr_query(Parameters(params(None, Some("zz".into())))),
            )
            .await;
        assert!(bad.is_err());
    }

    #[tokio::test]
    async fn call_log_tokens_including_bots_see_the_raw_line() {
        let server = server_with_calls(1).await;
        let who = caller(scopes_for_role("bots"));
        let r = MCP_CALLER
            .scope(who, server.smdr_query(Parameters(params(None, None))))
            .await
            .unwrap();
        let text = serde_json::to_value(&r.content).unwrap()[0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        let call = &json["calls"][0];
        assert_eq!(call["raw"], "RAW LINE 1");
        for absent in ["answered", "cd", "disposition"] {
            assert!(call.get(absent).is_none(), "{absent}");
        }
    }
}

#[cfg(test)]
mod api_err_tests {
    use super::api_err;
    use kxprov_mock::BackendError;

    #[test]
    fn a_refusal_to_ask_again_says_so_in_its_data_and_no_other_error_has_data() {
        let busy = api_err(BackendError::ApplyStatusBusy);
        assert_eq!(
            busy.data,
            Some(serde_json::json!({ "retryable": true, "retry_after_secs": 1 }))
        );
        assert_eq!(
            busy.message,
            "the plan's apply changed while its status was read; ask again"
        );
        for stays in [
            BackendError::PlanNotFound,
            BackendError::UnexpectedReply,
            BackendError::ForbiddenScope,
            BackendError::ApprovalRateLimited {
                retry_after_secs: None,
            },
        ] {
            assert_eq!(api_err(stays.clone()).data, None, "{stays:?}");
        }
    }

    /// A failure between the gateway and the daemon is told over MCP in words that
    /// blame no request, with no data: none of the three is an invitation to send the
    /// request again, and `ReplyLost` above all, since its apply may have been carried
    /// out.
    #[test]
    fn a_failure_between_the_gateway_and_the_daemon_is_told_over_mcp_with_no_data() {
        for (err, said) in [
            (
                BackendError::UnexpectedReply,
                "the daemon's reply was not understood",
            ),
            (
                BackendError::DaemonUnreachable,
                "the gateway could not reach the daemon; nothing was sent",
            ),
            (
                BackendError::ReplyLost,
                "the daemon stopped answering after the request was sent; its outcome is unknown",
            ),
        ] {
            let told = api_err(err.clone());
            assert_eq!(told.message, said, "{err:?}");
            assert_eq!(told.data, None, "{err:?}");
        }
    }

    #[test]
    fn the_approval_books_limit_says_in_its_data_how_long_to_wait() {
        let limited = api_err(BackendError::ApprovalRateLimited {
            retry_after_secs: Some(1_234),
        });
        assert_eq!(
            limited.data,
            Some(serde_json::json!({ "retryable": true, "retry_after_secs": 1_234 }))
        );
    }
}

#[cfg(test)]
mod backup_tool_tests {
    use super::*;
    use kxprov_api::Scope;
    use kxprov_mock::MockDaemon;

    type TestError = Box<dyn std::error::Error>;
    type TestResult = Result<(), TestError>;

    /// `kxtd1232::dbh_header::DEFAULT_LABEL`, written out because this crate does not
    /// depend on that one.
    const THE_DEFAULT_LABEL: &str = "KX-PROVISION BACKUP";

    fn a_planner() -> CallerIdentity {
        CallerIdentity::Mcp(McpTokenIdentity {
            token_id: TokenId("bots".into()),
            agent_name: "bots".into(),
            scopes: ScopeSet::empty().with(Scope::Read).with(Scope::Plan),
            bearer: String::new(),
        })
    }

    fn server() -> KxMcpServer {
        KxMcpServer::new(Arc::new(MockDaemon::new()))
    }

    fn arguments(sent: serde_json::Value) -> Result<BackupNowToolParams, serde_json::Error> {
        serde_json::from_value(sent)
    }

    async fn backup_now(
        server: &KxMcpServer,
        params: BackupNowToolParams,
    ) -> Result<serde_json::Value, TestError> {
        let done = MCP_CALLER
            .scope(a_planner(), server.backup_now(Parameters(params)))
            .await
            .map_err(|refused| refused.message.into_owned())?;
        let content = serde_json::to_value(&done.content)?;
        let text = content
            .get(0)
            .and_then(|block| block.get("text"))
            .and_then(serde_json::Value::as_str)
            .ok_or("the tool gave no text")?;
        Ok(serde_json::from_str(text)?)
    }

    #[tokio::test]
    async fn the_tool_sends_the_note_and_gives_back_the_label_the_backend_tells() -> TestResult {
        let told = backup_now(
            &server(),
            arguments(serde_json::json!({ "note": "BEFORE THE MOVE" }))?,
        )
        .await?;
        assert_eq!(told.get("label"), Some(&"BEFORE THE MOVE".into()));
        assert!(told.get("id").is_some(), "{told}");
        Ok(())
    }

    /// What the tool makes of parameters that hold no note. That a client which sends
    /// no `arguments` at all reaches the tool with such parameters is the router's
    /// doing, and `tests/backup_now_arguments.rs` holds it through the router.
    #[tokio::test]
    async fn parameters_with_no_note_in_them_ask_for_a_backup_with_no_note() -> TestResult {
        let none_sent = serde_json::json!({});
        assert_eq!(
            arguments(none_sent.clone())?.note,
            None,
            "parameters with nothing in them hold no note"
        );
        assert_eq!(arguments(serde_json::json!({ "note": null }))?.note, None);
        let told = backup_now(&server(), arguments(none_sent)?).await?;
        assert_eq!(told.get("label"), Some(&THE_DEFAULT_LABEL.into()), "{told}");
        Ok(())
    }

    #[tokio::test]
    async fn a_note_that_is_not_a_label_is_an_error_that_says_no_backup_was_taken() -> TestResult {
        let server = server();
        for not_a_label in ["1234567890123456789012345678901", "TWO\nLINES"] {
            let refused = backup_now(
                &server,
                arguments(serde_json::json!({ "note": not_a_label }))?,
            )
            .await;
            let Err(said) = refused else {
                return Err(format!("{not_a_label:?} was taken: {refused:?}").into());
            };
            let said = said.to_string();
            assert!(said.contains("no backup was taken"), "{said}");
            assert!(!said.contains(not_a_label), "{said}");
        }
        Ok(())
    }

    #[test]
    fn a_note_that_is_not_a_string_is_not_taken_for_one() {
        for not_a_note in [
            serde_json::json!({ "note": 7 }),
            serde_json::json!({ "note": ["A"] }),
        ] {
            assert!(arguments(not_a_note.clone()).is_err(), "{not_a_note}");
        }
    }

    #[test]
    fn the_tool_says_a_note_is_not_for_secrets_and_asks_for_none() -> TestResult {
        let tools = server().tool_router.list_all();
        let tool = tools
            .iter()
            .find(|tool| tool.name == "backup_now")
            .ok_or("no backup_now tool")?;
        let description = tool.description.as_deref().ok_or("no description")?;
        for says in [
            "never put a password or any other secret in it",
            "stored in the clear",
            "no backup is taken",
            "the note is not applied",
            "`label` in the reply is the label the stored file holds",
        ] {
            assert!(
                description.contains(says),
                "{says:?} is not in: {description}"
            );
        }

        let schema = serde_json::Value::Object(tool.input_schema.as_ref().clone());
        let note = schema
            .get("properties")
            .and_then(|properties| properties.get("note"))
            .ok_or_else(|| format!("no note in the schema: {schema}"))?;
        let says_of_the_note = note
            .get("description")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("the note is not described: {note}"))?;
        assert!(
            says_of_the_note.contains("Not for secrets"),
            "{says_of_the_note}"
        );
        let required = schema
            .get("required")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(
            !required.contains(&"note".into()),
            "a backup is asked for with no note by leaving it out: {schema}"
        );
        Ok(())
    }
}
