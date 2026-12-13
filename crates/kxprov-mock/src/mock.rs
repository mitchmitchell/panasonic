use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use async_trait::async_trait;
use kxprov_api::{
    ApplyApprovalRequiredResult, ApplyEnd, ApplyGates, ApplyJobState, ApplyJobStatus,
    ApplyPlanAwaitingStatus, ApplyStatusResult, Approval, ApprovalState, ApprovalStatus, B0Backup,
    B0Expected, BackupLine, DiffHash, GateRefusal, OperationalMode, PlanId, PlanStatus,
    PortModeView, Profile, Scope, SmdrCallView, SmdrCounters, SmdrCursor, SmdrPage,
    SmdrQueryParams, SmdrStatus, TYPED_PREFIX_HEX_DIGITS,
};
use kxtd1232::dbh_header::Label;
use kxtd1232::FieldKind;
use time::OffsetDateTime;
use tokio::sync::RwLock;

use crate::backend::{DaemonBackend, SmdrSubscription};
use crate::error::BackendError;
use crate::identity::CallerIdentity;
use crate::plan::{approval_ttl, plan_id_from_hex, plan_storage_ttl, ImmutablePlan};
use crate::types::{
    ApplyJob, BackupInfo, BackupList, BackupNowRequest, DaemonStatus, FieldValue, JobId, JobState,
    PlanChangeRequest, PlanSummary, ReadFieldsRequest, ReadFieldsResponse,
};
use crate::write_gates::prod_profile_write_gates_active;

pub const APPROVAL_SUBMIT_LIMIT_PER_HOUR: u32 = 5;
pub const APPROVAL_SUBMIT_LIMIT_PER_DAY: u32 = 20;

struct StoredApproval {
    approval: Approval,
}

/// What the mock keeps of an apply, for `apply_status`.
struct MockApply {
    job_id: String,
    at_ms: u64,
    /// The newest backup the mock had when the apply ran.
    b0: Option<String>,
}

/// What a test makes `apply_status` give in place of what the mock holds. Each field
/// left unset gives what the mock holds.
#[derive(Debug, Clone, Default)]
pub struct StatusShownAs {
    /// The plan's hash.
    pub diff_hash: Option<DiffHash>,
    /// The plan's profile.
    pub profile: Option<Profile>,
    /// A refusal of the backup that would stand behind the write.
    pub b0_refused: Option<kxprov_api::B0Refusal>,
    /// Every job's state, end and code.
    pub job: Option<(ApplyJobState, Option<ApplyEnd>, Option<String>)>,
    /// No job, where the plan was applied: only its `applied_at_ms`.
    pub no_job: bool,
}

/// What a grant was given for: one act on one plan, for one web session.
struct MockGrant {
    session: kxprov_api::SessionHash,
    plan_id: PlanId,
    diff_hash: DiffHash,
    profile: Profile,
    purpose: kxprov_api::StepUpPurpose,
}

/// A call a web session made on a grant or for one, as the mock records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebCall {
    /// A step-up, for the act named.
    StepUp(kxprov_api::StepUpPurpose),
    /// An approval on a grant.
    ApproveOnGrant,
    /// An apply on a grant.
    ApplyOnGrant,
    /// An apply by a signed-in web session, with no grant (#197).
    Apply,
}

struct SubmitRateState {
    hour_window: Instant,
    hour_count: u32,
    day_window: Instant,
    day_count: u32,
}

struct Inner {
    profile: Profile,
    operational_mode: OperationalMode,
    plans: HashMap<String, ImmutablePlan>,
    plan_approvals: HashMap<String, StoredApproval>,
    submit_rates: HashMap<String, SubmitRateState>,
    backups: Vec<BackupInfo>,
    /// The apply of each plan that has been applied, by plan id.
    applies: HashMap<String, MockApply>,
    next_job: u64,
    live_writes_approved: bool,
    /// What `apply_status` gives in place of what the mock holds, for tests.
    status_as: StatusShownAs,
    /// Where set, the refusal every `apply_status` answers with.
    apply_status_refusal: Option<BackendError>,
    /// Where set, the refusal every apply on a grant answers with, and whether the
    /// apply was queued first (a reply lost after the daemon took the apply).
    apply_refusal: Option<(BackendError, bool)>,
    /// Where set, the refusal `apply_status` answers with after the first refused apply
    /// on a grant.
    status_refusal_after_refused_apply: Option<BackendError>,
    /// The web login password a step-up checks.
    web_password: Option<String>,
    /// Whether the gateway's token is named, the one thing that turns web apply on, as
    /// on the daemon since #223. On unless a test turns it off.
    gateway_named: bool,
    /// The grants step-ups gave that are not spent, by grant.
    grants: HashMap<String, MockGrant>,
    next_grant: u64,
    /// Every call a web session made on a grant or for one, in order.
    web_calls: Vec<WebCall>,
    requested_indexes: Vec<u16>,
    calls: Vec<(i64, SmdrCallView)>,
    port_mode: PortModeView,
    heartbeat: StdDuration,
}

pub struct MockDaemon {
    inner: Arc<RwLock<Inner>>,
    calls_tx: tokio::sync::broadcast::Sender<SmdrCallView>,
}

impl MockDaemon {
    pub async fn requested_indexes(&self) -> Vec<u16> {
        self.inner.read().await.requested_indexes.clone()
    }

    pub fn new() -> Self {
        Self::with_operational_mode(OperationalMode::Testing)
    }

    pub fn with_operational_mode(mode: OperationalMode) -> Self {
        Self::with_mode_profile(mode, Profile::Test)
    }

    /// Compatibility helper for tests that previously passed an admin password.
    pub fn with_mode_and_password(mode: OperationalMode, _password: &str) -> Self {
        Self::with_operational_mode(mode)
    }

    pub fn with_profile(profile: Profile) -> Self {
        Self::with_mode_profile(OperationalMode::Production, profile)
    }

    /// Seeds one stored call received at `rx_ms` (Unix ms).
    /// Also publishes it to live subscribers, as the daemon does after a DB insert.
    pub async fn test_add_call(&self, rx_ms: i64, call: SmdrCallView) {
        self.inner.write().await.calls.push((rx_ms, call.clone()));
        let _stored_even_with_no_subscribers = self.calls_tx.send(call);
    }

    pub async fn test_set_port_mode(&self, mode: PortModeView) {
        self.inner.write().await.port_mode = mode;
    }

    pub async fn test_set_heartbeat(&self, every: StdDuration) {
        self.inner.write().await.heartbeat = every;
    }

    /// Sets the web login password a step-up checks. It plays no part in whether web
    /// apply is on.
    pub async fn test_set_web_password(&self, password: Option<&str>) {
        self.inner.write().await.web_password = password.map(str::to_owned);
    }

    /// Names the gateway's token, which turns web apply on, or not, which turns it off.
    pub async fn test_set_gateway_named(&self, named: bool) {
        self.inner.write().await.gateway_named = named;
    }

    /// Every call a web session made on a grant or for one, in order.
    pub async fn web_calls(&self) -> Vec<WebCall> {
        self.inner.read().await.web_calls.clone()
    }

    /// Makes `apply_status` give every apply job `state` and `end`, so that a test can
    /// see a job that is queued, running or ended otherwise than applied.
    pub async fn test_show_jobs_as(&self, state: ApplyJobState, end: Option<ApplyEnd>) {
        self.inner.write().await.status_as.job = Some((state, end, None));
    }

    /// Makes `apply_status` answer as `status_as` says, in place of what the mock holds.
    pub async fn test_status_as(&self, status_as: StatusShownAs) {
        self.inner.write().await.status_as = status_as;
    }

    /// Makes `apply_status` answer `refusal` after the first apply on a grant that
    /// [`Self::test_refuse_apply`] refuses, so that a test can see a status read that
    /// fails right after a refused apply. It does nothing unless
    /// [`Self::test_refuse_apply`] is set. Once an apply is refused, `refusal` stays for
    /// every later status read. It takes hold also where the apply could not be queued:
    /// then there is no apply to report, and the status read is refused all the same.
    pub async fn test_refuse_apply_status_after_refused_apply(
        &self,
        refusal: Option<BackendError>,
    ) {
        self.inner.write().await.status_refusal_after_refused_apply = refusal;
    }

    /// Makes every apply on a grant answer `refusal`, after queueing the apply where
    /// `queued`, or answer again where `None`.
    pub async fn test_refuse_apply(&self, refusal: Option<(BackendError, bool)>) {
        self.inner.write().await.apply_refusal = refusal;
    }

    /// Makes every `apply_status` answer `refusal`, or answer again where `None`.
    pub async fn test_refuse_apply_status(&self, refusal: Option<BackendError>) {
        self.inner.write().await.apply_status_refusal = refusal;
    }

    pub async fn test_set_live_writes_approved(&self, approved: bool) {
        self.inner.write().await.live_writes_approved = approved;
    }

    pub fn with_mode_profile(operational_mode: OperationalMode, profile: Profile) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Inner {
                profile,
                operational_mode,
                plans: HashMap::new(),
                plan_approvals: HashMap::new(),
                submit_rates: HashMap::new(),
                backups: vec![BackupInfo {
                    id: "sim-initial".into(),
                    created_at: "2026-01-01T00:00:00Z".into(),
                    label: Some(Label::default().text()),
                }],
                applies: HashMap::new(),
                next_job: 0,
                live_writes_approved: false,
                status_as: StatusShownAs::default(),
                apply_status_refusal: None,
                apply_refusal: None,
                status_refusal_after_refused_apply: None,
                web_password: None,
                gateway_named: true,
                grants: HashMap::new(),
                next_grant: 0,
                web_calls: Vec::new(),
                requested_indexes: Vec::new(),
                port_mode: PortModeView::Listening,
                heartbeat: StdDuration::from_secs(kxprov_api::SMDR_HEARTBEAT_SECS),
                calls: Vec::new(),
            })),
            calls_tx: tokio::sync::broadcast::channel(kxprov_api::SMDR_BUS_CAPACITY).0,
        }
    }

    fn require_scope(caller: &CallerIdentity, scope: Scope) -> Result<(), BackendError> {
        if caller.scopes().contains(scope) {
            Ok(())
        } else {
            Err(BackendError::ForbiddenScope)
        }
    }

    fn plan_key(id: &PlanId) -> String {
        id.as_str().to_owned()
    }

    fn simulated_value(kind: FieldKind, record: u16) -> String {
        match kind {
            FieldKind::CidNumber => format!("555{:04}", u32::from(record) % 10_000),
            FieldKind::CidName => format!("Station {record}"),
            FieldKind::ExtName => format!("Ext {record}"),
        }
    }

    fn field_kind_for_request(req: &PlanChangeRequest) -> Result<FieldKind, BackendError> {
        let kind = req
            .field
            .parse::<FieldKind>()
            .map_err(|_| BackendError::BadRequest("field"))?;
        if kind.table() != req.table {
            return Err(BackendError::BadRequest("field"));
        }
        Ok(kind)
    }

    fn resolve_plan_id(
        plans: &HashMap<String, ImmutablePlan>,
        plan_id_or_prefix: &str,
    ) -> Result<PlanId, BackendError> {
        let id = plan_id_or_prefix.trim();
        if id.len() == 32 {
            return plan_id_from_hex(id);
        }
        if id.len() == 8 {
            let prefix = id.to_ascii_lowercase();
            let matches: Vec<&String> = plans
                .keys()
                .filter(|k| k.starts_with(prefix.as_str()))
                .collect();
            return match matches.len() {
                0 => Err(BackendError::PlanNotFound),
                1 => plan_id_from_hex(matches[0]),
                _ => Err(BackendError::AmbiguousPlanPrefix),
            };
        }
        Err(BackendError::BadRequest("plan_id"))
    }

    fn validate_plan_approval(
        stored: &StoredApproval,
        plan_id: &PlanId,
        diff_hash: &DiffHash,
        profile: Profile,
        now_ms: u64,
    ) -> Result<(), BackendError> {
        if stored.approval.consumed {
            return Err(BackendError::InvalidApproval);
        }
        if !stored.approval.active(now_ms, profile) {
            return Err(BackendError::InvalidApproval);
        }
        if !stored.approval.matches(plan_id, diff_hash, profile) {
            return Err(BackendError::InvalidApproval);
        }
        Ok(())
    }

    /// Records an approval of the plan by `approver`, as the book would: the plan is
    /// held, of that hash and profile and not expired, the approver did not make it,
    /// and the approver has not used up its submits.
    fn record_approval(
        inner: &mut Inner,
        plan_id_or_prefix: &str,
        diff_hash: DiffHash,
        profile: Profile,
        approver: kxprov_api::TokenId,
        web_approver: Option<kxprov_api::WebApprover>,
    ) -> Result<Approval, BackendError> {
        let plan_id = Self::resolve_plan_id(&inner.plans, plan_id_or_prefix)?;
        let plan = inner
            .plans
            .get(&Self::plan_key(&plan_id))
            .ok_or(BackendError::PlanNotFound)?;
        if plan.diff_hash != diff_hash {
            return Err(BackendError::InvalidApproval);
        }
        if plan.profile != profile {
            return Err(BackendError::BadRequest("profile mismatch"));
        }
        if plan.is_expired(plan_storage_ttl()) {
            return Err(BackendError::PlanExpired);
        }
        let requester = plan
            .creator_token
            .clone()
            .ok_or(BackendError::BadRequest("plan has no requester token"))?;
        if requester == approver {
            return Err(BackendError::ApproverMustDiffer);
        }
        let rate = inner
            .submit_rates
            .entry(approver.0.clone())
            .or_insert_with(|| SubmitRateState {
                hour_window: Instant::now(),
                hour_count: 0,
                day_window: Instant::now(),
                day_count: 0,
            });
        Self::check_submit_rate(rate)?;
        let approval = Approval {
            plan_id,
            diff_hash,
            profile: inner.profile,
            approver_token: approver,
            expires_at_ms: expires_at_ms_from_ttl(approval_ttl()),
            consumed: false,
            web_approver,
        };
        inner.plan_approvals.insert(
            approval.plan_id.as_str().to_owned(),
            StoredApproval {
                approval: approval.clone(),
            },
        );
        Ok(approval)
    }

    /// Applies the plan, as the daemon would once the caller may: the prod gate, the
    /// plan held under that hash and not expired, and on prod an approval to use.
    fn apply_in(
        inner: &mut Inner,
        plan_id: PlanId,
        diff_hash: DiffHash,
    ) -> Result<ApplyJob, BackendError> {
        let active_profile = inner.profile;
        if prod_profile_write_gates_active(active_profile) && !inner.live_writes_approved {
            return Err(BackendError::LiveWritesBlocked);
        }
        {
            let plan = inner
                .plans
                .get(&Self::plan_key(&plan_id))
                .ok_or(BackendError::PlanNotFound)?;
            if plan.diff_hash != diff_hash {
                return Err(BackendError::InvalidApproval);
            }
            if plan.is_expired(plan_storage_ttl()) {
                return Err(BackendError::PlanExpired);
            }
        }
        if prod_profile_write_gates_active(active_profile) {
            let now = now_ms();
            let key = inner.plan_approvals.iter().find_map(|(id, stored)| {
                Self::validate_plan_approval(stored, &plan_id, &diff_hash, active_profile, now)
                    .ok()?;
                Some(id.clone())
            });
            let Some(approval_key) = key else {
                return Err(BackendError::ApprovalRequired(
                    ApplyApprovalRequiredResult {
                        plan_id,
                        diff_hash,
                        status: ApplyPlanAwaitingStatus::ApprovalRequired,
                    },
                ));
            };
            let stored = inner
                .plan_approvals
                .get_mut(&approval_key)
                .ok_or(BackendError::InvalidApproval)?;
            stored.approval.consumed = true;
        }

        inner.next_job += 1;
        let job_id = format!("job-{}", inner.next_job);
        let b0 = inner.backups.last().map(|backup| backup.id.clone());
        inner.applies.insert(
            Self::plan_key(&plan_id),
            MockApply {
                job_id: job_id.clone(),
                at_ms: now_ms(),
                b0,
            },
        );
        Ok(ApplyJob {
            job_id: JobId(job_id),
            state: JobState::Succeeded,
            message: "simulated apply".into(),
        })
    }

    /// The key of the grant `grant`, where it was given to this session for this act on
    /// this plan; [`BackendError::GrantInvalid`] otherwise, as the daemon answers any
    /// grant it does not hold for the act.
    fn the_grant(
        inner: &Inner,
        web: &crate::identity::WebSessionIdentity,
        grant: &kxprov_api::GrantToken,
        plan_id: &PlanId,
        diff_hash: &DiffHash,
        profile: Profile,
        purpose: kxprov_api::StepUpPurpose,
    ) -> Result<String, BackendError> {
        let key = grant.expose().to_owned();
        match inner.grants.get(&key) {
            Some(held)
                if held.session == *web.session_hash()
                    && held.plan_id == *plan_id
                    && held.diff_hash == *diff_hash
                    && held.profile == profile
                    && held.purpose == purpose =>
            {
                Ok(key)
            }
            _ => Err(BackendError::GrantInvalid),
        }
    }

    fn check_submit_rate(state: &mut SubmitRateState) -> Result<(), BackendError> {
        let now = Instant::now();
        if now.duration_since(state.hour_window) >= StdDuration::from_secs(3600) {
            state.hour_window = now;
            state.hour_count = 0;
        }
        if now.duration_since(state.day_window) >= StdDuration::from_secs(86_400) {
            state.day_window = now;
            state.day_count = 0;
        }
        let hour_left =
            StdDuration::from_secs(3600).saturating_sub(now.duration_since(state.hour_window));
        let day_left =
            StdDuration::from_secs(86_400).saturating_sub(now.duration_since(state.day_window));
        let hour_full = state.hour_count >= APPROVAL_SUBMIT_LIMIT_PER_HOUR;
        let day_full = state.day_count >= APPROVAL_SUBMIT_LIMIT_PER_DAY;
        let wait = match (hour_full, day_full) {
            (true, true) => Some(hour_left.max(day_left)),
            (true, false) => Some(hour_left),
            (false, true) => Some(day_left),
            (false, false) => None,
        };
        if let Some(wait) = wait {
            return Err(BackendError::ApprovalRateLimited {
                retry_after_secs: Some(
                    wait.as_nanos()
                        .div_ceil(1_000_000_000)
                        .try_into()
                        .unwrap_or(u64::MAX)
                        .max(1),
                ),
            });
        }
        state.hour_count += 1;
        state.day_count += 1;
        Ok(())
    }

    pub async fn test_backdate_plan(&self, plan_id: PlanId, by: time::Duration) {
        let mut inner = self.inner.write().await;
        if let Some(plan) = inner.plans.get_mut(&Self::plan_key(&plan_id)) {
            plan.stored_at -= by;
        }
    }
}

impl Default for MockDaemon {
    fn default() -> Self {
        Self::new()
    }
}

fn now_ms() -> u64 {
    OffsetDateTime::now_utc().unix_timestamp() as u64 * 1000
}

/// `at` in milliseconds since the Unix epoch, and zero for a time before it.
fn unix_ms(at: OffsetDateTime) -> u64 {
    u64::try_from(at.unix_timestamp())
        .unwrap_or_default()
        .saturating_mul(1000)
}

fn expires_at_ms_from_ttl(ttl: time::Duration) -> u64 {
    (OffsetDateTime::now_utc() + ttl).unix_timestamp() as u64 * 1000
}

#[async_trait]
impl DaemonBackend for MockDaemon {
    async fn status(&self, caller: &CallerIdentity) -> Result<DaemonStatus, BackendError> {
        Self::require_scope(caller, Scope::Read)?;
        let inner = self.inner.read().await;
        Ok(DaemonStatus {
            profile: inner.profile,
            operational_mode: inner.operational_mode,
            locked: false,
            live_writes_approved: inner.live_writes_approved,
            queue_depth: 0,
            web_apply: if inner.gateway_named {
                kxprov_api::WebApply::On
            } else {
                kxprov_api::WebApply::Off {
                    reason: kxprov_api::WebApplyOff::NoGatewayToken,
                }
            },
        })
    }

    async fn list_backups(&self, caller: &CallerIdentity) -> Result<BackupList, BackendError> {
        Self::require_scope(caller, Scope::Read)?;
        let inner = self.inner.read().await;
        Ok(BackupList {
            backups: inner.backups.clone(),
        })
    }

    /// Every backup the mock takes is a new one, so its label is always the note's.
    /// The mock has no stored file that could stand under another label: what a real
    /// daemon tells then is held by the tests that run against one.
    async fn backup_now(
        &self,
        caller: &CallerIdentity,
        req: BackupNowRequest,
    ) -> Result<BackupInfo, BackendError> {
        Self::require_scope(caller, Scope::Plan)?;
        let label = Label::for_note(req.note.as_deref()).map_err(|_| BackendError::BadNote)?;
        let mut inner = self.inner.write().await;
        inner.next_job += 1;
        let info = BackupInfo {
            id: format!("sim-{}", inner.next_job),
            created_at: OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| "unknown".into()),
            label: Some(label.text()),
        };
        inner.backups.push(info.clone());
        Ok(info)
    }

    async fn read_fields(
        &self,
        caller: &CallerIdentity,
        req: ReadFieldsRequest,
    ) -> Result<ReadFieldsResponse, BackendError> {
        Self::require_scope(caller, Scope::Read)?;
        self.inner.write().await.requested_indexes.push(req.record);
        let fields = FieldKind::ALL
            .into_iter()
            .filter(|kind| kind.table() == req.table)
            .map(|kind| FieldValue {
                name: kind.name().into(),
                value: Self::simulated_value(kind, req.record),
            })
            .collect();
        Ok(ReadFieldsResponse { fields })
    }

    async fn plan_change(
        &self,
        caller: &CallerIdentity,
        req: PlanChangeRequest,
    ) -> Result<PlanSummary, BackendError> {
        Self::require_scope(caller, Scope::Plan)?;
        kxtd1232::tables::check_writable_table(req.table)
            .map_err(|_| BackendError::BadRequest("table not writable"))?;
        let kind = Self::field_kind_for_request(&req)?;
        self.inner.write().await.requested_indexes.push(req.record);
        let old_value = Self::simulated_value(kind, req.record);
        let inner = self.inner.read().await;
        let profile = inner.profile;
        drop(inner);
        let creator = Some(caller.plan_requester_token());
        let table = req.table;
        let record = req.record;
        let field = req.field.clone();
        let new_value = req.new_value.clone();
        let plan = ImmutablePlan::from_request(profile, req, creator)?;
        let label = kxtd1232::tables::spec(table).map_or(record, |s| s.index_to_label(record));
        let summary_text = format!(
            "Table {table}, record {label}: {field} changes from \"{old_value}\" to \"{new_value}\""
        );
        let plan_id = plan.id.clone();
        let diff_hash = plan.diff_hash.clone();
        let expires_at = (plan.stored_at + plan_storage_ttl())
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "unknown".into());
        let summary = PlanSummary {
            plan_id: plan_id.clone(),
            diff_hash,
            summary: summary_text,
            table,
            record,
            field,
            old_value,
            new_value,
            expires_at,
        };
        let mut inner = self.inner.write().await;
        inner.plans.insert(Self::plan_key(&plan_id), plan);
        Ok(summary)
    }

    async fn submit_approval(
        &self,
        caller: &CallerIdentity,
        plan_id_or_prefix: &str,
        diff_hash: DiffHash,
        profile: Profile,
    ) -> Result<Approval, BackendError> {
        Self::require_scope(caller, Scope::Approve)?;
        let approver = caller
            .token_id()
            .cloned()
            .ok_or(BackendError::ForbiddenScope)?;
        let mut inner = self.inner.write().await;
        Self::record_approval(
            &mut inner,
            plan_id_or_prefix,
            diff_hash,
            profile,
            approver,
            None,
        )
    }

    /// As the daemon: web apply must be on (a web password set), the plan held under
    /// that hash and profile and not expired, and the password right. The grant is
    /// bound to the session, the plan and the act.
    async fn step_up(
        &self,
        web: &crate::identity::WebSessionIdentity,
        req: crate::backend::StepUpRequest,
    ) -> Result<kxprov_api::StepUpResult, BackendError> {
        let mut inner = self.inner.write().await;
        inner.web_calls.push(WebCall::StepUp(req.purpose));
        let Some(password) = inner.web_password.clone() else {
            return Err(BackendError::StepUpUnavailable);
        };
        let plan = inner
            .plans
            .get(&Self::plan_key(&req.plan_id))
            .ok_or(BackendError::PlanNotFound)?;
        if plan.diff_hash != req.diff_hash {
            return Err(BackendError::PlanHashMismatch);
        }
        if plan.profile != req.profile || req.profile != inner.profile {
            return Err(BackendError::PlanProfileMismatch);
        }
        if plan.is_expired(plan_storage_ttl()) {
            return Err(BackendError::PlanExpired);
        }
        if req.password.expose() != password {
            return Err(BackendError::WrongPassword);
        }
        inner.next_grant += 1;
        let grant = format!("mock-grant-{}", inner.next_grant);
        inner.grants.insert(
            grant.clone(),
            MockGrant {
                session: web.session_hash().clone(),
                plan_id: req.plan_id,
                diff_hash: req.diff_hash,
                profile: req.profile,
                purpose: req.purpose,
            },
        );
        Ok(kxprov_api::StepUpResult {
            grant: kxprov_api::GrantToken::new(grant),
            expires_in_secs: 120,
        })
    }

    async fn submit_approval_on_grant(
        &self,
        web: &crate::identity::WebSessionIdentity,
        plan_id: PlanId,
        diff_hash: DiffHash,
        profile: Profile,
        grant: kxprov_api::GrantToken,
        typed_diff_prefix: String,
    ) -> Result<Approval, BackendError> {
        let mut inner = self.inner.write().await;
        inner.web_calls.push(WebCall::ApproveOnGrant);
        let key = Self::the_grant(
            &inner,
            web,
            &grant,
            &plan_id,
            &diff_hash,
            profile,
            kxprov_api::StepUpPurpose::Approve,
        )?;
        let Some(wanted) = diff_hash.0.get(..TYPED_PREFIX_HEX_DIGITS) else {
            return Err(BackendError::TypedPrefixWrong);
        };
        if !typed_diff_prefix.eq_ignore_ascii_case(wanted) {
            return Err(BackendError::TypedPrefixWrong);
        }
        let approver = kxprov_api::TokenId(format!("web_admin:{}", web.session_hash().shown()));
        let approval = Self::record_approval(
            &mut inner,
            plan_id.as_str(),
            diff_hash,
            profile,
            approver,
            Some(kxprov_api::WebApprover {
                session: web.session_hash().clone(),
                grant_id: key.clone(),
            }),
        )?;
        inner.grants.remove(&key);
        Ok(approval)
    }

    async fn apply_plan_on_grant(
        &self,
        web: &crate::identity::WebSessionIdentity,
        plan_id: PlanId,
        diff_hash: DiffHash,
        grant: kxprov_api::GrantToken,
    ) -> Result<ApplyJob, BackendError> {
        let mut inner = self.inner.write().await;
        inner.web_calls.push(WebCall::ApplyOnGrant);
        let profile = inner.profile;
        let key = Self::the_grant(
            &inner,
            web,
            &grant,
            &plan_id,
            &diff_hash,
            profile,
            kxprov_api::StepUpPurpose::Apply,
        )?;
        if let Some((refusal, queued)) = inner.apply_refusal.clone() {
            let queued_as = if queued {
                Self::apply_in(&mut inner, plan_id, diff_hash).map(|_| ())
            } else {
                Ok(())
            };
            inner.grants.remove(&key);
            if let Some(status_refusal) = inner.status_refusal_after_refused_apply.take() {
                inner.apply_status_refusal = Some(status_refusal);
            }
            queued_as?;
            return Err(refusal);
        }
        let job = Self::apply_in(&mut inner, plan_id, diff_hash)?;
        inner.grants.remove(&key);
        Ok(job)
    }

    async fn apply_plan(
        &self,
        caller: &CallerIdentity,
        plan_id: PlanId,
        diff_hash: DiffHash,
    ) -> Result<ApplyJob, BackendError> {
        if !matches!(caller, CallerIdentity::Web(_)) {
            Self::require_scope(caller, Scope::Write)?;
            let mut inner = self.inner.write().await;
            return Self::apply_in(&mut inner, plan_id, diff_hash);
        }
        let mut inner = self.inner.write().await;
        inner.web_calls.push(WebCall::Apply);
        if let Some((refusal, queued)) = inner.apply_refusal.clone() {
            if queued {
                Self::apply_in(&mut inner, plan_id, diff_hash)?;
            }
            if let Some(status_refusal) = inner.status_refusal_after_refused_apply.take() {
                inner.apply_status_refusal = Some(status_refusal);
            }
            return Err(refusal);
        }
        Self::apply_in(&mut inner, plan_id, diff_hash)
    }

    /// The mock's every apply succeeds at once, so a plan's job is either absent or
    /// ended as applied. Its only gate is `live_writes_approved` on the prod profile,
    /// and its newest backup stands behind every write.
    async fn apply_status(
        &self,
        caller: &CallerIdentity,
        plan_id: PlanId,
    ) -> Result<ApplyStatusResult, BackendError> {
        Self::require_scope(caller, Scope::Read)?;
        let inner = self.inner.read().await;
        if let Some(refusal) = &inner.apply_status_refusal {
            return Err(refusal.clone());
        }
        let plan = inner
            .plans
            .get(&Self::plan_key(&plan_id))
            .ok_or(BackendError::PlanNotFound)?;
        let profile = inner.profile;
        let gated = prod_profile_write_gates_active(profile);
        let now = now_ms();
        let approvals = || {
            inner
                .plan_approvals
                .values()
                .map(|stored| &stored.approval)
                .filter(|approval| approval.matches(&plan.id, &plan.diff_hash, profile))
        };
        let approval = if approvals().any(|approval| approval.consumed) {
            ApprovalState::Consumed
        } else {
            approvals()
                .filter(|approval| approval.active(now, profile))
                .map(|approval| approval.expires_at_ms)
                .max()
                .map_or(ApprovalState::None, |expires_at_ms| ApprovalState::Active {
                    expires_at_ms,
                })
        };
        let applied = inner.applies.get(&Self::plan_key(&plan_id));
        Ok(ApplyStatusResult {
            plan: PlanStatus {
                plan_id: plan.id.clone(),
                diff_hash: inner
                    .status_as
                    .diff_hash
                    .clone()
                    .unwrap_or_else(|| plan.diff_hash.clone()),
                profile: inner.status_as.profile.unwrap_or(plan.profile),
                expires_at_ms: unix_ms(plan.stored_at + plan_storage_ttl()),
                applied_at_ms: applied.map(|apply| apply.at_ms),
            },
            gates: ApplyGates {
                profile,
                locked: false,
                live_writes_approved: inner.live_writes_approved,
                transition_blocked: false,
                line: BackupLine::Simulator,
                refused_by: (gated && !inner.live_writes_approved)
                    .then_some(GateRefusal::LiveWritesNotApproved),
            },
            approval: ApprovalStatus {
                required: gated,
                state: approval,
            },
            b0_expected: match inner.status_as.b0_refused {
                Some(refused) => Some(B0Expected::Refused { refused }),
                None => inner.backups.last().map(|backup| {
                    B0Expected::Backup(B0Backup {
                        backup_id: backup.id.clone(),
                        taken_at_ms: OffsetDateTime::parse(
                            &backup.created_at,
                            &time::format_description::well_known::Rfc3339,
                        )
                        .map(unix_ms)
                        .unwrap_or_default(),
                        label: backup.label.clone(),
                    })
                }),
            },
            job: applied
                .filter(|_| !inner.status_as.no_job)
                .map(|apply| ApplyJobStatus {
                    job_id: apply.job_id.clone(),
                    state: inner
                        .status_as
                        .job
                        .as_ref()
                        .map_or(ApplyJobState::Ended, |(state, _, _)| *state),
                    end: inner
                        .status_as
                        .job
                        .as_ref()
                        .map_or(Some(ApplyEnd::Applied), |(_, end, _)| *end),
                    code: inner
                        .status_as
                        .job
                        .as_ref()
                        .and_then(|(_, _, code)| code.clone()),
                    b0_recorded: apply.b0.clone(),
                }),
        })
    }

    async fn rollback(
        &self,
        caller: &CallerIdentity,
        job_id: JobId,
    ) -> Result<ApplyJob, BackendError> {
        Self::require_scope(caller, Scope::Write)?;
        if job_id.0.is_empty() {
            return Err(BackendError::JobNotFound);
        }
        Ok(ApplyJob {
            job_id,
            state: JobState::Succeeded,
            message: "simulated rollback".into(),
        })
    }

    async fn smdr_status(&self, caller: &CallerIdentity) -> Result<SmdrStatus, BackendError> {
        Self::require_scope(caller, Scope::Read)?;
        let inner = self.inner.read().await;
        let counters = caller
            .scopes()
            .contains(Scope::CallLog)
            .then(|| SmdrCounters {
                last_byte_at: None,
                last_line_at: inner.calls.iter().map(|(_, c)| c.rx_ts_utc.clone()).max(),
                lines_today: inner.calls.len() as u64,
                unparsed_count: 0,
                header_mismatch_count: 0,
            });
        Ok(SmdrStatus {
            port_mode: inner.port_mode.clone(),
            counters,
            alerts: Vec::new(),
            cts: kxprov_api::CtsStatus::default(),
        })
    }

    async fn smdr_subscribe(
        &self,
        caller: &CallerIdentity,
        since_id: Option<i64>,
    ) -> Result<SmdrSubscription, BackendError> {
        Self::require_scope(caller, Scope::CallLog)?;
        let live = self.calls_tx.subscribe();
        let inner = self.inner.read().await;
        if inner.port_mode == PortModeView::Disabled {
            return Err(BackendError::CallLog(kxprov_api::SmdrApiError::Disabled));
        }
        let mut replay: Vec<SmdrCallView> = match since_id {
            Some(after) => inner
                .calls
                .iter()
                .filter(|(_, c)| c.id > after)
                .map(|(_, c)| c.clone())
                .collect(),
            None => Vec::new(),
        };
        replay.sort_by_key(|c| c.id);
        Ok(kxprov_api::spawn_smdr_relay(
            replay,
            0,
            live,
            inner.heartbeat,
        ))
    }

    async fn smdr_query(
        &self,
        caller: &CallerIdentity,
        params: SmdrQueryParams,
    ) -> Result<SmdrPage, BackendError> {
        Self::require_scope(caller, Scope::CallLog)?;
        params.validate().map_err(BackendError::CallLog)?;
        let inner = self.inner.read().await;
        if inner.port_mode == PortModeView::Disabled {
            return Err(BackendError::CallLog(kxprov_api::SmdrApiError::Disabled));
        }
        let after_cursor = |c: &SmdrCallView| match &params.cursor {
            Some(cur) => (c.rx_ts_utc.as_str(), c.id) < (cur.rx_ts_utc(), cur.id()),
            None => true,
        };
        let mut rows: Vec<SmdrCallView> = inner
            .calls
            .iter()
            .filter(|(ms, c)| {
                (params.since_ms..params.until_ms).contains(ms)
                    && params.ext.as_deref().is_none_or(|e| e.trim() == c.ext)
                    && params.direction.is_none_or(|d| d == c.direction)
                    && after_cursor(c)
            })
            .map(|(_, c)| c.clone())
            .collect();
        rows.sort_by(|a, b| (b.rx_ts_utc.as_str(), b.id).cmp(&(a.rx_ts_utc.as_str(), a.id)));
        let limit = usize::from(params.limit.get());
        let next = if rows.len() > limit {
            rows.truncate(limit);
            rows.last()
                .map(|c| SmdrCursor::new(c.rx_ts_utc.clone(), c.id))
        } else {
            None
        };
        Ok(SmdrPage {
            calls: rows,
            next,
            gaps: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kxprov_api::TokenId;

    #[test]
    fn ambiguous_plan_prefix_is_rejected() {
        let mut plans = HashMap::new();
        plans.insert(
            "aabbccdd1111111111111111111111".into(),
            ImmutablePlan::from_request(
                Profile::Test,
                PlanChangeRequest {
                    table: 0x24,
                    record: 1,
                    field: "f".into(),
                    new_value: "v".into(),
                    base_bytes: vec![],
                    new_bytes: vec![1],
                },
                Some(TokenId("r".into())),
            )
            .expect("plan"),
        );
        plans.insert(
            "aabbccdd2222222222222222222222".into(),
            ImmutablePlan::from_request(
                Profile::Test,
                PlanChangeRequest {
                    table: 0x24,
                    record: 2,
                    field: "f".into(),
                    new_value: "v".into(),
                    base_bytes: vec![],
                    new_bytes: vec![2],
                },
                Some(TokenId("r".into())),
            )
            .expect("plan"),
        );
        assert!(matches!(
            MockDaemon::resolve_plan_id(&plans, "aabbccdd"),
            Err(BackendError::AmbiguousPlanPrefix)
        ));
    }

    #[test]
    fn plan_prefix_match_is_case_insensitive() {
        let mut plans = HashMap::new();
        let key = "aabbccdd000000000000000000000000";
        plans.insert(
            key.into(),
            ImmutablePlan::from_request(
                Profile::Test,
                PlanChangeRequest {
                    table: 0x24,
                    record: 1,
                    field: "f".into(),
                    new_value: "v".into(),
                    base_bytes: vec![],
                    new_bytes: vec![1],
                },
                Some(TokenId("r".into())),
            )
            .expect("plan"),
        );
        let resolved =
            MockDaemon::resolve_plan_id(&plans, "AABBCCDD").expect("uppercase prefix resolves");
        assert_eq!(resolved.as_str(), key);
    }
}
