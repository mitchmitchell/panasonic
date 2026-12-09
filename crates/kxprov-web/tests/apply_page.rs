mod support;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::middleware::from_fn;
use http_body_util::BodyExt;
use kxprov_api::{OperationalMode, Profile, StepUpPurpose};
use kxprov_mock::{MockDaemon, WebCall};
use kxprov_web::require_web_session;
use support::{
    cookie_header_from_set_cookies, form_urlencoded, merge_cookie_headers, test_web_state,
    with_peer,
};
use tower::ServiceExt;
use tower_sessions::cookie::time::Duration as CookieDuration;
use tower_sessions::cookie::SameSite;
use tower_sessions::{Expiry, MemoryStore, SessionManagerLayer};

const WEB_PASSWORD: &str = "the-web-login-password";

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn csrf_of(html: &str) -> Option<String> {
    html.split("name=\"_csrf\" value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .map(str::to_owned)
}

/// A web app over `mock`, with a session layer as the gateway has.
fn app_over(mock: Arc<MockDaemon>) -> axum::Router {
    let mut state = test_web_state();
    state.backend = mock;
    let session = SessionManagerLayer::new(MemoryStore::default())
        .with_secure(true)
        .with_http_only(true)
        .with_same_site(SameSite::Strict)
        .with_expiry(Expiry::OnInactivity(CookieDuration::seconds(900)));
    kxprov_web::router(state)
        .layer(from_fn(require_web_session))
        .layer(session)
}

/// A signed-in session: its cookie and the CSRF token of its dashboard.
async fn signed_in(app: &axum::Router) -> Result<(String, String), Box<dyn std::error::Error>> {
    let get = app
        .clone()
        .oneshot(Request::builder().uri("/login").body(Body::empty())?)
        .await?;
    let cookie = cookie_header_from_set_cookies(get.headers());
    let csrf = csrf_of(&body_string(get).await).ok_or("no csrf on login")?;
    let post = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, "http://127.0.0.1")
                .body(Body::from(format!(
                    "password=test-admin-password&_csrf={}",
                    form_urlencoded(&csrf)
                )))?,
        ))
        .await?;
    assert_eq!(post.status(), StatusCode::SEE_OTHER);
    let cookie = merge_cookie_headers(&cookie, post.headers());
    let dash = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())?,
        )
        .await?;
    let cookie = merge_cookie_headers(&cookie, dash.headers());
    let csrf = csrf_of(&body_string(dash).await).ok_or("no csrf on dashboard")?;
    Ok((cookie, csrf))
}

async fn post(
    app: &axum::Router,
    uri: &str,
    cookie: &str,
    body: String,
) -> Result<axum::response::Response, Box<dyn std::error::Error>> {
    Ok(app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, "http://127.0.0.1")
                .body(Body::from(body))?,
        ))
        .await?)
}

async fn get(
    app: &axum::Router,
    uri: &str,
    cookie: &str,
) -> Result<axum::response::Response, Box<dyn std::error::Error>> {
    Ok(app
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, cookie)
                .body(Body::empty())?,
        )
        .await?)
}

/// Plans a change on the dashboard, and gives the plan id and hash shown.
async fn planned(
    app: &axum::Router,
    cookie: &str,
    csrf: &str,
) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let resp = post(
        app,
        "/plan",
        cookie,
        format!(
            "table=36&record=12&field=cid_number&new_value=5550100&_csrf={}",
            form_urlencoded(csrf)
        ),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_string(resp).await;
    let code_after = |label: &str| {
        html.split(label)
            .nth(1)
            .and_then(|s| s.split("<code class=\"hash-code\">").nth(1))
            .and_then(|s| s.split('<').next())
            .map(str::to_owned)
    };
    let plan_id = code_after("Plan ID:").ok_or("no plan id shown")?;
    let diff_hash = code_after("Full diff hash:").ok_or("no hash shown")?;
    Ok((plan_id, diff_hash, html))
}

fn mock_on(profile: Profile) -> Arc<MockDaemon> {
    Arc::new(MockDaemon::with_mode_profile(
        OperationalMode::Production,
        profile,
    ))
}

#[tokio::test]
async fn an_apply_on_test_steps_up_for_the_apply_and_applies_on_its_grant() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, diff_hash, panel) = planned(&app, &cookie, &csrf).await?;
    assert!(panel.contains(&format!("/plan/{plan_id}/apply")), "{panel}");

    let page = get(&app, &format!("/plan/{plan_id}/apply"), &cookie).await?;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
    let cookie = merge_cookie_headers(&cookie, page.headers());
    let html = body_string(page).await;
    assert!(
        html.contains("5550100") && html.contains(&diff_hash),
        "{html}"
    );
    assert!(
        !html.contains("typed_prefix"),
        "no approval on test: {html}"
    );
    let csrf = csrf_of(&html).ok_or("no csrf on the apply page")?;

    let done = post(
        &app,
        &format!("/plan/{plan_id}/apply"),
        &cookie,
        format!("password={WEB_PASSWORD}&_csrf={}", form_urlencoded(&csrf)),
    )
    .await?;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        done.headers()[header::LOCATION],
        format!("/plan/{plan_id}/apply/status").as_str()
    );
    assert_eq!(
        mock.web_calls().await,
        vec![WebCall::StepUp(StepUpPurpose::Apply), WebCall::ApplyOnGrant]
    );

    let status = get(&app, &format!("/plan/{plan_id}/apply/status"), &cookie).await?;
    assert_eq!(status.status(), StatusCode::OK);
    assert_eq!(status.headers()[header::CACHE_CONTROL], "no-store");
    let html = body_string(status).await;
    assert!(html.contains("Applied."), "{html}");
    assert!(
        !html.contains("http-equiv=\"refresh\""),
        "an ended apply is not asked again: {html}"
    );
    assert!(!html.contains(WEB_PASSWORD));
    Ok(())
}

#[tokio::test]
async fn an_apply_on_prod_approves_first_and_a_refused_approval_stops_before_the_apply(
) -> TestResult {
    let mock = mock_on(Profile::Prod);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    mock.test_set_live_writes_approved(true).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, diff_hash, _) = planned(&app, &cookie, &csrf).await?;
    let page = get(&app, &format!("/plan/{plan_id}/apply"), &cookie).await?;
    let cookie = merge_cookie_headers(&cookie, page.headers());
    let html = body_string(page).await;
    assert!(
        html.contains("name=\"typed_prefix\"") && html.contains("name=\"approve\""),
        "{html}"
    );
    let csrf = csrf_of(&html).ok_or("no csrf")?;
    let uri = format!("/plan/{plan_id}/apply");
    let prefix = &diff_hash[..8];

    let unticked = post(
        &app,
        &uri,
        &cookie,
        format!(
            "password={WEB_PASSWORD}&typed_prefix={prefix}&_csrf={}",
            form_urlencoded(&csrf)
        ),
    )
    .await?;
    assert_eq!(unticked.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(mock.web_calls().await, vec![]);

    let wrong_digits = post(
        &app,
        &uri,
        &cookie,
        format!(
            "password={WEB_PASSWORD}&typed_prefix=ffffffff&approve=yes&_csrf={}",
            form_urlencoded(&csrf)
        ),
    )
    .await?;
    assert_eq!(wrong_digits.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_string(wrong_digits).await;
    assert!(html.contains("first 8"), "{html}");
    assert!(!html.contains("approval is recorded"), "{html}");
    assert_eq!(
        mock.web_calls().await,
        vec![
            WebCall::StepUp(StepUpPurpose::Approve),
            WebCall::ApproveOnGrant
        ],
        "a refused approval stops before the apply's step-up"
    );

    let done = post(
        &app,
        &uri,
        &cookie,
        format!(
            "password={WEB_PASSWORD}&typed_prefix={}&approve=yes&_csrf={}",
            prefix.to_uppercase(),
            form_urlencoded(&csrf)
        ),
    )
    .await?;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        mock.web_calls().await[2..],
        [
            WebCall::StepUp(StepUpPurpose::Approve),
            WebCall::ApproveOnGrant,
            WebCall::StepUp(StepUpPurpose::Apply),
            WebCall::ApplyOnGrant,
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_is_403_and_nothing_is_approved_or_applied() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let wrong = post(
        &app,
        &format!("/plan/{plan_id}/apply"),
        &cookie,
        format!("password=not-it&_csrf={}", form_urlencoded(&csrf)),
    )
    .await?;
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
    assert_eq!(wrong.headers()[header::CACHE_CONTROL], "no-store");
    let html = body_string(wrong).await;
    assert!(html.contains("not the web login password"), "{html}");
    assert!(
        !html.contains("not-it"),
        "the password typed is not shown again"
    );
    assert_eq!(
        mock.web_calls().await,
        vec![WebCall::StepUp(StepUpPurpose::Apply)]
    );
    Ok(())
}

#[tokio::test]
async fn a_plan_this_session_did_not_make_or_a_bad_id_is_the_same_404() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let (other_cookie, _) = signed_in(&app).await?;

    let mut bodies = Vec::new();
    for (uri, cookie) in [
        (format!("/plan/{plan_id}/apply"), other_cookie.as_str()),
        (
            format!("/plan/{plan_id}/apply/status"),
            other_cookie.as_str(),
        ),
        (
            format!("/plan/{}/apply", kxprov_mock::A_PLAN_ID_FOR_TESTS),
            cookie.as_str(),
        ),
        ("/plan/not-a-plan-id/apply".to_owned(), cookie.as_str()),
        (format!("/plan/{}/apply", &plan_id[..8]), cookie.as_str()),
    ] {
        let resp = get(&app, &uri, cookie).await?;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
        bodies.push(body_string(resp).await);
    }
    assert!(
        bodies.windows(2).all(|two| two[0] == two[1]),
        "one page for all"
    );
    assert_eq!(mock.web_calls().await, vec![]);
    Ok(())
}

#[tokio::test]
async fn what_is_approved_and_applied_is_the_session_s_plan_whatever_the_form_says() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let done = post(
        &app,
        &format!("/plan/{plan_id}/apply"),
        &cookie,
        format!(
            "password={WEB_PASSWORD}&plan_id={other}&diff_hash={zeros}&profile=prod&_csrf={}",
            form_urlencoded(&csrf),
            other = kxprov_mock::A_PLAN_ID_FOR_TESTS,
            zeros = "0".repeat(64),
        ),
    )
    .await?;
    assert_eq!(
        done.status(),
        StatusCode::SEE_OTHER,
        "the extra fields are ignored"
    );
    assert_eq!(
        mock.web_calls().await,
        vec![WebCall::StepUp(StepUpPurpose::Apply), WebCall::ApplyOnGrant]
    );
    Ok(())
}

#[tokio::test]
async fn a_bad_csrf_token_is_refused_before_any_daemon_call() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let refused = post(
        &app,
        &format!("/plan/{plan_id}/apply"),
        &cookie,
        format!("password={WEB_PASSWORD}&_csrf=not-the-token"),
    )
    .await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let html = body_string(refused).await;
    assert!(
        !html.contains("not the web login password"),
        "a CSRF 403 reads otherwise: {html}"
    );
    assert_eq!(mock.web_calls().await, vec![]);
    Ok(())
}

#[tokio::test]
async fn with_web_apply_off_the_panel_says_why_and_links_nowhere() -> TestResult {
    let mock = mock_on(Profile::Test);
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, panel) = planned(&app, &cookie, &csrf).await?;
    assert!(
        !panel.contains(&format!("/plan/{plan_id}/apply")),
        "{panel}"
    );
    assert!(panel.contains("Applying from this page is off"), "{panel}");
    Ok(())
}

/// Applies the session's plan on test, and gives the status page's path.
async fn applied_on_test(
    app: &axum::Router,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let (cookie, csrf) = signed_in(app).await?;
    let (plan_id, _, _) = planned(app, &cookie, &csrf).await?;
    let done = post(
        app,
        &format!("/plan/{plan_id}/apply"),
        &cookie,
        format!("password={WEB_PASSWORD}&_csrf={}", form_urlencoded(&csrf)),
    )
    .await?;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    let cookie = merge_cookie_headers(&cookie, done.headers());
    Ok((cookie, format!("/plan/{plan_id}/apply/status")))
}

#[tokio::test]
async fn the_status_page_asks_again_only_while_the_apply_is_queued_or_running() -> TestResult {
    use kxprov_api::{ApplyEnd, ApplyJobState};
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, uri) = applied_on_test(&app).await?;
    for (state, end, asks_again, says) in [
        (ApplyJobState::Queued, None, true, "Queued"),
        (ApplyJobState::Running, None, true, "Running"),
        (
            ApplyJobState::Ended,
            Some(ApplyEnd::MayHaveSent),
            false,
            "may have changed",
        ),
        (
            ApplyJobState::Ended,
            Some(ApplyEnd::NothingSent),
            false,
            "Not applied",
        ),
    ] {
        mock.test_show_jobs_as(state, end).await;
        let resp = get(&app, &uri, &cookie).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        let html = body_string(resp).await;
        assert_eq!(
            html.contains("http-equiv=\"refresh\""),
            asks_again,
            "{state:?} {end:?}: {html}"
        );
        assert!(html.contains(says), "{state:?} {end:?}: {html}");
        assert!(!html.contains("Applied."), "{state:?} {end:?}: {html}");
    }
    Ok(())
}

#[tokio::test]
async fn a_second_submit_of_an_applied_plan_goes_to_its_status_and_asks_nothing() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let uri = format!("/plan/{plan_id}/apply");
    let body = format!("password={WEB_PASSWORD}&_csrf={}", form_urlencoded(&csrf));
    let first = post(&app, &uri, &cookie, body.clone()).await?;
    assert_eq!(first.status(), StatusCode::SEE_OTHER);
    let cookie = merge_cookie_headers(&cookie, first.headers());
    let calls = mock.web_calls().await.len();

    let again = post(&app, &uri, &cookie, body).await?;
    assert_eq!(again.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        again.headers()[header::LOCATION],
        format!("/plan/{plan_id}/apply/status").as_str()
    );
    assert_eq!(mock.web_calls().await.len(), calls, "no second step-up");

    let page = get(&app, &uri, &cookie).await?;
    let html = body_string(page).await;
    assert!(
        !html.contains("name=\"password\""),
        "no form for an applied plan: {html}"
    );
    Ok(())
}

#[tokio::test]
async fn nothing_on_the_pages_or_their_headers_holds_the_password_or_a_grant() -> TestResult {
    let mock = mock_on(Profile::Prod);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    mock.test_set_live_writes_approved(true).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, diff_hash, _) = planned(&app, &cookie, &csrf).await?;
    let uri = format!("/plan/{plan_id}/apply");
    let done = post(
        &app,
        &uri,
        &cookie,
        format!(
            "password={WEB_PASSWORD}&typed_prefix={}&approve=yes&_csrf={}",
            &diff_hash[..8],
            form_urlencoded(&csrf)
        ),
    )
    .await?;
    let cookie = merge_cookie_headers(&cookie, done.headers());
    let mut seen = format!("{:?}", done.headers());
    seen.push_str(&body_string(done).await);
    for path in [uri.clone(), format!("{uri}/status")] {
        let resp = get(&app, &path, &cookie).await?;
        seen.push_str(&format!("{:?}", resp.headers()));
        seen.push_str(&body_string(resp).await);
    }
    assert!(!seen.contains(WEB_PASSWORD));
    assert!(!seen.contains("grant"), "{seen}");
    Ok(())
}

#[tokio::test]
async fn a_busy_status_read_is_a_whole_page_that_asks_again() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, uri) = applied_on_test(&app).await?;
    mock.test_refuse_apply_status(Some(kxprov_mock::BackendError::ApplyStatusBusy))
        .await;
    let resp = get(&app, &uri, &cookie).await?;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers()[header::RETRY_AFTER], "1");
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let html = body_string(resp).await;
    assert!(
        html.contains("<html") && html.contains("site-header"),
        "{html}"
    );
    assert!(html.contains("http-equiv=\"refresh\""), "{html}");
    assert!(html.contains("Check again"), "{html}");
    Ok(())
}

/// The three routes of a plan, as a session sends them: the confirm page, the form and
/// the status page.
async fn every_route_answers(
    app: &axum::Router,
    plan_id: &str,
    cookie: &str,
    csrf: &str,
) -> Result<Vec<axum::response::Response>, Box<dyn std::error::Error>> {
    let uri = format!("/plan/{plan_id}/apply");
    Ok(vec![
        get(app, &uri, cookie).await?,
        post(
            app,
            &uri,
            cookie,
            format!("password={WEB_PASSWORD}&_csrf={}", form_urlencoded(csrf)),
        )
        .await?,
        get(app, &format!("{uri}/status"), cookie).await?,
    ])
}

#[tokio::test]
async fn a_plan_the_daemon_holds_with_another_hash_or_profile_is_the_fixed_404() -> TestResult {
    let other_hash = kxprov_mock::StatusShownAs {
        diff_hash: Some(kxprov_api::DiffHash("ab".repeat(32))),
        ..Default::default()
    };
    let other_profile = kxprov_mock::StatusShownAs {
        profile: Some(Profile::Prod),
        ..Default::default()
    };
    for status_as in [other_hash, other_profile] {
        let mock = mock_on(Profile::Test);
        mock.test_set_web_password(Some(WEB_PASSWORD)).await;
        let app = app_over(mock.clone());
        let (cookie, csrf) = signed_in(&app).await?;
        let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
        let page = get(&app, &format!("/plan/{plan_id}/apply"), &cookie).await?;
        let cookie = merge_cookie_headers(&cookie, page.headers());
        mock.test_status_as(status_as.clone()).await;
        for resp in every_route_answers(&app, &plan_id, &cookie, &csrf).await? {
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{status_as:?}");
            assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        }
        assert_eq!(mock.web_calls().await, vec![], "{status_as:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_plan_a_gate_or_its_backup_refuses_gets_no_form_and_no_step_up() -> TestResult {
    let gated = mock_on(Profile::Prod);
    let no_backup = mock_on(Profile::Test);
    no_backup
        .test_status_as(kxprov_mock::StatusShownAs {
            b0_refused: Some(kxprov_api::B0Refusal::NoBackup),
            ..Default::default()
        })
        .await;
    for (mock, says) in [
        (gated, "Live writes are not turned on"),
        (no_backup, "Take a backup first"),
    ] {
        mock.test_set_web_password(Some(WEB_PASSWORD)).await;
        let app = app_over(mock.clone());
        let (cookie, csrf) = signed_in(&app).await?;
        let (plan_id, diff_hash, _) = planned(&app, &cookie, &csrf).await?;
        let uri = format!("/plan/{plan_id}/apply");
        let page = get(&app, &uri, &cookie).await?;
        assert_eq!(page.status(), StatusCode::OK);
        let cookie = merge_cookie_headers(&cookie, page.headers());
        let html = body_string(page).await;
        assert!(!html.contains("name=\"password\""), "{html}");
        assert!(html.contains(says), "{html}");
        let refused = post(
            &app,
            &uri,
            &cookie,
            format!(
                "password={WEB_PASSWORD}&typed_prefix={}&approve=yes&_csrf={}",
                &diff_hash[..8],
                form_urlencoded(&csrf)
            ),
        )
        .await?;
        assert_eq!(refused.status(), StatusCode::CONFLICT);
        assert!(!body_string(refused).await.contains("name=\"password\""));
        assert_eq!(mock.web_calls().await, vec![]);
    }
    Ok(())
}

#[tokio::test]
async fn an_approval_held_is_said_once_recorded_and_then_skips_the_approve_step() -> TestResult {
    let mock = mock_on(Profile::Prod);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    mock.test_set_live_writes_approved(true).await;
    mock.test_refuse_apply(Some((kxprov_mock::BackendError::PbxTransport, false)))
        .await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, diff_hash, _) = planned(&app, &cookie, &csrf).await?;
    let uri = format!("/plan/{plan_id}/apply");
    let refused = post(
        &app,
        &uri,
        &cookie,
        format!(
            "password={WEB_PASSWORD}&typed_prefix={}&approve=yes&_csrf={}",
            &diff_hash[..8],
            form_urlencoded(&csrf)
        ),
    )
    .await?;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    let html = body_string(refused).await;
    assert!(html.contains("The approval is recorded."), "{html}");
    assert!(
        html.contains("name=\"password\""),
        "a line fault may pass: {html}"
    );
    assert!(!html.contains("name=\"typed_prefix\""), "{html}");
    let calls = mock.web_calls().await.len();
    assert_eq!(calls, 4);

    let page = get(&app, &uri, &cookie).await?;
    let html = body_string(page).await;
    assert!(!html.contains("name=\"typed_prefix\""), "{html}");
    assert!(html.contains("held, ready to use"), "{html}");

    mock.test_refuse_apply(None).await;
    let done = post(
        &app,
        &uri,
        &cookie,
        format!("password={WEB_PASSWORD}&_csrf={}", form_urlencoded(&csrf)),
    )
    .await?;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        mock.web_calls().await[calls..],
        [WebCall::StepUp(StepUpPurpose::Apply), WebCall::ApplyOnGrant]
    );
    Ok(())
}

#[tokio::test]
async fn an_apply_whose_reply_was_lost_goes_to_its_status_and_that_asks_again() -> TestResult {
    use kxprov_api::ApplyJobState;
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    mock.test_refuse_apply(Some((kxprov_mock::BackendError::Internal, true)))
        .await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    mock.test_show_jobs_as(ApplyJobState::Queued, None).await;
    let lost = post(
        &app,
        &format!("/plan/{plan_id}/apply"),
        &cookie,
        format!("password={WEB_PASSWORD}&_csrf={}", form_urlencoded(&csrf)),
    )
    .await?;
    assert_eq!(lost.status(), StatusCode::SEE_OTHER);
    let status_uri = format!("/plan/{plan_id}/apply/status");
    assert_eq!(lost.headers()[header::LOCATION], status_uri.as_str());
    let cookie = merge_cookie_headers(&cookie, lost.headers());
    let html = body_string(get(&app, &status_uri, &cookie).await?).await;
    assert!(html.contains("Queued"), "{html}");
    assert!(html.contains("http-equiv=\"refresh\""), "{html}");
    Ok(())
}

#[tokio::test]
async fn a_refusal_of_the_plan_itself_offers_only_planning_again() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    mock.test_refuse_apply(Some((kxprov_mock::BackendError::LiveBaseChanged, false)))
        .await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let refused = post(
        &app,
        &format!("/plan/{plan_id}/apply"),
        &cookie,
        format!("password={WEB_PASSWORD}&_csrf={}", form_urlencoded(&csrf)),
    )
    .await?;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(refused.headers()[header::CACHE_CONTROL], "no-store");
    let html = body_string(refused).await;
    assert!(!html.contains("name=\"password\""), "{html}");
    assert!(html.contains("Plan the change again"), "{html}");
    Ok(())
}

#[tokio::test]
async fn a_plan_recorded_as_applied_with_no_job_shows_only_its_status() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let uri = format!("/plan/{plan_id}/apply");
    let body = format!("password={WEB_PASSWORD}&_csrf={}", form_urlencoded(&csrf));
    let first = post(&app, &uri, &cookie, body.clone()).await?;
    assert_eq!(first.status(), StatusCode::SEE_OTHER);
    let cookie = merge_cookie_headers(&cookie, first.headers());
    mock.test_status_as(kxprov_mock::StatusShownAs {
        no_job: true,
        ..Default::default()
    })
    .await;
    let calls = mock.web_calls().await.len();
    for resp in [
        get(&app, &uri, &cookie).await?,
        post(&app, &uri, &cookie, body).await?,
    ] {
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()[header::LOCATION],
            format!("{uri}/status").as_str()
        );
    }
    assert_eq!(mock.web_calls().await.len(), calls);
    let html = body_string(get(&app, &format!("{uri}/status"), &cookie).await?).await;
    assert!(html.contains("Applied."), "{html}");
    assert!(html.contains("write log"), "{html}");
    assert!(!html.contains("Not applied"), "{html}");
    assert!(!html.contains("daemon"), "{html}");
    Ok(())
}

#[tokio::test]
async fn a_refused_status_read_on_the_confirm_page_is_not_cached() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    mock.test_refuse_apply_status(Some(kxprov_mock::BackendError::Internal))
        .await;
    let resp = get(&app, &format!("/plan/{plan_id}/apply"), &cookie).await?;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    Ok(())
}

#[tokio::test]
async fn an_empty_password_or_digits_that_are_no_prefix_cost_no_step_up() -> TestResult {
    let mock = mock_on(Profile::Prod);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    mock.test_set_live_writes_approved(true).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, diff_hash, _) = planned(&app, &cookie, &csrf).await?;
    let uri = format!("/plan/{plan_id}/apply");
    let csrf = form_urlencoded(&csrf);
    for body in [
        format!(
            "password=&typed_prefix={}&approve=yes&_csrf={csrf}",
            &diff_hash[..8]
        ),
        format!("password={WEB_PASSWORD}&typed_prefix=xyz&approve=yes&_csrf={csrf}"),
        format!("password={WEB_PASSWORD}&approve=yes&_csrf={csrf}"),
    ] {
        let resp = post(&app, &uri, &cookie, body.clone()).await?;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
    assert_eq!(mock.web_calls().await, vec![]);
    Ok(())
}

#[tokio::test]
async fn a_form_that_cannot_be_read_is_a_400_and_asks_the_daemon_nothing() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let unreadable = post(
        &app,
        &format!("/plan/{plan_id}/apply"),
        &cookie,
        format!("password=a&password=b&_csrf={}", form_urlencoded(&csrf)),
    )
    .await?;
    assert_eq!(unreadable.status(), StatusCode::BAD_REQUEST);
    assert_eq!(mock.web_calls().await, vec![]);
    Ok(())
}

#[tokio::test]
async fn logging_out_ends_the_session_that_holds_the_plan() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let uri = format!("/plan/{plan_id}/apply");
    assert_eq!(get(&app, &uri, &cookie).await?.status(), StatusCode::OK);

    let out = post(
        &app,
        "/logout",
        &cookie,
        format!("_csrf={}", form_urlencoded(&csrf)),
    )
    .await?;
    assert!(out.status().is_redirection(), "{}", out.status());

    let again = get(&app, &uri, &cookie).await?;
    assert_ne!(again.status(), StatusCode::OK);
    assert!(!body_string(again).await.contains("name=\"password\""));
    Ok(())
}

#[tokio::test]
async fn the_status_of_a_plan_with_no_apply_says_so_and_not_that_it_was_applied() -> TestResult {
    let mock = mock_on(Profile::Test);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let page = get(&app, &format!("/plan/{plan_id}/apply/status"), &cookie).await?;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    assert!(html.contains("Not applied"), "{html}");
    assert!(
        html.contains("No apply of this plan has been queued"),
        "{html}"
    );
    assert!(!html.contains("records this plan as applied"), "{html}");
    assert!(!html.contains("name=\"password\""), "{html}");
    Ok(())
}

#[tokio::test]
async fn the_apply_page_names_the_profile_the_plan_was_made_for() -> TestResult {
    for (profile, named) in [(Profile::Test, "test"), (Profile::Prod, "prod")] {
        let mock = mock_on(profile);
        mock.test_set_web_password(Some(WEB_PASSWORD)).await;
        let app = app_over(mock.clone());
        let (cookie, csrf) = signed_in(&app).await?;
        let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
        let page = get(&app, &format!("/plan/{plan_id}/apply"), &cookie).await?;
        assert_eq!(page.status(), StatusCode::OK);
        let html = body_string(page).await;
        assert!(html.contains(&format!("({named}, held until")), "{html}");
    }
    Ok(())
}

#[tokio::test]
async fn a_recorded_approval_is_still_said_when_the_status_cannot_be_read_again() -> TestResult {
    let mock = mock_on(Profile::Prod);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    mock.test_set_live_writes_approved(true).await;
    mock.test_refuse_apply(Some((kxprov_mock::BackendError::PbxTransport, false)))
        .await;
    mock.test_refuse_apply_status_after_refused_apply(Some(kxprov_mock::BackendError::Internal))
        .await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, diff_hash, _) = planned(&app, &cookie, &csrf).await?;
    let refused = post(
        &app,
        &format!("/plan/{plan_id}/apply"),
        &cookie,
        format!(
            "password={WEB_PASSWORD}&typed_prefix={}&approve=yes&_csrf={}",
            &diff_hash[..kxprov_api::TYPED_PREFIX_HEX_DIGITS],
            form_urlencoded(&csrf)
        ),
    )
    .await?;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.headers()[header::CACHE_CONTROL], "no-store");
    let html = body_string(refused).await;
    assert!(html.contains("The approval is recorded."), "{html}");
    assert!(html.contains("line could not be opened"), "{html}");
    assert!(
        html.contains("<h1>Not applied</h1>"),
        "the error page, not the confirm page: {html}"
    );
    assert!(!html.contains("name=\"password\""), "{html}");
    Ok(())
}

#[tokio::test]
async fn the_apply_form_names_and_limits_the_typed_digits_by_the_length_checked() -> TestResult {
    let mock = mock_on(Profile::Prod);
    mock.test_set_web_password(Some(WEB_PASSWORD)).await;
    mock.test_set_live_writes_approved(true).await;
    let app = app_over(mock.clone());
    let (cookie, csrf) = signed_in(&app).await?;
    let (plan_id, _, _) = planned(&app, &cookie, &csrf).await?;
    let page = get(&app, &format!("/plan/{plan_id}/apply"), &cookie).await?;
    let html = body_string(page).await;
    let digits = kxprov_api::TYPED_PREFIX_HEX_DIGITS;
    assert!(
        html.contains(&format!(
            "type the first {digits} characters of the plan hash shown above"
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "First {digits} characters of the plan hash</label>"
        )),
        "{html}"
    );
    assert!(html.contains(&format!("maxlength=\"{digits}\"")), "{html}");
    Ok(())
}
