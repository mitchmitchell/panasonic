//! The web page and passwords and codes: typed twice into masked boxes, never echoed
//! back into the page, never shown by a read, and a slip between the two entries said
//! without naming either.

mod support;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::middleware::from_fn;
use http_body_util::BodyExt;
use kxprov_mock::MockDaemon;
use kxprov_web::require_web_session;
use support::{
    cookie_header_from_set_cookies, form_urlencoded, merge_cookie_headers, test_web_state,
    with_peer,
};
use tower::ServiceExt;
use tower_sessions::cookie::time::Duration as CookieDuration;
use tower_sessions::cookie::SameSite;
use tower_sessions::{Expiry, MemoryStore, SessionManagerLayer};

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
const FIRST: &str = "5937184";
const SECOND: &str = "5937185";

fn holds_either(html: &str) -> bool {
    html.contains(FIRST) || html.contains(SECOND) || html.contains("593718")
}

#[tokio::test]
async fn the_masked_boxes_are_password_boxes_with_nothing_in_them() -> TestResult {
    let app = app_over(Arc::new(MockDaemon::new()));
    let (cookie, _csrf) = signed_in(&app).await?;
    let html = body_string(get(&app, "/", &cookie).await?).await;
    for name in ["secret_value", "secret_value_again"] {
        let tag = html
            .split(&format!("name=\"{name}\""))
            .nth(1)
            .and_then(|rest| rest.split('>').next())
            .ok_or(format!("no {name} box"))?;
        assert!(tag.contains("type=\"password\""), "{name}: {tag}");
        assert!(
            tag.contains("autocomplete=\"new-password\""),
            "{name}: {tag}"
        );
        assert!(!tag.contains("value="), "{name}: {tag}");
    }
    Ok(())
}

#[tokio::test]
async fn two_entries_that_differ_are_refused_naming_neither() -> TestResult {
    let app = app_over(Arc::new(MockDaemon::new()));
    let (cookie, csrf) = signed_in(&app).await?;
    let resp = post(
        &app,
        "/plan",
        &cookie,
        format!(
            "table=20&record=0&field=password_user&new_value=&secret_value={FIRST}&secret_value_again={SECOND}&_csrf={}",
            form_urlencoded(&csrf)
        ),
    )
    .await?;
    let html = body_string(resp).await;
    assert!(html.contains(kxprov_web::SECRET_ENTRIES_DIFFER), "{html}");
    assert!(!holds_either(&html), "{html}");
    Ok(())
}

#[tokio::test]
async fn a_planned_secret_is_never_put_back_into_the_page() -> TestResult {
    let app = app_over(Arc::new(MockDaemon::new()));
    let (cookie, csrf) = signed_in(&app).await?;
    for field in ["password_user", "account_code", "disa_code"] {
        let resp = post(
            &app,
            "/plan",
            &cookie,
            format!(
                "table=20&record=0&field={field}&new_value=&secret_value={FIRST}&secret_value_again={FIRST}&_csrf={}",
                form_urlencoded(&csrf)
            ),
        )
        .await?;
        let html = body_string(resp).await;
        assert!(!holds_either(&html), "{field}: {html}");
    }
    Ok(())
}

#[tokio::test]
async fn a_read_of_a_secret_says_only_whether_it_is_set() -> TestResult {
    let app = app_over(Arc::new(MockDaemon::new()));
    let (cookie, csrf) = signed_in(&app).await?;
    let resp = post(
        &app,
        "/read",
        &cookie,
        format!("table=12&record=1&_csrf={}", form_urlencoded(&csrf)),
    )
    .await?;
    let html = body_string(resp).await;
    assert!(html.contains(kxprov_web::SECRET_SET_LABEL), "{html}");
    assert!(
        !html.contains("900001") && !html.contains("900000"),
        "{html}"
    );
    Ok(())
}

#[tokio::test]
async fn a_plan_is_made_only_by_post() -> TestResult {
    let app = app_over(Arc::new(MockDaemon::new()));
    let (cookie, _csrf) = signed_in(&app).await?;
    let resp = get(
        &app,
        &format!("/plan?table=20&record=0&field=password_user&secret_value={FIRST}&secret_value_again={FIRST}"),
        &cookie,
    )
    .await?;
    assert_ne!(resp.status(), StatusCode::OK);
    let html = body_string(resp).await;
    assert!(!holds_either(&html), "{html}");
    Ok(())
}

async fn plan_page(
    app: &axum::Router,
    cookie: &str,
    csrf: &str,
    form: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let resp = post(
        app,
        "/plan",
        cookie,
        format!("{form}&_csrf={}", form_urlencoded(csrf)),
    )
    .await?;
    Ok(body_string(resp).await)
}

#[tokio::test]
async fn a_secret_in_the_plain_box_is_refused_and_not_echoed() -> TestResult {
    let app = app_over(Arc::new(MockDaemon::new()));
    let (cookie, csrf) = signed_in(&app).await?;
    let html = plan_page(
        &app,
        &cookie,
        &csrf,
        &format!("table=12&record=1&field=account_code&new_value={FIRST}"),
    )
    .await?;
    assert!(html.contains(kxprov_web::SECRET_IN_PLAIN_BOX), "{html}");
    assert!(!holds_either(&html), "{html}");
    Ok(())
}

#[tokio::test]
async fn empty_masked_boxes_plan_nothing_unless_clearing_is_chosen() -> TestResult {
    let app = app_over(Arc::new(MockDaemon::new()));
    let (cookie, csrf) = signed_in(&app).await?;
    let empty = plan_page(&app, &cookie, &csrf, "table=12&record=1&field=account_code").await?;
    assert!(empty.contains(kxprov_web::SECRET_EMPTY), "{empty}");

    let both = plan_page(
        &app,
        &cookie,
        &csrf,
        &format!(
            "table=12&record=1&field=account_code&secret_clear=1&secret_value={FIRST}&secret_value_again={FIRST}"
        ),
    )
    .await?;
    assert!(both.contains(kxprov_web::SECRET_CLEAR_AND_VALUE), "{both}");
    assert!(!holds_either(&both), "{both}");

    let cleared = plan_page(
        &app,
        &cookie,
        &csrf,
        "table=12&record=1&field=account_code&secret_clear=1",
    )
    .await?;
    assert!(!cleared.contains(kxprov_web::SECRET_EMPTY), "{cleared}");
    Ok(())
}

#[tokio::test]
async fn the_system_password_is_not_offered() -> TestResult {
    let app = app_over(Arc::new(MockDaemon::new()));
    let (cookie, _csrf) = signed_in(&app).await?;
    let html = body_string(get(&app, "/", &cookie).await?).await;
    assert!(!html.contains("value=\"password_system\""), "{html}");
    Ok(())
}
