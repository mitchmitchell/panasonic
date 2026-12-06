#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use axum::Router;
use kxprov_mock::MockDaemon;
use kxprov_web::{LoginRateLimiter, PasswordVerifier, WebConnectInfo, WebState};

pub fn apply_web_connect(req: &mut Request<Body>, peer: SocketAddr, serve_proxy_trusted: bool) {
    req.extensions_mut().insert(ConnectInfo(peer));
    req.extensions_mut()
        .insert(WebConnectInfo::from_parts(peer, serve_proxy_trusted));
}

/// Serves `router` to one web session that has an id, as the browser of someone who
/// signed in has. Every request made of the app is of that session, so whatever the
/// handlers keep by session, its name to the daemon and its streams among them, is one
/// session's.
///
/// The session is saved once, so that the store holds it and it keeps its id. A
/// router with only the session layer gives a request that sends no cookie a session
/// with no id, and a handler refuses such a request.
pub async fn for_one_session(router: axum::Router) -> axum::Router {
    use tower_sessions::{MemoryStore, Session};
    let session = Session::new(None, Arc::new(MemoryStore::default()), None);
    match session.save().await {
        Ok(()) => router.layer(axum::Extension(session)),
        Err(_) => {
            axum::Router::new().fallback(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR })
        }
    }
}

pub struct TestVerifier;

impl PasswordVerifier for TestVerifier {
    fn verify(&self, password: &str) -> bool {
        password == "test-admin-password"
    }
}

pub fn test_web_state() -> WebState {
    WebState {
        call_streams: Default::default(),
        backend: Arc::new(MockDaemon::new()),
        admin: Arc::new(TestVerifier),
        login_limiter: Arc::new(LoginRateLimiter::new(
            Duration::from_secs(1),
            Duration::from_secs(30),
            Duration::from_secs(300),
        )),
    }
}

#[allow(dead_code)]
pub fn test_router() -> Router {
    kxprov_web::router(test_web_state())
}

pub fn form_urlencoded(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

pub fn cookie_header_from_set_cookies(headers: &axum::http::HeaderMap) -> String {
    use axum::http::header;
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|line| line.split(';').next().unwrap_or(line).trim())
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn merge_cookie_headers(existing: &str, headers: &axum::http::HeaderMap) -> String {
    let mut pairs: std::collections::HashMap<String, String> = existing
        .split(';')
        .filter_map(|part| {
            let part = part.trim();
            let (name, value) = part.split_once('=')?;
            Some((name.to_string(), value.to_string()))
        })
        .collect();
    for line in cookie_header_from_set_cookies(headers).split(';') {
        let line = line.trim();
        if let Some((name, value)) = line.split_once('=') {
            pairs.insert(name.trim().to_string(), value.trim().to_string());
        }
    }
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn with_peer(mut req: Request<Body>) -> Request<Body> {
    apply_web_connect(
        &mut req,
        "127.0.0.1:10001".parse::<SocketAddr>().expect("peer"),
        false,
    );
    req
}
