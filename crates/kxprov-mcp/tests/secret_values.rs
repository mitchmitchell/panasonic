//! MCP and passwords and codes: a change of one is refused with fixed words, before
//! anything else, and a value of the wrong type is refused without being echoed. The
//! server runs on an in-memory transport with no caller identity (see
//! `backup_now_arguments.rs`): a call that reaches the tool past these checks is
//! refused there for want of one.

use std::sync::Arc;
use std::time::Duration;

use kxprov_mcp::KxMcpServer;
use kxprov_mock::MockDaemon;
use rmcp::ServiceExt;
use serde_json::{json, Value};
use tokio::io::{
    AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf, WriteHalf,
};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const NO_IDENTITY: &str = "missing MCP identity";
const REPLY_WAIT: Duration = Duration::from_secs(10);

/// Whether `reply` is the tool's own refusal of a caller with no identity, which only
/// the tool gives, and only once it has been called.
fn reached_the_tool(reply: &Value) -> bool {
    reply.pointer("/error/message").and_then(Value::as_str) == Some(NO_IDENTITY)
}

type Served = tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>;

struct Client {
    _server: Served,
    to_server: WriteHalf<DuplexStream>,
    from_server: Lines<BufReader<ReadHalf<DuplexStream>>>,
    next_id: u64,
}

impl Client {
    async fn send(&mut self, message: Value) -> TestResult {
        self.to_server
            .write_all(format!("{message}\n").as_bytes())
            .await?;
        Ok(())
    }

    /// Sends a request and gives the reply to it, whole.
    async fn ask(&mut self, method: &str, params: Value) -> Result<Value, TestError> {
        self.next_id += 1;
        let id = self.next_id;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await?;
        loop {
            let line = tokio::time::timeout(REPLY_WAIT, self.from_server.next_line())
                .await??
                .ok_or("the server closed the transport")?;
            let reply: Value = serde_json::from_str(&line)?;
            if reply.get("id") == Some(&json!(id)) {
                return Ok(reply);
            }
        }
    }

    async fn plan_change(&mut self, arguments: Value) -> Result<Value, TestError> {
        self.ask(
            "tools/call",
            json!({"name": "plan_change", "arguments": arguments}),
        )
        .await
    }
}

/// A client that has made itself known to a server on the mock daemon.
async fn connected() -> Result<Client, TestError> {
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let (their_read, their_write) = tokio::io::split(theirs);
    let server = KxMcpServer::new(Arc::new(MockDaemon::new()));
    let serving: Served = tokio::spawn(async move {
        let running = server.serve((their_read, their_write)).await?;
        running.waiting().await?;
        Ok(())
    });
    let (our_read, to_server) = tokio::io::split(ours);
    let mut client = Client {
        _server: serving,
        to_server,
        from_server: BufReader::new(our_read).lines(),
        next_id: 0,
    };
    let hello = client
        .ask(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "secret-values", "version": "0"},
            }),
        )
        .await?;
    if hello.get("result").is_none() {
        return Err(format!("the server did not answer the hello: {hello}").into());
    }
    client
        .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await?;
    Ok(client)
}

const SENTINEL: u64 = 6203817459;

fn holds_sentinel(reply: &Value) -> bool {
    let text = reply.to_string();
    text.contains("6203817459") || text.contains("620381")
}

#[tokio::test]
async fn a_change_of_a_password_or_code_is_refused_without_its_value() -> TestResult {
    let mut client = connected().await?;
    for field in [
        "account_code",
        "disa_code",
        "password_system",
        "password_user",
        "password_cos",
        " password_user ",
    ] {
        let reply = client
            .plan_change(json!({
                "table": 20, "record": 0, "field": field, "value": SENTINEL.to_string(),
            }))
            .await?;
        assert_eq!(
            reply.pointer("/error/message").and_then(Value::as_str),
            Some(kxprov_mcp::SECRET_CHANGE_REFUSED),
            "{field}: {reply}"
        );
        assert!(!holds_sentinel(&reply), "{field}: {reply}");
    }

    let public = client
        .plan_change(json!({"table": 37, "record": 0, "field": "cid_name", "value": "X"}))
        .await?;
    assert!(reached_the_tool(&public), "{public}");
    Ok(())
}

#[tokio::test]
async fn a_value_of_the_wrong_type_is_refused_without_being_echoed() -> TestResult {
    let mut client = connected().await?;
    for value in [
        json!(SENTINEL),
        json!([SENTINEL]),
        json!({"digits": SENTINEL.to_string()}),
    ] {
        let reply = client
            .plan_change(json!({
                "table": 37, "record": 0, "field": "cid_name", "value": value,
            }))
            .await?;
        assert!(!reached_the_tool(&reply), "{reply}");
        assert!(!holds_sentinel(&reply), "{reply}");
    }
    Ok(())
}
