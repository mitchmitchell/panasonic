//! `backup_now` called through the tool router itself, as a client calls it: with no
//! `arguments` at all, with a note, and with arguments that are not its parameters.
//!
//! The server is served over an in-memory transport, which carries no caller identity.
//! So a call that reaches the tool is refused there, with [`NO_IDENTITY`], and a call
//! whose arguments the router does not take never gets that far. That is how these
//! tests tell the two apart: the refusal for want of an identity is the mark that the
//! router took the arguments and called the tool. That message is this crate's own.
//! Nothing here goes by the wording of a message of the router's.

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

/// Whether `reply` says the call failed, as an error or as a tool result that is one.
fn was_refused(reply: &Value) -> bool {
    reply.get("error").is_some() || reply.pointer("/result/isError") == Some(&json!(true))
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

    /// Calls `backup_now` with `arguments`, or with none where `arguments` is `None`,
    /// and gives the reply.
    async fn backup_now(&mut self, arguments: Option<Value>) -> Result<Value, TestError> {
        let mut params = json!({"name": "backup_now"});
        if let (Some(arguments), Some(params)) = (arguments, params.as_object_mut()) {
            params.insert("arguments".to_owned(), arguments);
        }
        self.ask("tools/call", params).await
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
                "clientInfo": {"name": "backup-now-arguments", "version": "0"},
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

#[tokio::test]
async fn a_call_with_no_arguments_reaches_the_tool_as_a_call_with_a_note_does() -> TestResult {
    let mut client = connected().await?;

    let with_a_note = client
        .backup_now(Some(json!({"note": "BEFORE THE MOVE"})))
        .await?;
    assert!(reached_the_tool(&with_a_note), "{with_a_note}");

    for (sent, arguments) in [
        ("no arguments at all", None),
        ("an empty object", Some(json!({}))),
        ("a null note", Some(json!({"note": null}))),
    ] {
        let reply = client.backup_now(arguments).await?;
        assert!(
            reached_the_tool(&reply),
            "{sent}: the router did not call the tool: {reply}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn arguments_that_are_not_the_tools_parameters_never_reach_it() -> TestResult {
    let mut client = connected().await?;
    for not_a_note in [json!({"note": 7}), json!({"note": ["A"]})] {
        let reply = client.backup_now(Some(not_a_note.clone())).await?;
        assert!(was_refused(&reply), "{not_a_note}: {reply}");
        assert!(
            !reached_the_tool(&reply) && !reply.to_string().contains(NO_IDENTITY),
            "{not_a_note}: the tool was called: {reply}"
        );
    }
    Ok(())
}
