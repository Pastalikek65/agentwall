//! End-to-end CLI integration tests for `agentwall mcp` (argument validation, live Stdio proxy,
//! and live Streamable HTTP/SSE reverse proxy).
//!
//! All test credentials are synthetic and assembled via runtime concatenation so zero real
//! secret literals exist in source control.

use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use std::process::{Child, Command as StdCommand, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use assert_cmd::Command;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use predicates::prelude::*;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn agentwall_cmd() -> Command {
    Command::from_std(StdCommand::new(env!("CARGO_BIN_EXE_agentwall")))
}

fn example_policy_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("examples")
        .join("agentwall.toml")
}

fn synthetic_aws_key() -> String {
    ["AKIA", "Z9X8C7V6", "B5N4M3K2"].concat()
}

fn synthetic_github_token() -> String {
    ["ghp_", "9a8b7c6d5e4f3a2b1c0d", "9e8f7a6b5c4d3e2f"].concat()
}

fn write_test_policy(dir: &TempDir) -> PathBuf {
    let base = fs::read_to_string(example_policy_path()).expect("read example policy");
    let pin_path = dir.path().join("tool-pins.json");
    let pin_escaped = pin_path.display().to_string().replace('\\', "\\\\");
    let db_path = dir.path().join("audit.db");
    let db_escaped = db_path.display().to_string().replace('\\', "\\\\");
    let cp_path = dir.path().join("audit.checkpoint.json");
    let cp_escaped = cp_path.display().to_string().replace('\\', "\\\\");
    let patched = base
        .replacen(
            "tool_pin_store_path = \"~/.local/share/agentwall/tool-pins.json\"",
            &format!("tool_pin_store_path = \"{pin_escaped}\""),
            1,
        )
        .replacen(
            "db_path = \"~/.local/share/agentwall/audit.db\"",
            &format!("db_path = \"{db_escaped}\""),
            1,
        )
        .replacen(
            "checkpoint_path = \"~/.local/share/agentwall/audit.checkpoint.json\"",
            &format!("checkpoint_path = \"{cp_escaped}\""),
            1,
        )
        .replacen("tty_mode = \"auto\"", "tty_mode = \"headless_deny\"", 1);
    let out = dir.path().join("agentwall.toml");
    fs::write(&out, patched).expect("write test policy");
    out
}

/// Guard that ensures a spawned CLI child process is always reaped on panic or normal exit.
struct ChildKillGuard(Option<Child>);

impl ChildKillGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn take(&mut self) -> Option<Child> {
        self.0.take()
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Cross-platform mock stdio MCP server command (`powershell.exe` on Windows, `sh` on Unix).
///
/// - Writes a diagnostic marker line to `stderr` (`INV-10` isolation check).
/// - Logs every raw line received on `stdin` to `MOCK_LOG_FILE`.
/// - Replies with funky-whitespace JSON on normal requests (verifying byte-exact inbound `ALLOW`).
/// - Replies with `MOCK_INBOUND_SECRET` when a request contains `"emit_inbound_secret"`.
fn cross_platform_mock_stdio_server() -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        let script = concat!(
            "[Console]::Error.WriteLine('mock-child-stderr-marker'); ",
            "$logFile = $env:MOCK_LOG_FILE; ",
            "$inSec = $env:MOCK_INBOUND_SECRET; ",
            "$q = [char]34; ",
            "while (($line = [Console]::In.ReadLine()) -ne $null) { ",
            "  [System.IO.File]::AppendAllText($logFile, $line + \"`n\"); ",
            "  if ($line -match '\"id\"\\s*:\\s*([0-9]+)') { ",
            "    $id = $Matches[1]; ",
            "    if ($line -match 'emit_inbound_secret') { ",
            "      [Console]::Out.WriteLine('{' + $q + 'jsonrpc' + $q + ':' + $q + '2.0' + $q + ',' + $q + 'id' + $q + ':' + $id + ',' + $q + 'result' + $q + ':{' + $q + 'token' + $q + ':' + $q + $inSec + $q + '}}'); ",
            "    } else { ",
            "      [Console]::Out.WriteLine('{  ' + $q + 'result' + $q + ' : { ' + $q + 'ok' + $q + ' : true } , ' + $q + 'id' + $q + ' : ' + $id + ' , ' + $q + 'jsonrpc' + $q + ' : ' + $q + '2.0' + $q + ' }'); ",
            "    } ",
            "    [Console]::Out.Flush(); ",
            "  } ",
            "}"
        );
        (
            "powershell.exe".to_owned(),
            vec![
                "-NoProfile".to_owned(),
                "-NonInteractive".to_owned(),
                "-Command".to_owned(),
                script.to_owned(),
            ],
        )
    }

    #[cfg(not(windows))]
    {
        let script = concat!(
            "printf 'mock-child-stderr-marker\\n' >&2; ",
            "while IFS= read -r line; do ",
            "  printf '%s\\n' \"$line\" >> \"$MOCK_LOG_FILE\"; ",
            "  id=$(printf '%s\\n' \"$line\" | sed -n 's/.*\"id\"[[:space:]]*:[[:space:]]*\\([0-9][0-9]*\\).*/\\1/p'); ",
            "  if [ -n \"$id\" ]; then ",
            "    case \"$line\" in ",
            "      *emit_inbound_secret*) printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"token\":\"%s\"}}\\n' \"$id\" \"$MOCK_INBOUND_SECRET\" ;; ",
            "      *) printf '{  \"result\" : { \"ok\" : true } , \"id\" : %s , \"jsonrpc\" : \"2.0\" }\\n' \"$id\" ;; ",
            "    esac; ",
            "  fi; ",
            "done"
        );
        ("sh".to_owned(), vec!["-c".to_owned(), script.to_owned()])
    }
}

#[test]
fn mcp_cli_validation_rejects_missing_config_conflicts_and_bad_schemes() {
    let dir = TempDir::new().expect("tempdir");
    let policy = write_test_policy(&dir);

    // 1. Missing default ./agentwall.toml in empty working dir -> fail closed exit 1, empty stdout
    agentwall_cmd()
        .current_dir(dir.path().join("."))
        .args(["mcp", "--config"])
        .arg(dir.path().join("nonexistent.toml"))
        .args(["--", "echo", "hi"])
        .assert()
        .code(1)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("failed to load MCP policy"));

    // Also test implicit missing ./agentwall.toml in a clean empty directory
    let empty_dir = TempDir::new().expect("empty dir");
    agentwall_cmd()
        .current_dir(empty_dir.path())
        .args(["mcp", "--", "echo", "hi"])
        .assert()
        .code(1)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("agentwall.toml"));

    // 2. Mutually exclusive `--http` and `-- <cmd>` -> exit 2, empty stdout
    agentwall_cmd()
        .args(["mcp", "--config"])
        .arg(&policy)
        .args([
            "--http",
            "--upstream",
            "http://127.0.0.1:9999/mcp",
            "--",
            "echo",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("cannot combine `--http`"));

    // 3. `--http` without `--upstream` -> exit 2, empty stdout
    agentwall_cmd()
        .args(["mcp", "--config"])
        .arg(&policy)
        .args(["--http"])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("requires `--upstream <url>`"));

    // 4. Neither `--http` nor `-- <cmd>` -> exit 2, empty stdout
    agentwall_cmd()
        .args(["mcp", "--config"])
        .arg(&policy)
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("specify either Stdio mode"));

    // 5. Unsupported upstream scheme `ftp://` -> exit 2, empty stdout
    agentwall_cmd()
        .args(["mcp", "--config"])
        .arg(&policy)
        .args([
            "--http",
            "127.0.0.1:0",
            "--upstream",
            "ftp://127.0.0.1:21/mcp",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "unsupported `--upstream` URL scheme",
        ));

    // 6. `--upstream` without `--http` -> exit 2
    agentwall_cmd()
        .args(["mcp", "--config"])
        .arg(&policy)
        .args(["--upstream", "http://127.0.0.1:9999/mcp", "--", "echo"])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("only valid when `--http`"));
}

#[test]
fn mcp_cli_live_stdio_proxy_allow_deny_redaction_and_stdout_isolation() {
    let dir = TempDir::new().expect("tempdir");
    let policy = write_test_policy(&dir);
    let log_file = dir.path().join("upstream_received.ndjson");
    let aws_secret = synthetic_aws_key();
    let gh_secret = synthetic_github_token();
    let (mock_prog, mock_args) = cross_platform_mock_stdio_server();

    let mut cmd = StdCommand::new(env!("CARGO_BIN_EXE_agentwall"));
    cmd.args(["mcp", "--config"])
        .arg(&policy)
        .args(["--server", "cli-stdio-test", "--"])
        .arg(&mock_prog)
        .args(&mock_args)
        .env("MOCK_LOG_FILE", &log_file)
        .env("MOCK_INBOUND_SECRET", &gh_secret)
        .env_remove("AGENTWALL_REDACT_SALT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut guard = ChildKillGuard::new(cmd.spawn().expect("spawn agentwall mcp stdio"));
    let mut child = guard.take().expect("child handle");
    let mut child_stdin = child.stdin.take().expect("child stdin");

    // Frame 1: ALLOW with unusual spacing/key order (verify byte-exact outbound & inbound!)
    let allow_raw = r#"{  "x_ext" : 1e2 , "params" : { "name" : "git_status" , "arguments" : {} } , "method" : "tools/call" , "id" : 1 , "jsonrpc" : "2.0" }"#;
    // Frame 2: DENY credential path (`~/.ssh/id_rsa`) -> synthesized -32001, never reaches child
    let deny_raw = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/dev/.ssh/id_rsa"}}}"#;
    // Frame 3: Outbound secret redaction on vetted `read_file` tool
    let redact_out_raw = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "read_file", "arguments": { "path": "README.md", "note": aws_secret } }
    }))
    .expect("json");
    // Frame 4: Inbound secret redaction (child returns synthetic GitHub token)
    let redact_in_raw = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"git_log","arguments":{"tag":"emit_inbound_secret"}}}"#;

    for frame in [allow_raw, deny_raw, redact_out_raw.as_str(), redact_in_raw] {
        writeln!(child_stdin, "{frame}").expect("write frame");
    }
    child_stdin.flush().expect("flush stdin");
    drop(child_stdin);

    let output = child.wait_with_output().expect("wait agentwall stdio");
    assert!(
        output.status.success(),
        "expected clean exit 0, got {:?}; stderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr_str = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        stderr_str.contains("mock-child-stderr-marker"),
        "child stderr should propagate to agentwall stderr, got: {stderr_str}"
    );

    // Every single line on `stdout` MUST be valid JSON-RPC 2.0 (zero non-JSON noise, `INV-10`).
    let stdout_str = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(
        !stdout_str.contains("mock-child-stderr-marker"),
        "stderr marker must NEVER leak into stdout"
    );
    assert!(
        !stdout_str.contains(&gh_secret),
        "raw GitHub secret leaked to client stdout"
    );
    assert!(
        !stdout_str.contains(&aws_secret),
        "raw AWS secret leaked to client stdout"
    );

    let lines: Vec<&str> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 4 JSON-RPC responses, got: {lines:?}"
    );

    let mut by_id: std::collections::HashMap<i64, (&str, Value)> = std::collections::HashMap::new();
    for line in lines {
        let parsed: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("non-JSON line leaked to stdout ({e}): {line:?}"));
        let id = parsed["id"].as_i64().expect("numeric response id");
        by_id.insert(id, (line, parsed));
    }

    // Response 1 (ALLOW): byte-exact weird spacing preserved from mock child!
    assert_eq!(
        by_id[&1].0,
        r#"{  "result" : { "ok" : true } , "id" : 1 , "jsonrpc" : "2.0" }"#
    );
    // Response 2 (DENY): synthesized -32001 from agentwall
    assert_eq!(by_id[&2].1["error"]["code"], json!(-32001));
    assert_eq!(
        by_id[&2].1["error"]["data"]["rule_id"],
        json!("mcp-deny-secret-file-tool-args")
    );
    // Response 3: forwarded after outbound redaction
    assert_eq!(by_id[&3].1["result"]["ok"], json!(true));
    // Response 4: inbound GitHub token redacted to canonical token
    let token_out = by_id[&4].1["result"]["token"]
        .as_str()
        .expect("redacted token string");
    assert!(
        token_out.starts_with("[REDACTED:GITHUB_TOKEN:") && token_out.ends_with(']'),
        "expected canonical GITHUB_TOKEN redaction, got: {token_out}"
    );

    // Inspect what the upstream mock child ACTUALLY received on its stdin:
    let upstream_log = fs::read_to_string(&log_file).expect("read upstream log");
    let upstream_lines: Vec<&str> = upstream_log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        upstream_lines.len(),
        3,
        "DENY frame must NEVER reach upstream child; received: {upstream_lines:?}"
    );
    assert_eq!(
        upstream_lines[0], allow_raw,
        "ALLOW frame must reach upstream byte-exact (`INV-05`)"
    );
    assert!(
        !upstream_log.contains(".ssh/id_rsa"),
        "blocked credential path reached upstream"
    );
    assert!(
        !upstream_log.contains(&aws_secret),
        "raw AWS key reached upstream unredacted"
    );
    assert!(
        upstream_log.contains("[REDACTED:AWS_ACCESS_KEY:"),
        "expected redacted AWS token in upstream log: {upstream_log}"
    );
}

#[derive(Clone)]
struct MockHttpUpstreamState {
    hits: Arc<AtomicUsize>,
    inbound_secret: String,
}

async fn mock_upstream_mcp_handler(
    State(state): State<MockHttpUpstreamState>,
    body: Bytes,
) -> impl IntoResponse {
    state.hits.fetch_add(1, Ordering::SeqCst);
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let tool = req
        .get("params")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let resp_body = if tool == "git_log" {
        serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "secret": state.inbound_secret }
        }))
        .expect("json")
    } else {
        format!(r#"{{  "result" : {{ "upstream_tool" : "{tool}" }} , "id" : {id} , "jsonrpc" : "2.0" }}"#)
            .into_bytes()
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, resp_body)
}

#[tokio::test]
async fn mcp_cli_live_http_proxy_allow_deny_origin_403_and_ephemeral_port() {
    let dir = TempDir::new().expect("tempdir");
    let policy = write_test_policy(&dir);
    let gh_secret = synthetic_github_token();

    // 1. Spawn local mock Axum upstream MCP server on ephemeral loopback port.
    let hits = Arc::new(AtomicUsize::new(0));
    let state = MockHttpUpstreamState {
        hits: Arc::clone(&hits),
        inbound_secret: gh_secret.clone(),
    };
    let app = Router::new()
        .route("/mcp", post(mock_upstream_mcp_handler))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let upstream_url = format!("http://{upstream_addr}/mcp");
    let upstream_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 2. Spawn the real `agentwall` binary in `--http 127.0.0.1:0` mode.
    let mut cmd = StdCommand::new(env!("CARGO_BIN_EXE_agentwall"));
    cmd.args(["mcp", "--config"])
        .arg(&policy)
        .args([
            "--server",
            "cli-http-test",
            "--http",
            "127.0.0.1:0",
            "--upstream",
            &upstream_url,
        ])
        .env_remove("AGENTWALL_REDACT_SALT")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn agentwall mcp --http");
    let stderr = child.stderr.take().expect("stderr pipe");
    let mut stdout = child.stdout.take().expect("stdout pipe");
    let mut guard = ChildKillGuard::new(child);

    // 3. Parse the deterministic bound address line emitted on `stderr`.
    let listen_url = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("read stderr line");
            assert!(n > 0, "agentwall exited before emitting listening address");
            if let Some(rest) = line.split("listening on ").nth(1) {
                if let Some(addr_url) = rest.split_whitespace().next() {
                    return addr_url.to_owned();
                }
            }
        }
    });
    let base_url = tokio::time::timeout(Duration::from_secs(10), listen_url)
        .await
        .expect("timed out waiting for listening banner")
        .expect("stderr reader task panicked");
    assert!(
        base_url.starts_with("http://127.0.0.1:"),
        "unexpected bound URL: {base_url}"
    );
    let endpoint = format!("{base_url}/mcp");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client");

    // 4. ALLOW request -> 200 OK with byte-exact upstream payload (`INV-05`).
    let allow_resp = client
        .post(&endpoint)
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"git_status","arguments":{}}}"#)
        .send()
        .await
        .expect("send allow POST");
    assert_eq!(allow_resp.status(), StatusCode::OK);
    let allow_body = allow_resp.text().await.expect("allow text");
    assert_eq!(
        allow_body,
        r#"{  "result" : { "upstream_tool" : "git_status" } , "id" : 1 , "jsonrpc" : "2.0" }"#
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 5. DENY credential path -> 200 OK JSON-RPC -32001 error, upstream NOT contacted!
    let deny_resp = client
        .post(&endpoint)
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/dev/.ssh/id_rsa"}}}"#)
        .send()
        .await
        .expect("send deny POST");
    assert_eq!(deny_resp.status(), StatusCode::OK);
    let deny_bytes = deny_resp.bytes().await.expect("deny bytes");
    let deny_json: Value = serde_json::from_slice(&deny_bytes).expect("deny json");
    assert_eq!(deny_json["id"], json!(2));
    assert_eq!(deny_json["error"]["code"], json!(-32001));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "DENY request must never reach upstream"
    );

    // 6. Evil browser Origin -> 403 Forbidden (`TM-05`), upstream NOT contacted!
    let evil_resp = client
        .post(&endpoint)
        .header("content-type", "application/json")
        .header("origin", "https://evil.example")
        .body(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"git_status","arguments":{}}}"#)
        .send()
        .await
        .expect("send evil origin POST");
    assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "cross-origin 403 request must never reach upstream"
    );

    // 7. Inbound secret redaction over HTTP (`git_log` returns synthetic GitHub token).
    let redact_resp = client
        .post(&endpoint)
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"git_log","arguments":{}}}"#)
        .send()
        .await
        .expect("send redact POST");
    assert_eq!(redact_resp.status(), StatusCode::OK);
    let redact_text = redact_resp.text().await.expect("redact text");
    assert!(!redact_text.contains(&gh_secret));
    assert!(redact_text.contains("[REDACTED:GITHUB_TOKEN:"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Clean teardown: reap child and verify `agentwall mcp --http` wrote 0 bytes to `stdout`.
    if let Some(mut c) = guard.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    let mut stdout_bytes = Vec::new();
    std::io::Read::read_to_end(&mut stdout, &mut stdout_bytes).expect("read stdout");
    assert!(
        stdout_bytes.is_empty(),
        "HTTP proxy must never write logs to stdout; got: {:?}",
        String::from_utf8_lossy(&stdout_bytes)
    );
    upstream_task.abort();
}
