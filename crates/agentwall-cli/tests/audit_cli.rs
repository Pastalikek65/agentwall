//! End-to-end binary integration tests for `agentwall mcp` -> SQLite WAL audit flush ->
//! `agentwall audit verify|export|stats`, raw-disk secret-free verification (`INV-08`),
//! and SQL tamper detection (`INV-09`).
//!
//! All test credentials are synthetic and assembled via runtime concatenation.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};

use assert_cmd::Command;
use predicates::prelude::*;
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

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
    ["AKIA", "Q7W8E9R0", "T1Y2U3I4"].concat()
}

fn synthetic_github_token() -> String {
    ["ghp_", "4f5e6d7c8b9a01234567", "89abcdef01234567"].concat()
}

fn write_audited_policy(dir: &TempDir) -> (PathBuf, PathBuf, PathBuf) {
    let base = fs::read_to_string(example_policy_path()).expect("read example policy");
    let pin_path = dir.path().join("tool-pins.json");
    let db_path = dir.path().join("audit.db");
    let cp_path = dir.path().join("audit.checkpoint.json");

    let pin_escaped = pin_path.display().to_string().replace('\\', "\\\\");
    let db_escaped = db_path.display().to_string().replace('\\', "\\\\");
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

    let cfg_path = dir.path().join("agentwall.toml");
    fs::write(&cfg_path, patched).expect("write policy");
    (cfg_path, db_path, cp_path)
}

fn cross_platform_mock_stdio_server() -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        let script = concat!(
            "$inSec = $env:MOCK_INBOUND_SECRET; ",
            "$q = [char]34; ",
            "while (($line = [Console]::In.ReadLine()) -ne $null) { ",
            "  if ($line -match '\"id\"\\s*:\\s*([0-9]+)') { ",
            "    $id = $Matches[1]; ",
            "    if ($line -match 'emit_inbound_secret') { ",
            "      [Console]::Out.WriteLine('{' + $q + 'jsonrpc' + $q + ':' + $q + '2.0' + $q + ',' + $q + 'id' + $q + ':' + $id + ',' + $q + 'result' + $q + ':{' + $q + 'token' + $q + ':' + $q + $inSec + $q + '}}'); ",
            "    } else { ",
            "      [Console]::Out.WriteLine('{' + $q + 'jsonrpc' + $q + ':' + $q + '2.0' + $q + ',' + $q + 'id' + $q + ':' + $id + ',' + $q + 'result' + $q + ':{' + $q + 'ok' + $q + ':true}}'); ",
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
            "while IFS= read -r line; do ",
            "  id=$(printf '%s\\n' \"$line\" | sed -n 's/.*\"id\"[[:space:]]*:[[:space:]]*\\([0-9][0-9]*\\).*/\\1/p'); ",
            "  if [ -n \"$id\" ]; then ",
            "    case \"$line\" in ",
            "      *emit_inbound_secret*) printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"token\":\"%s\"}}\\n' \"$id\" \"$MOCK_INBOUND_SECRET\" ;; ",
            "      *) printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"ok\":true}}\\n' \"$id\" ;; ",
            "    esac; ",
            "  fi; ",
            "done"
        );
        ("sh".to_owned(), vec!["-c".to_owned(), script.to_owned()])
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_file_free_of_secrets(path: &Path, secrets: &[&str]) {
    if !path.exists() {
        return;
    }
    let raw = fs::read(path).expect("read raw file bytes");
    for secret in secrets {
        assert!(
            !contains_subslice(&raw, secret.as_bytes()),
            "raw secret leaked on disk in '{}'",
            path.display()
        );
    }
}

#[test]
fn mcp_stdio_flushes_sqlite_audit_and_cli_verify_stats_export_tamper_work() {
    let dir = TempDir::new().expect("tempdir");
    let (cfg_path, db_path, cp_path) = write_audited_policy(&dir);
    let aws_secret = synthetic_aws_key();
    let gh_secret = synthetic_github_token();
    let hmac_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let (mock_prog, mock_args) = cross_platform_mock_stdio_server();

    // 1. Run live `agentwall mcp` over stdio with ALLOW, DENY, and outbound/inbound secrets.
    let mut child = StdCommand::new(env!("CARGO_BIN_EXE_agentwall"))
        .args(["mcp", "--config"])
        .arg(&cfg_path)
        .args(["--server", "audit-e2e-server", "--"])
        .arg(&mock_prog)
        .args(&mock_args)
        .env("MOCK_INBOUND_SECRET", &gh_secret)
        .env("AGENTWALL_AUDIT_HMAC_KEY", hmac_key)
        .env_remove("AGENTWALL_REDACT_SALT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentwall mcp");

    {
        let mut stdin = child.stdin.take().expect("child stdin");
        let frames = [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"git_status","arguments":{}}}"#.to_owned(),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/dev/.ssh/id_rsa"}}}"#.to_owned(),
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "read_file", "arguments": { "path": "README.md", "note": aws_secret } }
            }))
            .expect("json"),
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"git_log","arguments":{"tag":"emit_inbound_secret"}}}"#.to_owned(),
        ];
        for frame in &frames {
            writeln!(stdin, "{frame}").expect("write frame");
        }
        stdin.flush().expect("flush stdin");
    }

    let output = child.wait_with_output().expect("wait agentwall mcp");
    assert!(
        output.status.success(),
        "expected exit 0 from agentwall mcp, got {:?}; stderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    // Every stdout line must be valid JSON-RPC (zero audit/TUI logs on stdout, `INV-10`).
    let stdout_str = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(!stdout_str.contains(&aws_secret));
    assert!(!stdout_str.contains(&gh_secret));
    let response_lines: Vec<&str> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(response_lines.len(), 4);
    for line in response_lines {
        let _: Value = serde_json::from_str(line).expect("valid JSON-RPC on stdout");
    }

    // 2. Verify SQLite audit DB and shutdown checkpoint exist and contain ZERO raw secrets (`INV-08`).
    assert!(db_path.exists(), "audit.db must be created and flushed");
    assert!(
        cp_path.exists(),
        "audit.checkpoint.json must be written on clean shutdown"
    );
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    assert_file_free_of_secrets(&db_path, &[&aws_secret, &gh_secret]);
    assert_file_free_of_secrets(&wal_path, &[&aws_secret, &gh_secret]);
    assert_file_free_of_secrets(&cp_path, &[&aws_secret, &gh_secret]);

    // 3. `agentwall audit verify --db <tmp> --checkpoint <tmp_cp> --json` -> exit 0, valid + checkpoint_verified.
    let verify_out = agentwall_cmd()
        .args(["audit", "verify", "--db"])
        .arg(&db_path)
        .arg("--checkpoint")
        .arg(&cp_path)
        .arg("--json")
        .env("AGENTWALL_AUDIT_HMAC_KEY", hmac_key)
        .output()
        .expect("run audit verify");
    assert_eq!(
        verify_out.status.code(),
        Some(0),
        "verify stderr: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout).expect("verify json");
    assert_eq!(verify_json["valid"], json!(true));
    assert_eq!(verify_json["checkpoint_verified"], json!(true));
    assert_eq!(verify_json["unanchored_tail_advisory"], json!(false));
    let total_records = verify_json["total_records"]
        .as_u64()
        .expect("total_records");
    assert!(
        total_records >= 5,
        "expected >= 5 chained request+response+deny audit records, got {total_records}"
    );

    // 4. `agentwall audit stats --db <tmp> --json` -> exit 0, verify decision counts.
    let stats_out = agentwall_cmd()
        .args(["audit", "stats", "--db"])
        .arg(&db_path)
        .arg("--json")
        .output()
        .expect("run audit stats");
    assert_eq!(stats_out.status.code(), Some(0));
    let stats_json: Value = serde_json::from_slice(&stats_out.stdout).expect("stats json");
    assert_eq!(stats_json["total_records"], json!(total_records));
    assert!(
        stats_json["by_decision"]["deny"].as_u64().unwrap_or(0) >= 1,
        "expected >= 1 deny record in stats: {stats_json}"
    );
    assert!(
        stats_json["by_decision"]["redact"].as_u64().unwrap_or(0) >= 1,
        "expected >= 1 redact record in stats: {stats_json}"
    );

    // 5. `agentwall audit export --db <tmp> --format json` -> exit 0, valid JSON, zero raw secrets.
    let json_export = agentwall_cmd()
        .args(["audit", "export", "--db"])
        .arg(&db_path)
        .args(["--format", "json"])
        .output()
        .expect("run audit export json");
    assert_eq!(json_export.status.code(), Some(0));
    let json_export_str = String::from_utf8(json_export.stdout).expect("utf8 json export");
    assert!(!json_export_str.contains(&aws_secret));
    assert!(!json_export_str.contains(&gh_secret));
    let export_doc: Value = serde_json::from_str(&json_export_str).expect("valid export json");
    assert_eq!(
        export_doc["events"].as_array().map(Vec::len),
        Some(usize::try_from(total_records).expect("usize"))
    );

    // 6. `agentwall audit export --db <tmp> --format html --output <tmp.html>` -> exit 0, escaped self-contained HTML.
    let html_path = dir.path().join("report.html");
    agentwall_cmd()
        .args(["audit", "export", "--db"])
        .arg(&db_path)
        .args(["--format", "html", "--output"])
        .arg(&html_path)
        .assert()
        .code(0);
    let html = fs::read_to_string(&html_path).expect("read exported html");
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(!html.contains(&aws_secret));
    assert!(!html.contains(&gh_secret));
    assert!(
        !html.contains("<script src=") && !html.contains("<link rel=\"stylesheet\" href="),
        "HTML export must be zero-CDN self-contained"
    );

    // 7. Tamper 1 row directly via SQLite -> `agentwall audit verify` MUST exit 2 (`INV-09`).
    {
        let conn = Connection::open(&db_path).expect("open sqlite for tamper test");
        conn.execute(
            "UPDATE audit_events SET payload_json = REPLACE(payload_json, '\"allow\"', '\"tampered\"') WHERE seq = 1",
            [],
        )
        .expect("tamper row 1");
    }

    agentwall_cmd()
        .args(["audit", "verify", "--db"])
        .arg(&db_path)
        .assert()
        .code(2)
        .stdout(
            predicate::str::contains("INVALID")
                .and(predicate::str::contains("payload hash mismatch")),
        );

    let tampered_json_out = agentwall_cmd()
        .args(["audit", "verify", "--db"])
        .arg(&db_path)
        .arg("--json")
        .output()
        .expect("run tampered verify --json");
    assert_eq!(tampered_json_out.status.code(), Some(2));
    let tampered_json: Value =
        serde_json::from_slice(&tampered_json_out.stdout).expect("tampered verify json");
    assert_eq!(tampered_json["valid"], json!(false));
    assert_eq!(tampered_json["failure_seq"], json!(1));
    assert_eq!(
        tampered_json["failure_kind"],
        json!("payload_hash_mismatch")
    );
}
