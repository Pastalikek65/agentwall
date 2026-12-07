//! End-to-end live binary integration tests for `agentwall init` and `agentwall run`
//! (`ShellGuard` pre-execution inspection + honest OS sandbox wrapper + SQLite WAL audit chain).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use agentwall_core::CapabilitySet;
use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use tempfile::TempDir;

fn agentwall_cmd() -> Command {
    Command::from_std(StdCommand::new(env!("CARGO_BIN_EXE_agentwall")))
}

fn toml_escape_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "\\\\")
}

fn write_run_policy(
    dir: &TempDir,
    sandbox_enabled: bool,
    require_kernel_isolation: bool,
    tty_mode: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let policy_path = dir.path().join("agentwall.toml");
    let db_path = dir.path().join("audit.db");
    let cp_path = dir.path().join("audit.checkpoint.json");

    let db_escaped = toml_escape_path(&db_path);
    let cp_escaped = toml_escape_path(&cp_path);
    let read_only_paths = if cfg!(target_os = "macos") {
        r#"["/usr", "/bin", "/System", "/Library", "/dev", "/private/var/db"]"#
    } else {
        r#"["/usr", "/bin", "/lib", "/lib64"]"#
    };

    let toml = format!(
        r#"version = 1

[defaults]
mcp_action = "ask"
shell_action = "ask"
headless_ask_fallback = "deny"
on_policy_error = "deny"

[approval]
timeout_seconds = 10
tty_mode = "{tty_mode}"
sanitize_terminal_escapes = true
max_preview_bytes = 4096
allow_session_remember = false
require_confirmation_for_high_risk = true

[audit]
enabled = true
db_path = "{db_escaped}"
hash_chain = true
redact_before_write = true
checkpoint_path = "{cp_escaped}"
checkpoint_interval_events = 1
store_raw_payload_preview = false
max_payload_bytes = 65536

[shell]
enabled = true
parse_mode = "ast_tokenizer"
max_command_bytes = 65536
block_shell_smuggling = true

[[shell.rules]]
id = "shell-deny-destructive-rm"
description = "Block recursive forced root deletion"
action = "deny"
severity = "critical"
executables = ["rm"]
command_regexes = ['(?i)\brm\b[^\n]*-[a-zA-Z]*r[a-zA-Z]*f[^\n]*\s+(/|/\*|~)(\s|$)']

[[shell.rules]]
id = "shell-allow-benign-env-probe"
description = "Allow benign env inspection commands for E2E verification"
action = "allow"
severity = "info"
executables = ["cmd", "set", "env", "printenv"]

[sandbox]
enabled = {sandbox_enabled}
require_kernel_isolation = {require_kernel_isolation}
allow_network = false
read_only_paths = {read_only_paths}
writable_paths = ["."]
denied_paths = ["~/.ssh", "~/.aws"]
env_clear = true
env_allowlist = [
  "PATH",
  "HOME",
  "USER",
  "USERPROFILE",
  "SYSTEMROOT",
  "COMSPEC",
  "TEMP",
  "TMP",
  "LANG",
  "SAFE_RUN_MARKER",
]
env_denylist_globs = [
  "*_KEY",
  "*_SECRET",
  "*_TOKEN",
  "*_PASSWORD",
  "AGENTWALL_*",
]
max_memory_mb = 2048
max_processes = 64
timeout_seconds = 30

[sandbox.linux]
backend = "auto"
bwrap_path = "bwrap"
unshare_net = true
unshare_pid = true
unshare_ipc = true
die_with_parent = true
landlock_abi_min = 1

[sandbox.macos]
backend = "seatbelt"
sandbox_exec_path = "/usr/bin/sandbox-exec"
acknowledge_apple_deprecation = true
deny_network_outbound = true
allow_mach_lookup = []

[sandbox.windows]
backend = "job_object"
kill_on_job_close = true
restricted_token = true
warn_no_kernel_fs_isolation = true
"#
    );

    fs::write(&policy_path, toml).expect("write test run policy");
    (policy_path, db_path, cp_path)
}

fn verify_audit_chain(db_path: &Path, cp_path: &Path, expected_records: u64) {
    let output = agentwall_cmd()
        .args([
            "audit",
            "verify",
            "--db",
            &db_path.display().to_string(),
            "--checkpoint",
            &cp_path.display().to_string(),
            "--json",
        ])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let report: Value = serde_json::from_slice(&output).expect("valid audit verify JSON");
    assert_eq!(report["valid"], Value::Bool(true));
    assert_eq!(report["checkpoint_verified"], Value::Bool(true));
    assert_eq!(
        report["total_records"].as_u64(),
        Some(expected_records),
        "unexpected audit record count: {report}"
    );
}

fn export_audit_events(db_path: &Path) -> Vec<Value> {
    let output = agentwall_cmd()
        .args([
            "audit",
            "export",
            "--db",
            &db_path.display().to_string(),
            "--format",
            "json",
        ])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let doc: Value = serde_json::from_slice(&output).expect("valid audit export JSON");
    doc["events"]
        .as_array()
        .expect("events array in audit export")
        .clone()
}

#[test]
fn init_claude_code_preset_passes_policy_check_and_refuses_overwrite_without_force() {
    let dir = TempDir::new().expect("tempdir");
    let out_path = dir.path().join("agentwall.toml");

    // 1. Initial `agentwall init --preset claude-code --output <tmp>` exits 0.
    agentwall_cmd()
        .args([
            "init",
            "--preset",
            "claude-code",
            "--output",
            &out_path.display().to_string(),
        ])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("agentwall mcp"));
    assert!(out_path.is_file());

    // 2. Generated policy passes `agentwall policy check <tmp> --json` with 0 warnings.
    let check_stdout = agentwall_cmd()
        .args(["policy", "check", &out_path.display().to_string(), "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let check_json: Value = serde_json::from_slice(&check_stdout).expect("valid policy check JSON");
    assert_eq!(check_json["valid"], Value::Bool(true));
    assert_eq!(
        check_json["warnings"].as_array().map(Vec::len),
        Some(0),
        "expected 0 validation warnings, got: {check_json}"
    );

    // 3. Second run without `--force` refuses overwrite fail-closed with exit 2.
    agentwall_cmd()
        .args([
            "init",
            "--preset",
            "claude-code",
            "--output",
            &out_path.display().to_string(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--force"));

    // 4. With `--force`, overwrite succeeds with exit 0.
    agentwall_cmd()
        .args([
            "init",
            "--preset",
            "claude-code",
            "--output",
            &out_path.display().to_string(),
            "--force",
        ])
        .assert()
        .code(0);

    // 5. `--print-snippet-only` prints snippet without creating a new file.
    let nonexistent = dir.path().join("should-not-exist.toml");
    agentwall_cmd()
        .args([
            "init",
            "--preset",
            "cursor",
            "--output",
            &nonexistent.display().to_string(),
            "--print-snippet-only",
        ])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("agentwall"));
    assert!(!nonexistent.exists());
}

#[test]
fn run_capabilities_json_reports_honest_host_capability_set() {
    let stdout = agentwall_cmd()
        .args(["run", "--capabilities", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let caps: CapabilitySet =
        serde_json::from_slice(&stdout).expect("stdout must deserialize cleanly as CapabilitySet");
    let raw_json: Value = serde_json::from_slice(&stdout).expect("valid JSON value");

    #[cfg(windows)]
    {
        use agentwall_core::EnforcementLevel;

        assert_eq!(raw_json["filesystem_isolation"], "unsupported");
        assert_eq!(raw_json["network_isolation"], "unsupported");
        assert_eq!(raw_json["process_containment"], "kernel_enforced");
        assert_eq!(raw_json["env_scrubbing"], "best_effort_wrapper");
        assert_eq!(caps.filesystem_isolation, EnforcementLevel::Unsupported);
        assert_eq!(caps.network_isolation, EnforcementLevel::Unsupported);
        assert_eq!(caps.process_containment, EnforcementLevel::KernelEnforced);
        assert!(!caps.has_kernel_filesystem_isolation());
    }

    #[cfg(not(windows))]
    {
        let _ = (caps, raw_json);
    }

    // Human-readable output also exits 0 cleanly.
    agentwall_cmd()
        .args(["run", "--capabilities"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("filesystem_isolation"))
        .stdout(predicate::str::contains("process_containment"));
}

#[test]
fn run_blocks_destructive_rm_rf_and_verifies_audit_hash_chain() {
    let dir = TempDir::new().expect("tempdir");
    let (policy_path, db_path, cp_path) = write_run_policy(&dir, true, false, "headless_deny");

    agentwall_cmd()
        .args([
            "run",
            "--config",
            &policy_path.display().to_string(),
            "--",
            "rm",
            "-rf",
            "/",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("blocked by agentwall"));

    assert!(db_path.is_file(), "audit.db must be created and flushed");
    assert!(
        cp_path.is_file(),
        "audit.checkpoint.json must be written on shutdown"
    );
    verify_audit_chain(&db_path, &cp_path, 1);

    let events = export_audit_events(&db_path);
    assert_eq!(events.len(), 1);
    let payload = &events[0]["payload"];
    assert_eq!(payload["event_type"], "shell.exec");
    assert_eq!(payload["action"], "shell_command");
    assert_eq!(payload["decision"], "deny");
    assert_eq!(payload["winning_rule_id"], "shell-deny-destructive-rm");
}

#[test]
fn run_require_kernel_isolation_fails_closed_without_spawning() {
    let dir = TempDir::new().expect("tempdir");

    // On Windows, native Job Objects do not provide kernel MAC FS isolation (`INV-11`),
    // so `enabled = true` + `require_kernel_isolation = true` MUST fail closed with exit 2.
    // On non-Windows hosts (e.g. Linux with bwrap), `enabled = false` + `require_kernel_isolation = true`
    // exercises the identical fail-closed `KernelIsolationRequired` contract on NoopBackend.
    let sandbox_enabled = cfg!(windows);
    let (policy_path, db_path, cp_path) =
        write_run_policy(&dir, sandbox_enabled, true, "headless_deny");

    #[cfg(windows)]
    let cmd_args = ["cmd", "/C", "set"];
    #[cfg(not(windows))]
    let cmd_args = ["env"];

    let mut full_args = vec![
        "run".to_owned(),
        "--config".to_owned(),
        policy_path.display().to_string(),
        "--".to_owned(),
    ];
    full_args.extend(cmd_args.iter().map(|s| (*s).to_owned()));

    agentwall_cmd()
        .args(&full_args)
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("kernel filesystem isolation"));

    verify_audit_chain(&db_path, &cp_path, 1);
    let events = export_audit_events(&db_path);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["payload"]["decision"], "deny");
    assert_eq!(
        events[0]["payload"]["metadata"]["error_kind"],
        "kernel_isolation_required"
    );
}

#[test]
fn run_live_sandboxed_command_scrubs_secret_env_and_verifies_audit_chain() {
    let dir = TempDir::new().expect("tempdir");
    let (policy_path, db_path, cp_path) = write_run_policy(&dir, true, false, "headless_deny");

    let synthetic_secret_val = ["synthetic-run-cli-", "secret-value-9941"].concat();

    #[cfg(windows)]
    let cmd_args = ["cmd", "/C", "set"];
    #[cfg(not(windows))]
    let cmd_args = ["env"];

    let mut full_args = vec![
        "run".to_owned(),
        "--config".to_owned(),
        policy_path.display().to_string(),
        "--cwd".to_owned(),
        dir.path().display().to_string(),
        "--".to_owned(),
    ];
    full_args.extend(cmd_args.iter().map(|s| (*s).to_owned()));

    let assert = agentwall_cmd()
        .args(&full_args)
        .env("AGENTWALL_RUN_CLI_TEST_SECRET", &synthetic_secret_val)
        .env("SAFE_RUN_MARKER", "visible-marker-ok")
        .assert()
        .code(0);

    let output = assert.get_output();
    let stdout_text = String::from_utf8_lossy(&output.stdout);
    let stderr_text = String::from_utf8_lossy(&output.stderr);

    assert!(
        stdout_text.contains("SAFE_RUN_MARKER=visible-marker-ok"),
        "expected allowlisted SAFE_RUN_MARKER in child output, got:\n{stdout_text}"
    );
    assert!(
        !stdout_text.contains("AGENTWALL_RUN_CLI_TEST_SECRET"),
        "secret env var name leaked into child environment:\n{stdout_text}"
    );
    assert!(
        !stdout_text.contains(&synthetic_secret_val),
        "secret env var value leaked into child environment:\n{stdout_text}"
    );

    #[cfg(windows)]
    assert!(
        stderr_text.contains("warning:"),
        "expected honest Windows non-kernel FS isolation warning on stderr, got:\n{stderr_text}"
    );
    #[cfg(not(windows))]
    let _ = stderr_text;

    verify_audit_chain(&db_path, &cp_path, 1);

    let events = export_audit_events(&db_path);
    assert_eq!(events.len(), 1);
    let payload = &events[0]["payload"];
    assert_eq!(payload["event_type"], "shell.exec");
    assert_eq!(payload["action"], "shell_command");
    assert_eq!(payload["decision"], "allow");
    assert!(payload["sandbox_backend"].is_string());
    assert!(payload["sandbox_capabilities"].is_object());
    assert_eq!(payload["metadata"]["exit_code"], "0");
    assert_eq!(payload["metadata"]["timed_out"], "false");

    #[cfg(windows)]
    {
        assert_eq!(payload["sandbox_backend"], "windows-job-object");
        assert_eq!(
            payload["sandbox_capabilities"]["filesystem_isolation"],
            "unsupported"
        );
        assert_eq!(
            payload["sandbox_capabilities"]["process_containment"],
            "kernel_enforced"
        );
    }

    let serialized = serde_json::to_string(&events).expect("serialize events");
    assert!(
        !serialized.contains(&synthetic_secret_val),
        "raw secret must never appear in audit export"
    );
}

#[test]
fn run_headless_ask_fails_closed_without_spawning_and_audits_deny() {
    let dir = TempDir::new().expect("tempdir");
    let (policy_path, db_path, cp_path) = write_run_policy(&dir, true, false, "headless_deny");

    agentwall_cmd()
        .args([
            "run",
            "--config",
            &policy_path.display().to_string(),
            "--",
            "unlisted_unknown_tool",
            "--version",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("headless fail-closed"));

    verify_audit_chain(&db_path, &cp_path, 1);
    let events = export_audit_events(&db_path);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["payload"]["decision"], "deny");
    assert_eq!(
        events[0]["payload"]["metadata"]["approval_outcome"],
        "headless_denied"
    );
}
