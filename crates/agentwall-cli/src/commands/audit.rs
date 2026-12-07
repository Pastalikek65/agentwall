//! CLI subcommand option structs and deterministic runners for `agentwall audit verify|export|stats`.
//!
//! Exit codes follow the `agentwall` CLI contract:
//! - `0` ([`EXIT_OK`]): Command succeeded (database verified intact / exported / stats printed).
//! - `1` ([`EXIT_RUNTIME_ERROR`]): I/O, missing database/checkpoint, SQLite, or config/env error.
//! - `2` ([`EXIT_CHECK_FAILED`]): Cryptographic chain or checkpoint verification failure (tampering).

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use agentwall_core::{AuditSeverity, Decision};
use agentwall_mcp::expand_tilde;
use agentwall_policy::{CompiledPolicy, PolicyConfig};
use clap::Args;
use serde::Serialize;

use crate::audit::export::export_database_with_report;
use crate::audit::store::replace_file_atomically;
use crate::audit::{
    AuditStats, DEFAULT_AUDIT_DB_PATH, ExportFilter, ExportFormat, VerifyReport, compute_stats,
    resolve_hmac_key_from_env, verify_database,
};
use crate::exit_codes::{EXIT_CHECK_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR, to_exit_code};

/// Default local configuration file name checked when `--config` is omitted.
const DEFAULT_POLICY_FILENAME: &str = "agentwall.toml";

/// Default HMAC-SHA256 key environment variable name from `examples/agentwall.toml`.
const DEFAULT_HMAC_KEY_ENV: &str = "AGENTWALL_AUDIT_HMAC_KEY";

static EXPORT_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// CLI arguments for `agentwall audit verify`.
#[derive(Debug, Clone, Default, Args)]
pub struct AuditVerifyOptions {
    /// Optional path to `agentwall.toml` providing `[audit]` defaults (`db_path`, `checkpoint_path`, `hmac_key_env`).
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Override path to the SQLite WAL audit database.
    #[arg(long, value_name = "PATH")]
    pub db: Option<PathBuf>,
    /// Optional external checkpoint JSON path for tail-truncation and DB-replacement verification.
    #[arg(long, value_name = "PATH")]
    pub checkpoint: Option<PathBuf>,
    /// Optional environment variable name storing the HMAC-SHA256 checkpoint verification key.
    #[arg(long, value_name = "ENV_VAR")]
    pub hmac_key_env: Option<String>,
    /// Emit a machine-readable JSON verification report to stdout.
    #[arg(long)]
    pub json: bool,
}

/// CLI arguments for `agentwall audit export`.
#[derive(Debug, Clone, Default, Args)]
pub struct AuditExportOptions {
    /// Optional path to `agentwall.toml` providing `[audit]` defaults.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Override path to the SQLite WAL audit database.
    #[arg(long, value_name = "PATH")]
    pub db: Option<PathBuf>,
    /// Optional external checkpoint JSON path included in the export's verification summary.
    #[arg(long, value_name = "PATH")]
    pub checkpoint: Option<PathBuf>,
    /// Optional environment variable name storing the HMAC-SHA256 checkpoint verification key.
    #[arg(long, value_name = "ENV_VAR")]
    pub hmac_key_env: Option<String>,
    /// Output format (`json` or `html`).
    #[arg(long, value_enum, default_value_t = ExportFormat::Json)]
    pub format: ExportFormat,
    /// Optional destination file path (writes to stdout when omitted).
    #[arg(long, short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Filter exported events by decision (`allow`, `redact`, `ask`, `deny`).
    #[arg(long, value_name = "DECISION")]
    pub decision: Option<String>,
    /// Filter exported events by severity (`info`, `low`, `medium`, `high`, `critical`).
    #[arg(long, value_name = "SEVERITY")]
    pub severity: Option<String>,
    /// Filter exported events by case-insensitive tool/command substring.
    #[arg(long, value_name = "TOOL_OR_CMD")]
    pub tool: Option<String>,
    /// Filter exported events with `timestamp_utc >= SINCE_UTC`.
    #[arg(long, value_name = "RFC3339_UTC")]
    pub since: Option<String>,
    /// Filter exported events with `timestamp_utc <= UNTIL_UTC`.
    #[arg(long, value_name = "RFC3339_UTC")]
    pub until: Option<String>,
    /// Maximum number of exported events.
    #[arg(long, value_name = "COUNT")]
    pub limit: Option<usize>,
}

/// CLI arguments for `agentwall audit stats`.
#[derive(Debug, Clone, Default, Args)]
pub struct AuditStatsOptions {
    /// Optional path to `agentwall.toml` providing `[audit]` defaults.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Override path to the SQLite WAL audit database.
    #[arg(long, value_name = "PATH")]
    pub db: Option<PathBuf>,
    /// Emit a machine-readable JSON statistics summary to stdout.
    #[arg(long)]
    pub json: bool,
}

struct ResolvedAuditTargets {
    db_path: PathBuf,
    checkpoint_path: Option<PathBuf>,
    hmac_key: Option<Vec<u8>>,
}

/// Runs `agentwall audit verify` and returns a deterministic [`ExitCode`]:
/// `0` (valid), `2` (tamper/verification failure), or `1` (I/O or config error).
pub fn run_verify(opts: &AuditVerifyOptions) -> ExitCode {
    let targets = match resolve_audit_targets(
        opts.config.as_deref(),
        opts.db.as_deref(),
        opts.checkpoint.as_deref(),
        opts.hmac_key_env.as_deref(),
        true,
    ) {
        Ok(t) => t,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return to_exit_code(EXIT_RUNTIME_ERROR);
        }
    };

    let report = match verify_database(
        &targets.db_path,
        targets.checkpoint_path.as_deref(),
        targets.hmac_key.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => {
            write_stderr_line(&format!("error: audit verification failed to run: {err}"));
            return to_exit_code(EXIT_RUNTIME_ERROR);
        }
    };

    let exit = if report.valid {
        EXIT_OK
    } else {
        EXIT_CHECK_FAILED
    };

    let output_code = if opts.json {
        write_json_stdout(&report, exit)
    } else {
        write_human_verify_report(&report, exit)
    };
    to_exit_code(output_code)
}

/// Runs `agentwall audit export` and returns a deterministic [`ExitCode`]:
/// `0` (exported & valid), `2` (exported, but database verification failed), or `1` (I/O/config error).
pub fn run_export(opts: &AuditExportOptions) -> ExitCode {
    let decision = match opts.decision.as_deref() {
        Some(raw) => match parse_decision(raw) {
            Ok(d) => Some(d),
            Err(msg) => {
                write_stderr_line(&format!("error: {msg}"));
                return to_exit_code(EXIT_RUNTIME_ERROR);
            }
        },
        None => None,
    };

    let severity = match opts.severity.as_deref() {
        Some(raw) => match parse_severity(raw) {
            Ok(s) => Some(s),
            Err(msg) => {
                write_stderr_line(&format!("error: {msg}"));
                return to_exit_code(EXIT_RUNTIME_ERROR);
            }
        },
        None => None,
    };

    let targets = match resolve_audit_targets(
        opts.config.as_deref(),
        opts.db.as_deref(),
        opts.checkpoint.as_deref(),
        opts.hmac_key_env.as_deref(),
        true,
    ) {
        Ok(t) => t,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return to_exit_code(EXIT_RUNTIME_ERROR);
        }
    };

    let filter = ExportFilter {
        decision,
        severity,
        tool_or_cmd: opts.tool.clone(),
        since_utc: opts.since.clone(),
        until_utc: opts.until.clone(),
        limit: opts.limit,
    };

    let (rendered, report) = match export_database_with_report(
        &targets.db_path,
        opts.format,
        &filter,
        targets.checkpoint_path.as_deref(),
        targets.hmac_key.as_deref(),
    ) {
        Ok(res) => res,
        Err(err) => {
            write_stderr_line(&format!("error: audit export failed: {err}"));
            return to_exit_code(EXIT_RUNTIME_ERROR);
        }
    };

    if let Some(ref output_path) = opts.output {
        if let Err(msg) = write_output_file_atomically(output_path, &rendered) {
            write_stderr_line(&format!("error: {msg}"));
            return to_exit_code(EXIT_RUNTIME_ERROR);
        }
    } else {
        let mut stdout = io::stdout().lock();
        let res = if rendered.ends_with('\n') {
            stdout.write_all(rendered.as_bytes())
        } else {
            writeln!(stdout, "{rendered}")
        };
        if let Err(err) = res.and_then(|()| stdout.flush()) {
            write_stderr_line(&format!("error: failed to write export to stdout: {err}"));
            return to_exit_code(EXIT_RUNTIME_ERROR);
        }
    }

    if report.valid {
        to_exit_code(EXIT_OK)
    } else {
        to_exit_code(EXIT_CHECK_FAILED)
    }
}

/// Runs `agentwall audit stats` and returns a deterministic [`ExitCode`]:
/// `0` (ok) or `1` (I/O/config error).
pub fn run_stats(opts: &AuditStatsOptions) -> ExitCode {
    let targets = match resolve_audit_targets(
        opts.config.as_deref(),
        opts.db.as_deref(),
        None,
        None,
        false,
    ) {
        Ok(t) => t,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return to_exit_code(EXIT_RUNTIME_ERROR);
        }
    };

    let stats = match compute_stats(&targets.db_path) {
        Ok(s) => s,
        Err(err) => {
            write_stderr_line(&format!("error: failed to compute audit stats: {err}"));
            return to_exit_code(EXIT_RUNTIME_ERROR);
        }
    };

    let code = if opts.json {
        write_json_stdout(&stats, EXIT_OK)
    } else {
        write_human_stats(&targets.db_path, &stats)
    };
    to_exit_code(code)
}

fn resolve_audit_targets(
    explicit_config: Option<&Path>,
    explicit_db: Option<&Path>,
    explicit_checkpoint: Option<&Path>,
    explicit_hmac_key_env: Option<&str>,
    load_checkpoint_and_hmac: bool,
) -> Result<ResolvedAuditTargets, String> {
    let policy_cfg = load_optional_policy(explicit_config)?;

    let db_path = if let Some(path) = explicit_db {
        expand_path_tilde(path)
    } else if let Some(ref policy) = policy_cfg {
        let raw = policy.audit.db_path.trim();
        if raw.is_empty() {
            expand_tilde(DEFAULT_AUDIT_DB_PATH)
        } else {
            expand_tilde(raw)
        }
    } else {
        expand_tilde(DEFAULT_AUDIT_DB_PATH)
    };

    if !load_checkpoint_and_hmac {
        return Ok(ResolvedAuditTargets {
            db_path,
            checkpoint_path: None,
            hmac_key: None,
        });
    }

    let checkpoint_path = if let Some(path) = explicit_checkpoint {
        Some(expand_path_tilde(path))
    } else if explicit_db.is_none() {
        policy_cfg
            .as_ref()
            .and_then(|p| p.audit.checkpoint_path.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_tilde)
            .filter(|p| p.is_file())
    } else {
        None
    };

    let env_var_name: Option<&str> = if let Some(name) = explicit_hmac_key_env {
        Some(name)
    } else if let Some(ref policy) = policy_cfg {
        policy.audit.hmac_key_env.as_deref()
    } else {
        Some(DEFAULT_HMAC_KEY_ENV)
    };

    let hmac_key = resolve_hmac_key_from_env(env_var_name).map_err(|err| err.to_string())?;

    Ok(ResolvedAuditTargets {
        db_path,
        checkpoint_path,
        hmac_key,
    })
}

fn load_optional_policy(explicit_config: Option<&Path>) -> Result<Option<PolicyConfig>, String> {
    if let Some(path) = explicit_config {
        let compiled = CompiledPolicy::from_path(path)
            .map_err(|err| format!("failed to load policy config '{}': {err}", path.display()))?;
        return Ok(Some(compiled.config().clone()));
    }

    let default_path = Path::new(DEFAULT_POLICY_FILENAME);
    if default_path.is_file() {
        let compiled = CompiledPolicy::from_path(default_path)
            .map_err(|err| format!("failed to load local './{DEFAULT_POLICY_FILENAME}': {err}"))?;
        return Ok(Some(compiled.config().clone()));
    }

    Ok(None)
}

fn expand_path_tilde(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(raw) => expand_tilde(raw),
        None => path.to_path_buf(),
    }
}

fn parse_decision(raw: &str) -> Result<Decision, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(Decision::Allow),
        "redact" => Ok(Decision::Redact),
        "ask" => Ok(Decision::Ask),
        "deny" => Ok(Decision::Deny),
        other => Err(format!(
            "invalid --decision '{other}' (expected allow, redact, ask, or deny)"
        )),
    }
}

fn parse_severity(raw: &str) -> Result<AuditSeverity, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => Ok(AuditSeverity::Info),
        "low" => Ok(AuditSeverity::Low),
        "medium" => Ok(AuditSeverity::Medium),
        "high" => Ok(AuditSeverity::High),
        "critical" => Ok(AuditSeverity::Critical),
        other => Err(format!(
            "invalid --severity '{other}' (expected info, low, medium, high, or critical)"
        )),
    }
}

fn write_output_file_atomically(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "failed to create export directory '{}': {err}",
                    parent.display()
                )
            })?;
        }
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let unique = EXPORT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("audit-export");
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{unique}.tmp"));

    let write_res = (|| -> io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        if !content.ends_with('\n') {
            file.write_all(b"\n")?;
        }
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temporary export file '{}': {err}",
            tmp_path.display()
        ));
    }

    replace_file_atomically(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to write export file '{}': {err}", path.display())
    })
}

fn write_human_verify_report(report: &VerifyReport, exit_code: u8) -> u8 {
    let mut stdout = io::stdout().lock();
    let res = (|| -> io::Result<()> {
        let status = if report.valid { "VALID" } else { "INVALID" };
        writeln!(stdout, "Audit verification: {status}")?;
        writeln!(stdout, "  Database      : {}", report.db_path.display())?;
        writeln!(stdout, "  Total records : {}", report.total_records)?;
        writeln!(stdout, "  Tip sequence  : {}", report.tip_seq)?;
        writeln!(
            stdout,
            "  Tip hash      : {}",
            report.tip_entry_hash.as_deref().unwrap_or("<empty>")
        )?;
        writeln!(
            stdout,
            "  Checkpoint    : {}",
            if report.checkpoint_verified {
                "verified"
            } else if report.unanchored_tail_advisory {
                "unanchored (none provided)"
            } else {
                "failed"
            }
        )?;
        if let Some(ref reason) = report.failure_reason {
            if let Some(seq) = report.failure_seq {
                writeln!(stdout, "  Failure seq   : {seq}")?;
            }
            writeln!(stdout, "  Failure reason: {reason}")?;
        }
        if let Some(ref advisory) = report.advisory_message {
            writeln!(stdout, "  Advisory      : {advisory}")?;
        }
        stdout.flush()
    })();

    if let Err(err) = res {
        write_stderr_line(&format!("error: failed to write verify output: {err}"));
        return EXIT_RUNTIME_ERROR;
    }
    exit_code
}

fn write_human_stats(db_path: &Path, stats: &AuditStats) -> u8 {
    let mut stdout = io::stdout().lock();
    let res = (|| -> io::Result<()> {
        writeln!(stdout, "Audit statistics: {}", db_path.display())?;
        writeln!(stdout, "  Total records    : {}", stats.total_records)?;
        writeln!(stdout, "  Tip sequence     : {}", stats.tip_seq)?;
        writeln!(
            stdout,
            "  Tip hash         : {}",
            stats.tip_entry_hash.as_deref().unwrap_or("<empty>")
        )?;
        writeln!(
            stdout,
            "  First timestamp  : {}",
            stats.first_timestamp_utc.as_deref().unwrap_or("<none>")
        )?;
        writeln!(
            stdout,
            "  Last timestamp   : {}",
            stats.last_timestamp_utc.as_deref().unwrap_or("<none>")
        )?;
        writeln!(stdout, "  Total redactions : {}", stats.total_redactions)?;

        writeln!(stdout, "  By decision:")?;
        if stats.by_decision.is_empty() {
            writeln!(stdout, "    (none)")?;
        } else {
            for (dec, count) in &stats.by_decision {
                writeln!(stdout, "    {dec:<10}: {count}")?;
            }
        }

        writeln!(stdout, "  By severity:")?;
        if stats.by_severity.is_empty() {
            writeln!(stdout, "    (none)")?;
        } else {
            for (sev, count) in &stats.by_severity {
                writeln!(stdout, "    {sev:<10}: {count}")?;
            }
        }

        writeln!(stdout, "  Top tools/commands:")?;
        if stats.top_tools.is_empty() {
            writeln!(stdout, "    (none)")?;
        } else {
            for entry in &stats.top_tools {
                writeln!(stdout, "    {:<32}: {}", entry.tool_or_cmd, entry.count)?;
            }
        }
        stdout.flush()
    })();

    if let Err(err) = res {
        write_stderr_line(&format!("error: failed to write stats output: {err}"));
        return EXIT_RUNTIME_ERROR;
    }
    EXIT_OK
}

fn write_json_stdout<T: Serialize>(value: &T, success_exit: u8) -> u8 {
    let serialized = match serde_json::to_string_pretty(value) {
        Ok(json) => json,
        Err(err) => {
            write_stderr_line(&format!("error: failed to serialize JSON output: {err}"));
            return EXIT_RUNTIME_ERROR;
        }
    };

    let mut stdout = io::stdout().lock();
    if let Err(err) = writeln!(stdout, "{serialized}").and_then(|()| stdout.flush()) {
        write_stderr_line(&format!("error: failed to write JSON output: {err}"));
        return EXIT_RUNTIME_ERROR;
    }
    success_exit
}

fn write_stderr_line(line: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_decision_and_severity_case_insensitively() {
        assert_eq!(parse_decision("DENY").expect("deny"), Decision::Deny);
        assert_eq!(parse_decision("allow").expect("allow"), Decision::Allow);
        assert_eq!(parse_decision("Ask").expect("ask"), Decision::Ask);
        assert_eq!(parse_decision("redact").expect("redact"), Decision::Redact);
        assert!(parse_decision("invalid").is_err());

        assert_eq!(
            parse_severity("CRITICAL").expect("critical"),
            AuditSeverity::Critical
        );
        assert_eq!(parse_severity("info").expect("info"), AuditSeverity::Info);
        assert!(parse_severity("bogus").is_err());
    }

    #[test]
    fn missing_database_returns_exit_code_1() {
        let missing = PathBuf::from("nonexistent_agentwall_audit_test_file_12345.db");
        let verify_code = run_verify(&AuditVerifyOptions {
            db: Some(missing.clone()),
            ..AuditVerifyOptions::default()
        });
        assert_eq!(verify_code, ExitCode::from(EXIT_RUNTIME_ERROR));

        let stats_code = run_stats(&AuditStatsOptions {
            db: Some(missing),
            ..AuditStatsOptions::default()
        });
        assert_eq!(stats_code, ExitCode::from(EXIT_RUNTIME_ERROR));
    }
}
