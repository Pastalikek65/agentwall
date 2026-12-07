//! Implementation of `agentwall policy check <path> [--json]`.

use std::io::{self, Write as _};

use agentwall_core::Decision;
use agentwall_policy::{CompiledPolicy, PolicyError, ValidationWarning};
use serde::Serialize;

use crate::cli::{PolicyArgs, PolicyCheckArgs, PolicyCommand};
use crate::exit_codes::{EXIT_CHECK_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR};

#[derive(Debug, Serialize)]
struct PolicyDefaultsSummary {
    mcp_action: Decision,
    shell_action: Decision,
    headless_ask_fallback: Decision,
    on_policy_error: Decision,
}

#[derive(Debug, Serialize)]
struct PolicyCheckSuccessReport {
    valid: bool,
    path: String,
    version: u32,
    mcp_rule_count: usize,
    shell_rule_count: usize,
    custom_redaction_rule_count: usize,
    total_rule_count: usize,
    defaults: PolicyDefaultsSummary,
    redaction_enabled: bool,
    injection_guard_enabled: bool,
    warnings: Vec<ValidationWarning>,
}

#[derive(Debug, Serialize)]
struct PolicyCheckErrorReport {
    valid: bool,
    path: String,
    error_kind: &'static str,
    error: String,
}

/// Dispatches `agentwall policy` subcommands and returns a deterministic exit code.
pub fn run(args: &PolicyArgs) -> u8 {
    match &args.command {
        PolicyCommand::Check(check_args) => run_check(check_args),
    }
}

fn run_check(args: &PolicyCheckArgs) -> u8 {
    let display_path = args.path.display().to_string();

    match CompiledPolicy::from_path(&args.path) {
        Ok(compiled) => {
            let cfg = compiled.config();
            let validation = compiled.validation_report();
            let report = PolicyCheckSuccessReport {
                valid: true,
                path: display_path,
                version: validation.version,
                mcp_rule_count: compiled.mcp_rule_count(),
                shell_rule_count: compiled.shell_rule_count(),
                custom_redaction_rule_count: validation.custom_redaction_rule_count,
                total_rule_count: validation.total_rule_count(),
                defaults: PolicyDefaultsSummary {
                    mcp_action: cfg.defaults.mcp_action,
                    shell_action: cfg.defaults.shell_action,
                    headless_ask_fallback: cfg.defaults.headless_ask_fallback,
                    on_policy_error: cfg.defaults.on_policy_error,
                },
                redaction_enabled: cfg.redaction.enabled,
                injection_guard_enabled: cfg.injection_guard.enabled,
                warnings: validation.warnings.clone(),
            };

            if args.json {
                write_json_stdout(&report, EXIT_OK)
            } else {
                write_human_success(&report)
            }
        }
        Err(err) => {
            let (exit_code, error_kind) = match &err {
                PolicyError::Io { .. } => (EXIT_RUNTIME_ERROR, "io_error"),
                _ => (EXIT_CHECK_FAILED, "validation_error"),
            };

            if args.json {
                let err_report = PolicyCheckErrorReport {
                    valid: false,
                    path: display_path,
                    error_kind,
                    error: err.to_string(),
                };
                write_json_stdout(&err_report, exit_code)
            } else {
                let _ = writeln!(io::stderr(), "Policy check failed ({display_path}): {err}");
                exit_code
            }
        }
    }
}

fn write_human_success(report: &PolicyCheckSuccessReport) -> u8 {
    let mut stdout = io::stdout().lock();
    let result = (|| -> io::Result<()> {
        writeln!(stdout, "Policy valid: {}", report.path)?;
        writeln!(stdout, "  Schema version : {}", report.version)?;
        writeln!(
            stdout,
            "  Rules          : {} total ({} mcp, {} shell, {} custom redaction)",
            report.total_rule_count,
            report.mcp_rule_count,
            report.shell_rule_count,
            report.custom_redaction_rule_count,
        )?;
        writeln!(
            stdout,
            "  Defaults       : mcp={}, shell={}, headless_ask_fallback={}, on_policy_error={}",
            report.defaults.mcp_action,
            report.defaults.shell_action,
            report.defaults.headless_ask_fallback,
            report.defaults.on_policy_error,
        )?;
        writeln!(
            stdout,
            "  Redaction      : {}",
            if report.redaction_enabled {
                "enabled"
            } else {
                "disabled"
            }
        )?;
        writeln!(
            stdout,
            "  Injection guard: {}",
            if report.injection_guard_enabled {
                "enabled"
            } else {
                "disabled"
            }
        )?;
        writeln!(stdout, "  Warnings       : {}", report.warnings.len())?;
        for warning in &report.warnings {
            writeln!(
                stdout,
                "    - [{}] {}: {}",
                warning.code, warning.path, warning.message
            )?;
        }
        stdout.flush()
    })();

    if let Err(err) = result {
        let _ = writeln!(io::stderr(), "error: failed to write output: {err}");
        return EXIT_RUNTIME_ERROR;
    }
    EXIT_OK
}

fn write_json_stdout<T: Serialize>(value: &T, success_exit: u8) -> u8 {
    let serialized = match serde_json::to_string_pretty(value) {
        Ok(json) => json,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "error: failed to serialize JSON report: {err}"
            );
            return EXIT_RUNTIME_ERROR;
        }
    };

    let mut stdout = io::stdout().lock();
    if let Err(err) = writeln!(stdout, "{serialized}").and_then(|()| stdout.flush()) {
        let _ = writeln!(io::stderr(), "error: failed to write JSON output: {err}");
        return EXIT_RUNTIME_ERROR;
    }
    success_exit
}
