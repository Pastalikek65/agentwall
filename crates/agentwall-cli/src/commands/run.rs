//! Implementation of `agentwall run` (pre-execution `ShellGuard` inspection + honest OS sandbox
//! wrapper + interactive TTY approval + tamper-evident SQLite audit trail; `ADR-0003`, `INV-11`).

use std::collections::BTreeMap;
use std::env::VarError;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use agentwall_core::{
    Action, ApprovalHandler, ApprovalOutcome, ApprovalRequest, AuditEvent, AuditEventPayload,
    AuditSeverity, AuditSink, CapabilitySet, Decision, Direction, PolicyEvaluation, Target,
};
use agentwall_policy::{
    CompiledPolicy, PolicyConfig, PolicyEngine, PolicyError, SandboxConfig, TtyMode,
};
use agentwall_redact::{Redactor, RedactorConfig};
use agentwall_sandbox::{
    SMUGGLING_RULE_ID, SandboxBackend, SandboxError, SandboxSpec, ShellGuard, ShellGuardOutcome,
    select_host_backend,
};

use crate::audit::{AuditStoreConfig, SqliteAuditStore};
use crate::cli::RunArgs;
use crate::exit_codes::{EXIT_CHECK_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR};
use crate::tui::{TtyApprovalConfig, TtyApprovalHandler};

/// Default local configuration file name checked when `--config` is omitted.
const DEFAULT_POLICY_FILENAME: &str = "agentwall.toml";

/// Maximum UTF-8 byte length stored in `AuditEventPayload::target_summary`.
const MAX_TARGET_SUMMARY_BYTES: usize = 512;

/// Runs `agentwall run` (`--capabilities` disclosure or guarded sandboxed command execution)
/// and returns a deterministic exit code.
pub fn run(args: &RunArgs) -> u8 {
    if args.capabilities {
        if !args.command.is_empty() {
            write_stderr_line("error: cannot combine `--capabilities` with a command after `--`");
            return EXIT_CHECK_FAILED;
        }
        return run_capabilities(args);
    }

    if args.command.is_empty() {
        write_stderr_line(
            "error: specify a command (`agentwall run [--config <path>] -- <cmd> [args...]`) \
             or `--capabilities`",
        );
        return EXIT_CHECK_FAILED;
    }

    let program = &args.command[0];
    if program.trim().is_empty() {
        write_stderr_line("error: command executable must not be empty");
        return EXIT_CHECK_FAILED;
    }
    let cmd_args = &args.command[1..];

    let cwd = match resolve_cwd(args.cwd.as_deref()) {
        Ok(dir) => dir,
        Err((code, msg)) => {
            write_stderr_line(&format!("error: {msg}"));
            return code;
        }
    };

    let config_path = match resolve_required_config_path(args.config.as_deref()) {
        Ok(path) => path,
        Err((code, msg)) => {
            write_stderr_line(&format!("error: {msg}"));
            return code;
        }
    };

    let compiled = match CompiledPolicy::from_path(&config_path) {
        Ok(policy) => Arc::new(policy),
        Err(err) => {
            let code = match &err {
                PolicyError::Io { .. } => EXIT_RUNTIME_ERROR,
                _ => EXIT_CHECK_FAILED,
            };
            write_stderr_line(&format!(
                "error: failed to load policy '{}': {err}",
                config_path.display()
            ));
            return code;
        }
    };

    let policy_cfg = compiled.config();

    if policy_cfg.approval.tty_mode == TtyMode::TtyOnly
        && !TtyApprovalHandler::probe_controlling_tty()
    {
        write_stderr_line(
            "error: controlling TTY is unavailable while [approval].tty_mode = \"tty_only\" (fail-closed)",
        );
        return EXIT_RUNTIME_ERROR;
    }

    let redactor = match build_redactor(policy_cfg) {
        Ok(r) => r,
        Err((code, msg)) => {
            write_stderr_line(&format!("error: {msg}"));
            return code;
        }
    };

    let audit_store = if policy_cfg.audit.enabled {
        let audit_cfg = match AuditStoreConfig::from_policy(policy_cfg) {
            Ok(cfg) => cfg,
            Err(err) => {
                write_stderr_line(&format!("error: failed to configure audit store: {err}"));
                return EXIT_RUNTIME_ERROR;
            }
        };
        match SqliteAuditStore::open(audit_cfg, Arc::clone(&redactor)) {
            Ok(store) => Some(Arc::new(store)),
            Err(err) => {
                write_stderr_line(&format!("error: failed to open SQLite audit store: {err}"));
                return EXIT_RUNTIME_ERROR;
            }
        }
    } else {
        None
    };

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            write_stderr_line(&format!("error: failed to start async runtime: {err}"));
            let _ = shutdown_audit_store(audit_store);
            return EXIT_RUNTIME_ERROR;
        }
    };

    let exit_code = execute_guarded_command(
        &runtime,
        &compiled,
        &redactor,
        audit_store.as_ref(),
        program,
        cmd_args,
        &cwd,
    );

    if let Err(msg) = shutdown_audit_store(audit_store) {
        write_stderr_line(&format!("error: {msg}"));
        return EXIT_RUNTIME_ERROR;
    }

    exit_code
}

/// Prints the host backend's honest [`CapabilitySet`] as a human table or JSON and exits `0`.
fn run_capabilities(args: &RunArgs) -> u8 {
    let sandbox_cfg = match load_optional_sandbox_config(args.config.as_deref()) {
        Ok(cfg) => cfg,
        Err((code, msg)) => {
            write_stderr_line(&format!("error: {msg}"));
            return code;
        }
    };

    let backend = match select_host_backend(&sandbox_cfg) {
        Ok(b) => b,
        Err(err) => {
            let code = match err {
                SandboxError::AppleDeprecationNotAcknowledged | SandboxError::InvalidSpec(_) => {
                    EXIT_CHECK_FAILED
                }
                _ => EXIT_RUNTIME_ERROR,
            };
            write_stderr_line(&format!(
                "error: failed to probe host OS sandbox backend: {err}"
            ));
            return code;
        }
    };

    let caps = backend.capabilities();

    if args.json {
        match serde_json::to_string_pretty(&caps) {
            Ok(json_out) => {
                write_stdout_line(&json_out);
                EXIT_OK
            }
            Err(err) => {
                write_stderr_line(&format!(
                    "error: failed to serialize capabilities JSON: {err}"
                ));
                EXIT_RUNTIME_ERROR
            }
        }
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "agentwall OS sandbox capabilities (INV-11)");
        let _ = writeln!(out, "  backend                 : {}", backend.name());
        let _ = writeln!(
            out,
            "  filesystem_isolation    : {}",
            enforcement_level_label(caps.filesystem_isolation)
        );
        let _ = writeln!(
            out,
            "  network_isolation       : {}",
            enforcement_level_label(caps.network_isolation)
        );
        let _ = writeln!(
            out,
            "  process_containment     : {}",
            enforcement_level_label(caps.process_containment)
        );
        let _ = writeln!(
            out,
            "  env_scrubbing           : {}",
            enforcement_level_label(caps.env_scrubbing)
        );
        let _ = writeln!(
            out,
            "  kernel_fs_isolation     : {}",
            if caps.has_kernel_filesystem_isolation() {
                "yes"
            } else {
                "no"
            }
        );
        let _ = writeln!(
            out,
            "  require_kernel_isolation: {}",
            sandbox_cfg.require_kernel_isolation
        );
        if !caps.notes.is_empty() {
            let _ = writeln!(out, "  notes:");
            for note in &caps.notes {
                let _ = writeln!(out, "    - {note}");
            }
        }
        write_stdout_raw(&out);
        EXIT_OK
    }
}

/// Core guarded execution pipeline executed once the policy, redactor, and audit store are ready.
fn execute_guarded_command(
    runtime: &tokio::runtime::Runtime,
    compiled: &Arc<CompiledPolicy>,
    redactor: &Arc<Redactor>,
    audit_store: Option<&Arc<SqliteAuditStore>>,
    program: &str,
    cmd_args: &[String],
    cwd: &Path,
) -> u8 {
    let policy_cfg = compiled.config();
    let cwd_str = cwd.to_string_lossy().into_owned();
    let raw_cmdline = format_raw_command_line(program, cmd_args);

    // Probe host backend up front so even denied events carry honest host capability metadata
    // whenever available, while never letting a missing backend obscure a shell-guard Deny.
    let backend_probe = select_host_backend(&policy_cfg.sandbox);
    let (probed_backend_name, probed_caps) = match &backend_probe {
        Ok(b) => (Some(b.name().to_owned()), Some(b.capabilities())),
        Err(_) => (None, None),
    };

    let guard = ShellGuard::new(Arc::new(PolicyEngine::new(Arc::clone(compiled))));
    let outcome = match guard.inspect_argv(program, cmd_args, Some(&cwd_str)) {
        Ok(o) => o,
        Err(err) => {
            let reason = format!("shell guard rejected command fail-closed: {err}");
            record_shell_audit(
                runtime,
                audit_store,
                redactor,
                ShellAuditInput {
                    decision: Decision::Deny,
                    severity: AuditSeverity::High,
                    redact_payload: false,
                    winning_rule_id: None,
                    matched_rule_ids: Vec::new(),
                    reason: &reason,
                    raw_target_summary: &raw_cmdline,
                    sandbox_backend: probed_backend_name,
                    sandbox_capabilities: probed_caps,
                    metadata: BTreeMap::from([(
                        "error_kind".to_owned(),
                        sandbox_error_kind(&err).to_owned(),
                    )]),
                },
            );
            write_stderr_line(&format!("blocked by agentwall: {err}"));
            return EXIT_CHECK_FAILED;
        }
    };

    let eval = &outcome.evaluation;
    let severity = effective_shell_severity(policy_cfg, eval);
    let matched_rule_ids: Vec<String> = eval
        .matched_rules
        .iter()
        .map(|m| m.rule_id.clone())
        .collect();
    let mut metadata = build_ast_metadata(&outcome, &cwd_str);

    let effective_decision = match eval.decision {
        Decision::Deny => {
            record_shell_audit(
                runtime,
                audit_store,
                redactor,
                ShellAuditInput {
                    decision: Decision::Deny,
                    severity,
                    redact_payload: eval.redact_payload,
                    winning_rule_id: eval.winning_rule_id.clone(),
                    matched_rule_ids,
                    reason: &eval.reason,
                    raw_target_summary: &outcome.ast.original_line,
                    sandbox_backend: probed_backend_name,
                    sandbox_capabilities: probed_caps,
                    metadata,
                },
            );
            write_stderr_line(&format_deny_diagnostic(eval));
            return EXIT_CHECK_FAILED;
        }
        Decision::Ask => {
            let approval_handler = TtyApprovalHandler::new(
                TtyApprovalConfig::from_policy(policy_cfg),
                Some(Arc::clone(redactor)),
            );

            let preview = match build_redacted_approval_preview(
                redactor,
                &outcome,
                &cwd_str,
                policy_cfg.approval.max_preview_bytes,
            ) {
                Ok(p) => p,
                Err(err_msg) => {
                    let reason = format!(
                        "fail-closed deny while preparing redacted approval preview: {err_msg}"
                    );
                    record_shell_audit(
                        runtime,
                        audit_store,
                        redactor,
                        ShellAuditInput {
                            decision: Decision::Deny,
                            severity: AuditSeverity::High,
                            redact_payload: false,
                            winning_rule_id: eval.winning_rule_id.clone(),
                            matched_rule_ids,
                            reason: &reason,
                            raw_target_summary: &outcome.ast.original_line,
                            sandbox_backend: probed_backend_name,
                            sandbox_capabilities: probed_caps,
                            metadata,
                        },
                    );
                    write_stderr_line(&format!("blocked by agentwall: {reason}"));
                    return EXIT_CHECK_FAILED;
                }
            };

            let target = build_approval_target(program, cmd_args, &outcome);
            let req = ApprovalRequest {
                action: Action::ShellCommand,
                direction: Direction::Outbound,
                target,
                evaluation: eval.clone(),
                severity,
                redacted_preview: preview,
                session_id: None,
                request_id: None,
                timeout_seconds: policy_cfg.approval.timeout_seconds,
            };

            let approval_result = runtime.block_on(approval_handler.request_approval(req));
            match approval_result {
                Ok(approval_outcome) if approval_outcome.is_approved() => {
                    metadata.insert(
                        "approval_outcome".to_owned(),
                        approval_outcome_label(approval_outcome).to_owned(),
                    );
                    Decision::Ask
                }
                Ok(approval_outcome) => {
                    let deny_reason = match approval_outcome {
                        ApprovalOutcome::TimedOut => {
                            "interactive operator approval timed out (fail-closed)"
                        }
                        ApprovalOutcome::HeadlessDenied => {
                            "no controlling TTY available for ASK rule (headless fail-closed)"
                        }
                        _ => "operator denied interactive approval request",
                    };
                    metadata.insert(
                        "approval_outcome".to_owned(),
                        approval_outcome_label(approval_outcome).to_owned(),
                    );
                    record_shell_audit(
                        runtime,
                        audit_store,
                        redactor,
                        ShellAuditInput {
                            decision: Decision::Deny,
                            severity,
                            redact_payload: eval.redact_payload,
                            winning_rule_id: eval.winning_rule_id.clone(),
                            matched_rule_ids,
                            reason: deny_reason,
                            raw_target_summary: &outcome.ast.original_line,
                            sandbox_backend: probed_backend_name,
                            sandbox_capabilities: probed_caps,
                            metadata,
                        },
                    );
                    write_stderr_line(&format!("blocked by agentwall: {deny_reason}"));
                    return EXIT_CHECK_FAILED;
                }
                Err(err) => {
                    let deny_reason = format!("approval handler failed (fail-closed): {err}");
                    metadata.insert("approval_outcome".to_owned(), "error".to_owned());
                    record_shell_audit(
                        runtime,
                        audit_store,
                        redactor,
                        ShellAuditInput {
                            decision: Decision::Deny,
                            severity: AuditSeverity::High,
                            redact_payload: eval.redact_payload,
                            winning_rule_id: eval.winning_rule_id.clone(),
                            matched_rule_ids,
                            reason: &deny_reason,
                            raw_target_summary: &outcome.ast.original_line,
                            sandbox_backend: probed_backend_name,
                            sandbox_capabilities: probed_caps,
                            metadata,
                        },
                    );
                    write_stderr_line(&format!("blocked by agentwall: {deny_reason}"));
                    return EXIT_CHECK_FAILED;
                }
            }
        }
        Decision::Allow => Decision::Allow,
        Decision::Redact => Decision::Redact,
    };

    // Policy permitted (or operator approved) execution: select and enforce OS sandbox backend.
    let backend: Box<dyn SandboxBackend> = match backend_probe {
        Ok(b) => b,
        Err(err) => {
            let reason = format!("sandbox backend unavailable (fail-closed): {err}");
            metadata.insert("error_kind".to_owned(), sandbox_error_kind(&err).to_owned());
            record_shell_audit(
                runtime,
                audit_store,
                redactor,
                ShellAuditInput {
                    decision: Decision::Deny,
                    severity: AuditSeverity::High,
                    redact_payload: eval.redact_payload,
                    winning_rule_id: eval.winning_rule_id.clone(),
                    matched_rule_ids,
                    reason: &reason,
                    raw_target_summary: &outcome.ast.original_line,
                    sandbox_backend: None,
                    sandbox_capabilities: None,
                    metadata,
                },
            );
            write_stderr_line(&format!("blocked by agentwall: {reason}"));
            return EXIT_CHECK_FAILED;
        }
    };

    let spec = SandboxSpec::from_policy(policy_cfg, program, cmd_args.to_vec(), cwd);
    if let Err(err) = backend.enforce_policy_requirements(&spec) {
        let (audit_backend, audit_caps, reason) = match &err {
            SandboxError::KernelIsolationRequired {
                backend: bname,
                host_capabilities,
                ..
            } => (
                Some(bname.clone()),
                Some(host_capabilities.clone()),
                err.to_string(),
            ),
            _ => (
                Some(backend.name().to_owned()),
                Some(backend.capabilities()),
                err.to_string(),
            ),
        };
        metadata.insert("error_kind".to_owned(), sandbox_error_kind(&err).to_owned());
        record_shell_audit(
            runtime,
            audit_store,
            redactor,
            ShellAuditInput {
                decision: Decision::Deny,
                severity: AuditSeverity::High,
                redact_payload: eval.redact_payload,
                winning_rule_id: eval.winning_rule_id.clone(),
                matched_rule_ids,
                reason: &reason,
                raw_target_summary: &outcome.ast.original_line,
                sandbox_backend: audit_backend,
                sandbox_capabilities: audit_caps,
                metadata,
            },
        );
        write_stderr_line(&format!("blocked by agentwall: {reason}"));
        return EXIT_CHECK_FAILED;
    }

    match backend.run(&spec) {
        Ok(result) => {
            for warning in &result.warnings {
                write_stderr_line(&format!("agentwall run: warning: {warning}"));
            }
            metadata.insert("exit_code".to_owned(), result.exit_code.to_string());
            metadata.insert("timed_out".to_owned(), result.timed_out.to_string());
            record_shell_audit(
                runtime,
                audit_store,
                redactor,
                ShellAuditInput {
                    decision: effective_decision,
                    severity,
                    redact_payload: eval.redact_payload,
                    winning_rule_id: eval.winning_rule_id.clone(),
                    matched_rule_ids,
                    reason: &eval.reason,
                    raw_target_summary: &outcome.ast.original_line,
                    sandbox_backend: Some(backend.name().to_owned()),
                    sandbox_capabilities: Some(result.capabilities),
                    metadata,
                },
            );
            exit_code_from_i32(result.exit_code)
        }
        Err(err) => {
            let reason = format!("sandbox execution failed: {err}");
            let exit_code = match &err {
                SandboxError::KernelIsolationRequired { .. }
                | SandboxError::AppleDeprecationNotAcknowledged
                | SandboxError::InvalidSpec(_) => EXIT_CHECK_FAILED,
                _ => EXIT_RUNTIME_ERROR,
            };
            metadata.insert("error_kind".to_owned(), sandbox_error_kind(&err).to_owned());
            record_shell_audit(
                runtime,
                audit_store,
                redactor,
                ShellAuditInput {
                    decision: Decision::Deny,
                    severity: AuditSeverity::High,
                    redact_payload: eval.redact_payload,
                    winning_rule_id: eval.winning_rule_id.clone(),
                    matched_rule_ids,
                    reason: &reason,
                    raw_target_summary: &outcome.ast.original_line,
                    sandbox_backend: Some(backend.name().to_owned()),
                    sandbox_capabilities: Some(backend.capabilities()),
                    metadata,
                },
            );
            write_stderr_line(&format!("error: {reason}"));
            exit_code
        }
    }
}

struct ShellAuditInput<'a> {
    decision: Decision,
    severity: AuditSeverity,
    redact_payload: bool,
    winning_rule_id: Option<String>,
    matched_rule_ids: Vec<String>,
    reason: &'a str,
    raw_target_summary: &'a str,
    sandbox_backend: Option<String>,
    sandbox_capabilities: Option<CapabilitySet>,
    metadata: BTreeMap<String, String>,
}

fn record_shell_audit(
    runtime: &tokio::runtime::Runtime,
    audit_store: Option<&Arc<SqliteAuditStore>>,
    redactor: &Redactor,
    input: ShellAuditInput<'_>,
) {
    let Some(store) = audit_store else {
        return;
    };

    let mut redaction_count: usize = 0;
    let mut redaction_kinds: Vec<String> = Vec::new();

    let redacted_reason = redact_field_lossy(
        redactor,
        input.reason,
        &mut redaction_count,
        &mut redaction_kinds,
    );
    let redacted_target = truncate_utf8(
        &redact_field_lossy(
            redactor,
            input.raw_target_summary,
            &mut redaction_count,
            &mut redaction_kinds,
        ),
        MAX_TARGET_SUMMARY_BYTES,
    );

    let mut redacted_metadata = BTreeMap::new();
    for (key, value) in input.metadata {
        let safe_k = redact_field_lossy(redactor, &key, &mut redaction_count, &mut redaction_kinds);
        let safe_v =
            redact_field_lossy(redactor, &value, &mut redaction_count, &mut redaction_kinds);
        redacted_metadata.insert(safe_k, safe_v);
    }

    let event = AuditEvent::from_redacted(
        format_utc_now(),
        AuditEventPayload {
            event_type: "shell.exec".to_owned(),
            action: Action::ShellCommand,
            direction: Direction::Outbound,
            decision: input.decision,
            severity: input.severity,
            redact_payload: input.redact_payload,
            winning_rule_id: input.winning_rule_id,
            matched_rule_ids: input.matched_rule_ids,
            reason: redacted_reason,
            session_id: None,
            request_id: None,
            target_summary: (!redacted_target.is_empty()).then_some(redacted_target),
            redaction_count,
            redaction_kinds,
            sandbox_backend: input.sandbox_backend,
            sandbox_capabilities: input.sandbox_capabilities,
            redacted_preview: None,
            metadata: redacted_metadata,
        },
    );

    if let Err(err) = runtime.block_on(store.record(event)) {
        write_stderr_line(&format!("error: failed to record audit event: {err}"));
    }
}

fn redact_field_lossy(
    redactor: &Redactor,
    raw: &str,
    count: &mut usize,
    kinds: &mut Vec<String>,
) -> String {
    match redactor.redact_str(raw) {
        Ok(res) => {
            *count = count.saturating_add(res.findings.len());
            for finding in res.findings {
                let kind = finding.kind.as_token_kind().into_owned();
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
            res.redacted
        }
        Err(_) => "[REDACTED:scan_limit_exceeded]".to_owned(),
    }
}

fn build_redacted_approval_preview(
    redactor: &Redactor,
    outcome: &ShellGuardOutcome,
    cwd_str: &str,
    max_preview_bytes: usize,
) -> Result<String, String> {
    let redacted_cmd = redactor
        .redact_str(&outcome.ast.original_line)
        .map_err(|err| err.to_string())?
        .redacted;
    let redacted_cwd = redactor
        .redact_str(cwd_str)
        .map_err(|err| err.to_string())?
        .redacted;

    let mut preview = format!("command: {redacted_cmd}\ncwd: {redacted_cwd}");
    if outcome.ast.pipe_to_shell {
        preview.push_str("\npipe_to_shell: true");
    }
    if !outcome.ast.smuggling.is_empty() {
        let kinds: Vec<&str> = outcome
            .ast
            .smuggling
            .iter()
            .map(|f| f.kind.as_str())
            .collect();
        let _ = write!(preview, "\nsmuggling_signals: {}", kinds.join(", "));
    }

    Ok(truncate_utf8(&preview, max_preview_bytes))
}

fn build_approval_target(
    program: &str,
    cmd_args: &[String],
    outcome: &ShellGuardOutcome,
) -> Target {
    let mut argv = Vec::with_capacity(cmd_args.len() + 1);
    argv.push(program.to_owned());
    argv.extend(cmd_args.iter().cloned());

    let mut target = Target::shell(argv);
    target.pipe_to_shell = outcome.ast.pipe_to_shell;
    target.command_line = Some(outcome.ast.original_line.clone());

    let mut all_paths = Vec::new();
    for cmd in &outcome.ast.commands {
        for path in &cmd.extracted_paths {
            if !all_paths.contains(path) {
                all_paths.push(path.clone());
            }
        }
    }
    target.paths = all_paths;
    target
}

fn build_ast_metadata(outcome: &ShellGuardOutcome, cwd_str: &str) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    meta.insert(
        "command_count".to_owned(),
        outcome.ast.commands.len().to_string(),
    );
    meta.insert(
        "pipe_to_shell".to_owned(),
        outcome.ast.pipe_to_shell.to_string(),
    );
    meta.insert("cwd".to_owned(), cwd_str.to_owned());
    if !outcome.ast.smuggling.is_empty() {
        let mut distinct: Vec<&str> = Vec::new();
        for finding in &outcome.ast.smuggling {
            let label = finding.kind.as_str();
            if !distinct.contains(&label) {
                distinct.push(label);
            }
        }
        meta.insert("smuggling_kinds".to_owned(), distinct.join(","));
    }
    meta
}

fn effective_shell_severity(policy_cfg: &PolicyConfig, eval: &PolicyEvaluation) -> AuditSeverity {
    if eval.winning_rule_id.as_deref() == Some(SMUGGLING_RULE_ID) {
        return AuditSeverity::Critical;
    }

    let mut max_sev: Option<AuditSeverity> = None;
    for matched in &eval.matched_rules {
        if matched.rule_id == SMUGGLING_RULE_ID {
            return AuditSeverity::Critical;
        }
        if let Some(rule) = policy_cfg
            .shell
            .rules
            .iter()
            .find(|r| r.id == matched.rule_id)
        {
            max_sev = Some(max_sev.map_or(rule.severity, |cur| cur.max(rule.severity)));
        }
    }

    if let Some(sev) = max_sev {
        return sev;
    }

    match eval.decision {
        Decision::Deny => AuditSeverity::High,
        Decision::Ask => AuditSeverity::Medium,
        Decision::Redact => AuditSeverity::Low,
        Decision::Allow => AuditSeverity::Info,
    }
}

fn load_optional_sandbox_config(explicit: Option<&Path>) -> Result<SandboxConfig, (u8, String)> {
    let path = if let Some(explicit_path) = explicit {
        Some(explicit_path.to_path_buf())
    } else {
        let default_path = PathBuf::from(DEFAULT_POLICY_FILENAME);
        default_path.is_file().then_some(default_path)
    };

    let Some(cfg_path) = path else {
        return Ok(SandboxConfig::default());
    };

    let compiled = CompiledPolicy::from_path(&cfg_path).map_err(|err| {
        let code = match &err {
            PolicyError::Io { .. } => EXIT_RUNTIME_ERROR,
            _ => EXIT_CHECK_FAILED,
        };
        (
            code,
            format!("failed to load policy '{}': {err}", cfg_path.display()),
        )
    })?;
    Ok(compiled.config().sandbox.clone())
}

fn resolve_required_config_path(explicit: Option<&Path>) -> Result<PathBuf, (u8, String)> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }

    let default_path = PathBuf::from(DEFAULT_POLICY_FILENAME);
    if default_path.is_file() {
        Ok(default_path)
    } else {
        Err((
            EXIT_RUNTIME_ERROR,
            format!(
                "no policy config specified and './{DEFAULT_POLICY_FILENAME}' not found \
                 (pass `--config <path>` or run `agentwall init`; fail-closed)"
            ),
        ))
    }
}

fn resolve_cwd(explicit: Option<&Path>) -> Result<PathBuf, (u8, String)> {
    if let Some(dir) = explicit {
        if !dir.is_dir() {
            return Err((
                EXIT_RUNTIME_ERROR,
                format!(
                    "working directory '{}' does not exist or is not a directory",
                    dir.display()
                ),
            ));
        }
        return Ok(dir.to_path_buf());
    }

    std::env::current_dir().map_err(|err| {
        (
            EXIT_RUNTIME_ERROR,
            format!("failed to resolve current working directory: {err}"),
        )
    })
}

fn build_redactor(policy_cfg: &PolicyConfig) -> Result<Arc<Redactor>, (u8, String)> {
    let redaction_val = serde_json::to_value(&policy_cfg.redaction).map_err(|err| {
        (
            EXIT_RUNTIME_ERROR,
            format!("failed to bridge [redaction] config: {err}"),
        )
    })?;
    let redactor_cfg: RedactorConfig = serde_json::from_value(redaction_val).map_err(|err| {
        (
            EXIT_RUNTIME_ERROR,
            format!("invalid bridged [redaction] config: {err}"),
        )
    })?;

    let salt = resolve_salt(redactor_cfg.hash_salt_env.as_deref())
        .map_err(|msg| (EXIT_RUNTIME_ERROR, msg))?;
    let redactor = Redactor::with_salt(redactor_cfg, salt).map_err(|err| {
        (
            EXIT_RUNTIME_ERROR,
            format!("failed to initialize redactor: {err}"),
        )
    })?;
    Ok(Arc::new(redactor))
}

fn resolve_salt(hash_salt_env: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    let Some(var_name) = hash_salt_env.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match std::env::var(var_name) {
        Ok(val) if val.is_empty() => Ok(None),
        Ok(val) => Ok(Some(val.into_bytes())),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(format!(
            "environment variable '{var_name}' configured by [redaction].hash_salt_env \
             contains non-UTF-8 data (fail-closed)"
        )),
    }
}

fn shutdown_audit_store(store: Option<Arc<SqliteAuditStore>>) -> Result<(), String> {
    if let Some(store) = store {
        let _ = store
            .flush_and_shutdown()
            .map_err(|err| format!("failed to flush audit store on shutdown: {err}"))?;
    }
    Ok(())
}

fn format_raw_command_line(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_owned()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn format_deny_diagnostic(eval: &PolicyEvaluation) -> String {
    match eval.winning_rule_id.as_deref() {
        Some(rule_id) => format!(
            "blocked by agentwall policy (rule `{rule_id}`): {}",
            eval.reason
        ),
        None => format!("blocked by agentwall policy: {}", eval.reason),
    }
}

const fn enforcement_level_label(level: agentwall_core::EnforcementLevel) -> &'static str {
    match level {
        agentwall_core::EnforcementLevel::KernelEnforced => "kernel_enforced",
        agentwall_core::EnforcementLevel::BestEffortWrapper => "best_effort_wrapper",
        agentwall_core::EnforcementLevel::Unsupported => "unsupported",
    }
}

const fn approval_outcome_label(outcome: ApprovalOutcome) -> &'static str {
    match outcome {
        ApprovalOutcome::ApprovedOnce => "approved_once",
        ApprovalOutcome::ApprovedSession => "approved_session",
        ApprovalOutcome::ApprovedWithRedaction => "approved_with_redaction",
        ApprovalOutcome::Denied => "denied",
        ApprovalOutcome::TimedOut => "timed_out",
        ApprovalOutcome::HeadlessDenied => "headless_denied",
    }
}

const fn sandbox_error_kind(err: &SandboxError) -> &'static str {
    match err {
        SandboxError::KernelIsolationRequired { .. } => "kernel_isolation_required",
        SandboxError::BackendUnavailable(_) => "backend_unavailable",
        SandboxError::AppleDeprecationNotAcknowledged => "apple_deprecation_not_acknowledged",
        SandboxError::InvalidSpec(_) => "invalid_spec",
        SandboxError::CommandTooLong { .. } => "command_too_long",
        SandboxError::EnvScrub(_) => "env_scrub",
        SandboxError::SpawnFailed(_) => "spawn_failed",
        SandboxError::WaitFailed(_) => "wait_failed",
        SandboxError::Io(_) => "io",
        SandboxError::Policy(_) => "policy",
        SandboxError::Core(_) => "core",
    }
}

fn exit_code_from_i32(code: i32) -> u8 {
    if code == 0 {
        EXIT_OK
    } else {
        u8::try_from(code).unwrap_or(EXIT_RUNTIME_ERROR)
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

/// Formats the current wall-clock time as an RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_secs_utc(secs)
}

/// Converts UNIX epoch seconds into an RFC 3339 UTC timestamp using Howard Hinnant's civil-date
/// algorithm (zero external datetime crate dependencies, MSRV 1.85.0 compatible).
fn format_unix_secs_utc(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn write_stdout_line(line: &str) {
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{line}");
    let _ = stdout.flush();
}

fn write_stdout_raw(content: &str) {
    let mut stdout = io::stdout().lock();
    let _ = write!(stdout, "{content}");
    let _ = stdout.flush();
}

fn write_stderr_line(line: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use crate::cli::{Cli, Commands};

    use super::*;

    #[test]
    fn format_unix_secs_utc_matches_known_rfc3339_instants() {
        assert_eq!(format_unix_secs_utc(0), "1970-01-01T00:00:00Z");
        // 2024-02-29T12:34:56Z (leap day)
        assert_eq!(format_unix_secs_utc(1_709_210_096), "2024-02-29T12:34:56Z");
    }

    #[test]
    fn exit_code_from_i32_propagates_valid_byte_and_clamps_overflow() {
        assert_eq!(exit_code_from_i32(0), 0);
        assert_eq!(exit_code_from_i32(7), 7);
        assert_eq!(exit_code_from_i32(124), 124);
        assert_eq!(exit_code_from_i32(256), EXIT_RUNTIME_ERROR);
        assert_eq!(exit_code_from_i32(-1), EXIT_RUNTIME_ERROR);
    }

    #[test]
    fn parses_run_capabilities_and_command_arguments_cleanly() {
        let caps_cli = Cli::try_parse_from(["agentwall", "run", "--capabilities", "--json"])
            .expect("parse capabilities");
        match caps_cli.command {
            Commands::Run(args) => {
                assert!(args.capabilities);
                assert!(args.json);
                assert_eq!(args.command, Vec::<String>::new());
            }
            other => panic!("expected Run command, got {other:?}"),
        }

        let exec_cli = Cli::try_parse_from([
            "agentwall",
            "run",
            "--config",
            "custom.toml",
            "--cwd",
            ".",
            "--",
            "git",
            "status",
            "--short",
        ])
        .expect("parse run command");
        match exec_cli.command {
            Commands::Run(args) => {
                assert!(!args.capabilities);
                assert_eq!(args.config, Some(PathBuf::from("custom.toml")));
                assert_eq!(args.cwd, Some(PathBuf::from(".")));
                assert_eq!(args.command, vec!["git", "status", "--short"]);
            }
            other => panic!("expected Run command, got {other:?}"),
        }
    }

    #[test]
    fn truncate_utf8_respects_multibyte_boundaries() {
        let text = "héllo🚀";
        assert_eq!(truncate_utf8(text, 2), "h");
        assert_eq!(truncate_utf8(text, 3), "hé");
        assert_eq!(truncate_utf8(text, 64), text);
    }
}
