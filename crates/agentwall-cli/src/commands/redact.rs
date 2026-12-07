//! Implementation of `agentwall redact` dry-run secret/PII redaction and injection scanning.

use std::env::VarError;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::Path;

use agentwall_policy::CompiledPolicy;
use agentwall_redact::{
    Finding, InjectionAnalyzer, InjectionGuardConfig, InjectionReport, InjectionSurface,
    RedactError, Redactor, RedactorConfig,
};
use serde::Serialize;

use crate::cli::RedactArgs;
use crate::exit_codes::{EXIT_CHECK_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR};

#[derive(Debug, Serialize)]
struct RedactCliReport {
    /// Redacted output text (and injection-sanitized when `--check-injection --sanitize` is used).
    redacted: String,
    /// `true` if secret redaction replaced at least one span.
    was_modified: bool,
    /// `true` if injection sanitization altered the redacted output text.
    was_sanitized: bool,
    /// Total number of secret/PII findings detected.
    finding_count: usize,
    /// Ordered, non-overlapping secret finding metadata (never includes raw plaintext secrets).
    findings: Vec<Finding>,
    /// Optional heuristic tool-poisoning / prompt-injection report (`--check-injection`).
    #[serde(skip_serializing_if = "Option::is_none")]
    injection: Option<InjectionReport>,
}

enum LoadedConfigs {
    Ok(Box<(RedactorConfig, InjectionGuardConfig)>),
    Err(u8),
}

enum ReadOutcome {
    Text(String),
    TooLarge { read_bytes: usize, max_bytes: usize },
    RuntimeError,
}

/// Runs `agentwall redact` and returns a deterministic exit code.
pub fn run(args: &RedactArgs) -> u8 {
    let (redactor_config, injection_config) = match load_configs(args.config.as_deref()) {
        LoadedConfigs::Ok(pair) => *pair,
        LoadedConfigs::Err(code) => return code,
    };

    let max_scan_bytes = redactor_config.max_scan_bytes;
    let max_regex_size_bytes = redactor_config.max_regex_size_bytes;

    // Resolve optional correlation digest salt from `hash_salt_env` per `examples/agentwall.toml`
    // and ADR-0001: when the named variable is unset or empty, fall back to deterministic unsalted
    // 8-hex SHA-256 tokens; if present as non-Unicode bytes, fail closed without printing its value.
    let salt = match resolve_salt(redactor_config.hash_salt_env.as_deref()) {
        Ok(salt) => salt,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            return EXIT_RUNTIME_ERROR;
        }
    };

    let redactor = match Redactor::with_salt(redactor_config, salt) {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: failed to initialize redactor: {err}");
            return EXIT_RUNTIME_ERROR;
        }
    };

    let analyzer = if args.check_injection {
        match InjectionAnalyzer::with_limits(injection_config, max_scan_bytes, max_regex_size_bytes)
        {
            Ok(a) => Some(a),
            Err(err) => {
                let _ = writeln!(
                    io::stderr(),
                    "error: failed to initialize injection analyzer: {err}"
                );
                return EXIT_RUNTIME_ERROR;
            }
        }
    } else {
        None
    };

    // Enforce bounded streaming read (`max_scan_bytes + 1`) so oversized stdin/files cannot OOM
    // before fail-closed `InputTooLarge` triggers (`INV-01` / `INV-03`).
    let input = match read_bounded_utf8(args.input.as_deref(), max_scan_bytes) {
        ReadOutcome::Text(text) => text,
        ReadOutcome::TooLarge {
            read_bytes,
            max_bytes,
        } => {
            let _ = writeln!(
                io::stderr(),
                "error: input exceeds max_scan_bytes limit of {max_bytes} bytes \
                 (read halted fail-closed at {read_bytes} bytes)"
            );
            return EXIT_CHECK_FAILED;
        }
        ReadOutcome::RuntimeError => return EXIT_RUNTIME_ERROR,
    };

    let redaction = match redactor.redact_str(&input) {
        Ok(res) => res,
        Err(RedactError::InputTooLarge {
            actual_bytes,
            max_bytes,
        }) => {
            let _ = writeln!(
                io::stderr(),
                "error: input length {actual_bytes} bytes exceeds max_scan_bytes limit of \
                 {max_bytes} bytes (fail-closed)"
            );
            return EXIT_CHECK_FAILED;
        }
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: redaction failed: {err}");
            return EXIT_RUNTIME_ERROR;
        }
    };

    // Analyze the already-redacted string so heuristic signal excerpts (`InjectionSignal::excerpt`)
    // can NEVER expose raw plaintext secrets (`INV-08`), and byte-offset spans align cleanly when
    // `--sanitize` rewrites the redacted text.
    let surface: InjectionSurface = args.surface.into();
    let (final_text, was_sanitized, injection_report) = if let Some(ref analyzer) = analyzer {
        match analyzer.analyze(&redaction.redacted, surface) {
            Ok(report) => {
                if args.sanitize {
                    let sanitized = analyzer.sanitize(&redaction.redacted, &report);
                    let changed = sanitized != redaction.redacted;
                    (sanitized, changed, Some(report))
                } else {
                    (redaction.redacted, false, Some(report))
                }
            }
            Err(RedactError::InputTooLarge {
                actual_bytes,
                max_bytes,
            }) => {
                let _ = writeln!(
                    io::stderr(),
                    "error: redacted payload length {actual_bytes} bytes exceeds max_scan_bytes \
                     limit of {max_bytes} bytes during injection scan (fail-closed)"
                );
                return EXIT_CHECK_FAILED;
            }
            Err(err) => {
                let _ = writeln!(io::stderr(), "error: injection analysis failed: {err}");
                return EXIT_RUNTIME_ERROR;
            }
        }
    } else {
        (redaction.redacted, false, None)
    };

    let has_secret_findings = !redaction.findings.is_empty();
    let has_injection_findings = injection_report.as_ref().is_some_and(|r| r.flagged);

    if args.json {
        let report = RedactCliReport {
            redacted: final_text,
            was_modified: redaction.was_modified,
            was_sanitized,
            finding_count: redaction.findings.len(),
            findings: redaction.findings,
            injection: injection_report,
        };
        let serialized = match serde_json::to_string_pretty(&report) {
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
    } else {
        let mut stdout = io::stdout().lock();
        if let Err(err) = stdout
            .write_all(final_text.as_bytes())
            .and_then(|()| stdout.flush())
        {
            let _ = writeln!(
                io::stderr(),
                "error: failed to write redacted output: {err}"
            );
            return EXIT_RUNTIME_ERROR;
        }
    }

    if args.fail_on_findings && (has_secret_findings || has_injection_findings) {
        EXIT_CHECK_FAILED
    } else {
        EXIT_OK
    }
}

fn load_configs(config_path: Option<&Path>) -> LoadedConfigs {
    let Some(path) = config_path else {
        return LoadedConfigs::Ok(Box::new((
            RedactorConfig::default(),
            InjectionGuardConfig::default(),
        )));
    };

    let compiled = match CompiledPolicy::from_path(path) {
        Ok(policy) => policy,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "error: failed to load policy config '{}': {err}",
                path.display()
            );
            return LoadedConfigs::Err(EXIT_RUNTIME_ERROR);
        }
    };

    let policy_cfg = compiled.config();
    let redaction_val = match serde_json::to_value(&policy_cfg.redaction) {
        Ok(v) => v,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "error: failed to bridge [redaction] config: {err}"
            );
            return LoadedConfigs::Err(EXIT_RUNTIME_ERROR);
        }
    };
    let redactor_cfg: RedactorConfig = match serde_json::from_value(redaction_val) {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "error: failed to deserialize [redaction] config: {err}"
            );
            return LoadedConfigs::Err(EXIT_RUNTIME_ERROR);
        }
    };

    let injection_val = match serde_json::to_value(&policy_cfg.injection_guard) {
        Ok(v) => v,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "error: failed to bridge [injection_guard] config: {err}"
            );
            return LoadedConfigs::Err(EXIT_RUNTIME_ERROR);
        }
    };
    let injection_cfg: InjectionGuardConfig = match serde_json::from_value(injection_val) {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "error: failed to deserialize [injection_guard] config: {err}"
            );
            return LoadedConfigs::Err(EXIT_RUNTIME_ERROR);
        }
    };

    LoadedConfigs::Ok(Box::new((redactor_cfg, injection_cfg)))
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

fn read_bounded_utf8(input_path: Option<&Path>, max_scan_bytes: usize) -> ReadOutcome {
    let cap_plus_one = (max_scan_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();

    let read_result = if let Some(path) = input_path {
        let file = match File::open(path) {
            Ok(f) => f,
            Err(err) => {
                let _ = writeln!(
                    io::stderr(),
                    "error: failed to open input file '{}': {err}",
                    path.display()
                );
                return ReadOutcome::RuntimeError;
            }
        };
        file.take(cap_plus_one).read_to_end(&mut buf)
    } else {
        let stdin = io::stdin();
        let locked = stdin.lock();
        locked.take(cap_plus_one).read_to_end(&mut buf)
    };

    if let Err(err) = read_result {
        let _ = writeln!(io::stderr(), "error: failed to read input: {err}");
        return ReadOutcome::RuntimeError;
    }

    if buf.len() > max_scan_bytes {
        return ReadOutcome::TooLarge {
            read_bytes: buf.len(),
            max_bytes: max_scan_bytes,
        };
    }

    match String::from_utf8(buf) {
        Ok(text) => ReadOutcome::Text(text),
        Err(err) => {
            let valid_up_to = err.utf8_error().valid_up_to();
            let _ = writeln!(
                io::stderr(),
                "error: input is not valid UTF-8 (invalid byte sequence starting at offset {valid_up_to})"
            );
            ReadOutcome::RuntimeError
        }
    }
}
