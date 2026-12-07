use std::collections::HashSet;

use agentwall_core::Decision;
use globset::{Glob, GlobBuilder};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::error::PolicyError;
use crate::schema::{
    CANONICAL_TOKEN_FORMAT, InjectionGuardMode, MIN_SIZE_BOUND_BYTES, McpRuleDirection,
    POLICY_SCHEMA_VERSION, PolicyConfig, ToolPinningMode,
};

/// Reserved synthetic rule identifiers emitted by engine-level guards.
const RESERVED_RULE_IDS: &[&str] = &[
    "mcp.denied_servers",
    "mcp.allowed_servers",
    "shell.disabled",
    "shell.max_command_bytes",
];

/// Non-fatal security or hygiene warning emitted by [`validate_config`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationWarning {
    /// Machine-readable `snake_case` warning identifier.
    pub code: String,
    /// Dotted TOML configuration path associated with the warning.
    pub path: String,
    /// Human-readable explanation of the finding.
    pub message: String,
}

impl ValidationWarning {
    fn new(code: &str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            path: path.into(),
            message: message.into(),
        }
    }
}

/// Summary report returned when a [`PolicyConfig`] satisfies all v1 semantic invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Validated schema version (always `1` for schema v1).
    pub version: u32,
    /// Number of `[[mcp.rules]]` entries validated.
    pub mcp_rule_count: usize,
    /// Number of `[[shell.rules]]` entries validated.
    pub shell_rule_count: usize,
    /// Number of `[[redaction.custom_rules]]` entries validated.
    pub custom_redaction_rule_count: usize,
    /// Non-fatal diagnostics (empty for the reference `examples/agentwall.toml`).
    pub warnings: Vec<ValidationWarning>,
}

impl ValidationReport {
    /// Returns `true` when validation produced zero warnings.
    pub fn is_clean(&self) -> bool {
        self.warnings.is_empty()
    }

    /// Returns the total count of rules across MCP, shell, and custom redaction tables.
    pub const fn total_rule_count(&self) -> usize {
        self.mcp_rule_count + self.shell_rule_count + self.custom_redaction_rule_count
    }
}

/// Strictly validates all schema v1 invariants, bounds, glob patterns, and linear-time regexes.
///
/// Any fatal invariant failure returns `Err(PolicyError)` so callers fail closed (`INV-01`).
/// Non-fatal security hygiene notices are collected in [`ValidationReport::warnings`].
pub fn validate_config(config: &PolicyConfig) -> Result<ValidationReport, PolicyError> {
    // 1. Schema version check.
    if config.version != POLICY_SCHEMA_VERSION {
        return Err(PolicyError::UnsupportedVersion {
            found: config.version,
            expected: POLICY_SCHEMA_VERSION,
        });
    }

    // 2. Mandatory fail-closed v1 invariants (INV-01).
    if config.defaults.headless_ask_fallback != Decision::Deny {
        return Err(PolicyError::InvariantViolation {
            field: "defaults.headless_ask_fallback".to_owned(),
            message: format!(
                "must be \"deny\" in schema v1 (found \"{}\")",
                config.defaults.headless_ask_fallback
            ),
        });
    }
    if config.defaults.on_policy_error != Decision::Deny {
        return Err(PolicyError::InvariantViolation {
            field: "defaults.on_policy_error".to_owned(),
            message: format!(
                "must be \"deny\" in schema v1 (found \"{}\")",
                config.defaults.on_policy_error
            ),
        });
    }

    // 3. Canonical redaction token template invariant (INV-04).
    if config.redaction.token_format != CANONICAL_TOKEN_FORMAT {
        return Err(PolicyError::InvariantViolation {
            field: "redaction.token_format".to_owned(),
            message: format!(
                "must equal \"{CANONICAL_TOKEN_FORMAT}\" in schema v1 (found \"{}\")",
                config.redaction.token_format
            ),
        });
    }

    if config
        .redaction
        .hash_salt_env
        .as_deref()
        .is_some_and(|env_name| env_name.trim().is_empty())
    {
        return Err(PolicyError::InvariantViolation {
            field: "redaction.hash_salt_env".to_owned(),
            message: "environment variable name must not be empty when specified".to_owned(),
        });
    }

    // 4. Numeric size, count, and entropy bounds.
    validate_bounds(config)?;

    // 5. Fail-closed sandbox network-isolation consistency.
    validate_sandbox_network(config)?;

    // 6. Validate non-rule globs and regexes.
    let regex_budget = config.redaction.max_regex_size_bytes;

    validate_non_empty_strings(
        &config.mcp.allowed_servers,
        "mcp.allowed_servers",
        "mcp.allowed_servers",
    )?;
    validate_non_empty_strings(
        &config.mcp.denied_servers,
        "mcp.denied_servers",
        "mcp.denied_servers",
    )?;
    for pattern in &config.redaction.allowlist.regexes {
        ensure_non_empty_selector(
            pattern,
            "redaction.allowlist.regexes",
            "redaction.allowlist",
        )?;
        compile_bounded_regex(
            pattern,
            regex_budget,
            "redaction.allowlist.regexes",
            "redaction.allowlist",
        )?;
    }
    for pattern in &config.redaction.allowlist.path_globs {
        ensure_non_empty_selector(
            pattern,
            "redaction.allowlist.path_globs",
            "redaction.allowlist",
        )?;
        compile_glob(
            pattern,
            "redaction.allowlist.path_globs",
            "redaction.allowlist",
        )?;
    }
    for pattern in &config.injection_guard.custom_patterns {
        ensure_non_empty_selector(
            pattern,
            "injection_guard.custom_patterns",
            "injection_guard",
        )?;
        compile_bounded_regex(
            pattern,
            regex_budget,
            "injection_guard.custom_patterns",
            "injection_guard",
        )?;
    }
    for pattern in &config.sandbox.env_denylist_globs {
        ensure_non_empty_selector(pattern, "sandbox.env_denylist_globs", "sandbox")?;
        compile_glob(pattern, "sandbox.env_denylist_globs", "sandbox")?;
    }

    // 7. Validate unique rule IDs, selectors, globs, and regexes across all rule tables.
    let mut seen_ids = HashSet::with_capacity(
        config.mcp.rules.len() + config.shell.rules.len() + config.redaction.custom_rules.len(),
    );

    let mut warnings = Vec::new();

    for (idx, rule) in config.mcp.rules.iter().enumerate() {
        let base = format!("mcp.rules[{idx}]");
        register_rule_id(&mut seen_ids, &rule.id, &base)?;

        if !rule.has_any_selector() {
            return Err(PolicyError::EmptyRuleSelector {
                field: base,
                rule_id: rule.id.clone(),
            });
        }

        validate_non_empty_strings(&rule.methods, &format!("{base}.methods"), &rule.id)?;
        validate_globs(&rule.servers, &format!("{base}.servers"), &rule.id)?;
        validate_globs(&rule.tools, &format!("{base}.tools"), &rule.id)?;
        validate_globs(&rule.prompts, &format!("{base}.prompts"), &rule.id)?;
        validate_globs(
            &rule.resource_uri_globs,
            &format!("{base}.resource_uri_globs"),
            &rule.id,
        )?;
        validate_globs(&rule.arg_keys, &format!("{base}.arg_keys"), &rule.id)?;
        validate_globs(
            &rule.arg_path_globs,
            &format!("{base}.arg_path_globs"),
            &rule.id,
        )?;
        validate_regexes(
            &rule.arg_regexes,
            regex_budget,
            &format!("{base}.arg_regexes"),
            &rule.id,
        )?;

        if rule.action == Decision::Allow
            && rule.servers.is_empty()
            && rule.arg_path_globs.is_empty()
            && rule.arg_regexes.is_empty()
            && (has_wildcard(&rule.tools)
                || has_wildcard(&rule.resource_uri_globs)
                || has_wildcard(&rule.prompts))
        {
            warnings.push(ValidationWarning::new(
                "broad_allow_rule",
                &base,
                format!(
                    "MCP allow rule '{}' matches a wildcard selector without narrowing constraints",
                    rule.id
                ),
            ));
        }

        let applies_to_request = matches!(
            rule.direction,
            McpRuleDirection::Request | McpRuleDirection::Both
        );
        let applies_to_tools_call =
            rule.methods.is_empty() || rule.methods.iter().any(|m| m == "tools/call");
        if rule.action == Decision::Redact
            && applies_to_request
            && applies_to_tools_call
            && has_wildcard(&rule.tools)
        {
            warnings.push(ValidationWarning::new(
                "wildcard_outbound_redact",
                &base,
                format!(
                    "MCP redact rule '{}' uses wildcard tools on outbound requests and may shadow [defaults].mcp_action",
                    rule.id
                ),
            ));
        }
    }

    for (idx, rule) in config.shell.rules.iter().enumerate() {
        let base = format!("shell.rules[{idx}]");
        register_rule_id(&mut seen_ids, &rule.id, &base)?;

        if !rule.has_any_selector() {
            return Err(PolicyError::EmptyRuleSelector {
                field: base,
                rule_id: rule.id.clone(),
            });
        }

        validate_globs(&rule.executables, &format!("{base}.executables"), &rule.id)?;
        validate_globs(&rule.path_globs, &format!("{base}.path_globs"), &rule.id)?;
        validate_regexes(
            &rule.command_regexes,
            regex_budget,
            &format!("{base}.command_regexes"),
            &rule.id,
        )?;

        if rule.action == Decision::Allow
            && rule.command_regexes.is_empty()
            && (has_wildcard(&rule.executables) || has_wildcard(&rule.path_globs))
        {
            warnings.push(ValidationWarning::new(
                "broad_allow_rule",
                &base,
                format!(
                    "shell allow rule '{}' matches a wildcard selector without command_regexes constraints",
                    rule.id
                ),
            ));
        }
    }

    for (idx, rule) in config.redaction.custom_rules.iter().enumerate() {
        let base = format!("redaction.custom_rules[{idx}]");
        register_rule_id(&mut seen_ids, &rule.id, &base)?;

        if !is_valid_custom_kind(&rule.kind) {
            return Err(PolicyError::InvalidCustomKind {
                rule_id: rule.id.clone(),
                kind: rule.kind.clone(),
            });
        }

        let regex_field = format!("{base}.regex");
        ensure_non_empty_selector(&rule.regex, &regex_field, &rule.id)?;
        compile_bounded_regex(&rule.regex, regex_budget, &regex_field, &rule.id)?;

        validate_non_empty_strings(
            &rule.prefilter_literals,
            &format!("{base}.prefilter_literals"),
            &rule.id,
        )?;

        if let Some(min_entropy) = rule.min_entropy {
            validate_entropy_threshold(min_entropy, &format!("{base}.min_entropy"))?;
        }
    }

    // 8. Collect non-fatal posture warnings.
    collect_posture_warnings(config, &mut warnings);

    Ok(ValidationReport {
        version: config.version,
        mcp_rule_count: config.mcp.rules.len(),
        shell_rule_count: config.shell.rules.len(),
        custom_redaction_rule_count: config.redaction.custom_rules.len(),
        warnings,
    })
}

/// Validates that a custom redaction rule `kind` matches `^[A-Z][A-Z0-9_]{1,48}$`.
pub(crate) fn is_valid_custom_kind(kind: &str) -> bool {
    let bytes = kind.as_bytes();
    if bytes.len() < 2 || bytes.len() > 49 {
        return false;
    }
    if !bytes[0].is_ascii_uppercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Compiles a linear-time finite-automata regex with strict NFA/DFA byte budgets (`INV-03`).
pub(crate) fn compile_bounded_regex(
    pattern: &str,
    max_size_bytes: usize,
    field: &str,
    rule_id: &str,
) -> Result<Regex, PolicyError> {
    RegexBuilder::new(pattern)
        .size_limit(max_size_bytes)
        .dfa_size_limit(max_size_bytes)
        .build()
        .map_err(|err| match err {
            regex::Error::CompiledTooBig(limit_bytes) => PolicyError::RegexTooLarge {
                field: field.to_owned(),
                rule_id: rule_id.to_owned(),
                pattern: pattern.to_owned(),
                limit_bytes,
            },
            other => PolicyError::InvalidRegex {
                field: field.to_owned(),
                rule_id: rule_id.to_owned(),
                pattern: pattern.to_owned(),
                reason: other.to_string(),
            },
        })
}

/// Compiles a cross-platform glob pattern with deterministic behavior across Unix and Windows.
pub(crate) fn compile_glob(pattern: &str, field: &str, rule_id: &str) -> Result<Glob, PolicyError> {
    GlobBuilder::new(pattern)
        .backslash_escape(false)
        .build()
        .map_err(|err| PolicyError::InvalidGlob {
            field: field.to_owned(),
            rule_id: rule_id.to_owned(),
            pattern: pattern.to_owned(),
            reason: err.to_string(),
        })
}

fn validate_bounds(config: &PolicyConfig) -> Result<(), PolicyError> {
    if config.approval.timeout_seconds == 0 {
        return Err(PolicyError::InvalidBound {
            field: "approval.timeout_seconds".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.approval.max_preview_bytes == 0 {
        return Err(PolicyError::InvalidBound {
            field: "approval.max_preview_bytes".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.audit.enabled && config.audit.db_path.trim().is_empty() {
        return Err(PolicyError::InvariantViolation {
            field: "audit.db_path".to_owned(),
            message: "must not be empty when audit.enabled = true".to_owned(),
        });
    }
    if config.audit.max_payload_bytes == 0 {
        return Err(PolicyError::InvalidBound {
            field: "audit.max_payload_bytes".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.mcp.max_frame_bytes < MIN_SIZE_BOUND_BYTES {
        return Err(PolicyError::InvalidBound {
            field: "mcp.max_frame_bytes".to_owned(),
            message: format!(
                "must be at least {MIN_SIZE_BOUND_BYTES} bytes (found {})",
                config.mcp.max_frame_bytes
            ),
        });
    }
    if config.mcp.http.max_body_bytes < MIN_SIZE_BOUND_BYTES {
        return Err(PolicyError::InvalidBound {
            field: "mcp.http.max_body_bytes".to_owned(),
            message: format!(
                "must be at least {MIN_SIZE_BOUND_BYTES} bytes (found {})",
                config.mcp.http.max_body_bytes
            ),
        });
    }
    if config.mcp.max_json_depth == 0 {
        return Err(PolicyError::InvalidBound {
            field: "mcp.max_json_depth".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.mcp.request_timeout_seconds == 0 {
        return Err(PolicyError::InvalidBound {
            field: "mcp.request_timeout_seconds".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.mcp.max_inflight_requests == 0 {
        return Err(PolicyError::InvalidBound {
            field: "mcp.max_inflight_requests".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.shell.max_command_bytes == 0 {
        return Err(PolicyError::InvalidBound {
            field: "shell.max_command_bytes".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.redaction.max_scan_bytes < MIN_SIZE_BOUND_BYTES {
        return Err(PolicyError::InvalidBound {
            field: "redaction.max_scan_bytes".to_owned(),
            message: format!(
                "must be at least {MIN_SIZE_BOUND_BYTES} bytes (found {})",
                config.redaction.max_scan_bytes
            ),
        });
    }
    if config.redaction.max_regex_size_bytes == 0 {
        return Err(PolicyError::InvalidBound {
            field: "redaction.max_regex_size_bytes".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }

    let entropy = &config.redaction.entropy;
    if entropy.min_length == 0 {
        return Err(PolicyError::InvalidBound {
            field: "redaction.entropy.min_length".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if entropy.max_length < entropy.min_length {
        return Err(PolicyError::InvalidBound {
            field: "redaction.entropy.max_length".to_owned(),
            message: format!(
                "must be >= min_length ({} < {})",
                entropy.max_length, entropy.min_length
            ),
        });
    }
    validate_entropy_threshold(
        entropy.base64_threshold,
        "redaction.entropy.base64_threshold",
    )?;
    validate_entropy_threshold(entropy.hex_threshold, "redaction.entropy.hex_threshold")?;
    if entropy.require_secret_context && entropy.context_window_bytes == 0 {
        return Err(PolicyError::InvalidBound {
            field: "redaction.entropy.context_window_bytes".to_owned(),
            message: "must be greater than 0 when require_secret_context = true".to_owned(),
        });
    }

    if config.sandbox.max_memory_mb == 0 {
        return Err(PolicyError::InvalidBound {
            field: "sandbox.max_memory_mb".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.sandbox.max_processes == 0 {
        return Err(PolicyError::InvalidBound {
            field: "sandbox.max_processes".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.sandbox.timeout_seconds == 0 {
        return Err(PolicyError::InvalidBound {
            field: "sandbox.timeout_seconds".to_owned(),
            message: "must be greater than 0".to_owned(),
        });
    }
    if config.sandbox.linux.landlock_abi_min == 0 {
        return Err(PolicyError::InvalidBound {
            field: "sandbox.linux.landlock_abi_min".to_owned(),
            message: "must be at least 1".to_owned(),
        });
    }

    Ok(())
}

fn validate_entropy_threshold(threshold: f64, field: &str) -> Result<(), PolicyError> {
    if !threshold.is_finite() || threshold <= 0.0 || threshold > 8.0 {
        return Err(PolicyError::InvalidBound {
            field: field.to_owned(),
            message: format!(
                "entropy threshold must satisfy 0.0 < threshold <= 8.0 (found {threshold})"
            ),
        });
    }
    Ok(())
}

fn validate_sandbox_network(config: &PolicyConfig) -> Result<(), PolicyError> {
    if !config.sandbox.allow_network {
        if !config.sandbox.linux.unshare_net {
            return Err(PolicyError::SandboxNetworkConflict {
                field: "sandbox.linux.unshare_net".to_owned(),
                message: "cannot be false when [sandbox].allow_network = false".to_owned(),
            });
        }
        if !config.sandbox.macos.deny_network_outbound {
            return Err(PolicyError::SandboxNetworkConflict {
                field: "sandbox.macos.deny_network_outbound".to_owned(),
                message: "cannot be false when [sandbox].allow_network = false".to_owned(),
            });
        }
    }
    Ok(())
}

fn register_rule_id<'a>(
    seen_ids: &mut HashSet<&'a str>,
    id: &'a str,
    field: &str,
) -> Result<(), PolicyError> {
    if id.trim().is_empty() {
        return Err(PolicyError::InvalidRuleId {
            field: format!("{field}.id"),
            rule_id: id.to_owned(),
            reason: "rule id must not be empty or whitespace-only".to_owned(),
        });
    }
    if RESERVED_RULE_IDS.contains(&id) {
        return Err(PolicyError::InvalidRuleId {
            field: format!("{field}.id"),
            rule_id: id.to_owned(),
            reason: "rule id is reserved for internal engine guards".to_owned(),
        });
    }
    if !seen_ids.insert(id) {
        return Err(PolicyError::DuplicateRuleId {
            rule_id: id.to_owned(),
        });
    }
    Ok(())
}

fn ensure_non_empty_selector(value: &str, field: &str, rule_id: &str) -> Result<(), PolicyError> {
    if value.trim().is_empty() {
        return Err(PolicyError::EmptySelectorValue {
            field: field.to_owned(),
            rule_id: rule_id.to_owned(),
        });
    }
    Ok(())
}

fn validate_non_empty_strings(
    values: &[String],
    field: &str,
    rule_id: &str,
) -> Result<(), PolicyError> {
    for value in values {
        ensure_non_empty_selector(value, field, rule_id)?;
    }
    Ok(())
}

fn validate_globs(patterns: &[String], field: &str, rule_id: &str) -> Result<(), PolicyError> {
    for pattern in patterns {
        ensure_non_empty_selector(pattern, field, rule_id)?;
        compile_glob(pattern, field, rule_id)?;
    }
    Ok(())
}

fn validate_regexes(
    patterns: &[String],
    max_size_bytes: usize,
    field: &str,
    rule_id: &str,
) -> Result<(), PolicyError> {
    for pattern in patterns {
        ensure_non_empty_selector(pattern, field, rule_id)?;
        compile_bounded_regex(pattern, max_size_bytes, field, rule_id)?;
    }
    Ok(())
}

fn has_wildcard(patterns: &[String]) -> bool {
    patterns.iter().any(|p| p == "*" || p == "**")
}

fn collect_posture_warnings(config: &PolicyConfig, warnings: &mut Vec<ValidationWarning>) {
    if config.defaults.mcp_action == Decision::Allow {
        warnings.push(ValidationWarning::new(
            "permissive_default",
            "defaults.mcp_action",
            "fallback MCP action is \"allow\"; unmatched tools and resources will run without prompting",
        ));
    }
    if config.defaults.shell_action == Decision::Allow {
        warnings.push(ValidationWarning::new(
            "permissive_default",
            "defaults.shell_action",
            "fallback shell action is \"allow\"; unmatched commands will run without prompting",
        ));
    }
    if !config.approval.sanitize_terminal_escapes {
        warnings.push(ValidationWarning::new(
            "terminal_sanitization_disabled",
            "approval.sanitize_terminal_escapes",
            "ANSI/BiDi escape sanitization is disabled for interactive approval previews (weakens INV-10)",
        ));
    }
    if config.audit.enabled {
        if !config.audit.hash_chain {
            warnings.push(ValidationWarning::new(
                "audit_hash_chain_disabled",
                "audit.hash_chain",
                "tamper-evident SHA-256 audit hash chaining is disabled",
            ));
        }
        if !config.audit.redact_before_write {
            warnings.push(ValidationWarning::new(
                "audit_redaction_disabled",
                "audit.redact_before_write",
                "pre-write audit redaction is disabled; raw secrets may be persisted (weakens INV-08)",
            ));
        }
    } else {
        warnings.push(ValidationWarning::new(
            "audit_disabled",
            "audit.enabled",
            "audit logging is disabled",
        ));
    }
    if config.mcp.tool_pinning == ToolPinningMode::Off {
        warnings.push(ValidationWarning::new(
            "tool_pinning_disabled",
            "mcp.tool_pinning",
            "tools/list SHA-256 schema pinning is disabled (weakens INV-07)",
        ));
    }
    if !config.redaction.enabled {
        warnings.push(ValidationWarning::new(
            "redaction_disabled",
            "redaction.enabled",
            "global secret/PII redaction is disabled",
        ));
    }
    if !config.injection_guard.enabled || config.injection_guard.mode == InjectionGuardMode::Off {
        warnings.push(ValidationWarning::new(
            "injection_guard_disabled",
            "injection_guard",
            "tool-poisoning and prompt-injection heuristic guard is disabled",
        ));
    }
    if !config.sandbox.enabled {
        warnings.push(ValidationWarning::new(
            "sandbox_disabled",
            "sandbox.enabled",
            "OS sandbox wrapper is disabled",
        ));
    } else if config.sandbox.allow_network {
        if config.sandbox.linux.unshare_net {
            warnings.push(ValidationWarning::new(
                "sandbox_network_override",
                "sandbox.linux.unshare_net",
                "[sandbox].allow_network = true, but [sandbox.linux].unshare_net = true keeps network isolated on Linux",
            ));
        }
        if config.sandbox.macos.deny_network_outbound {
            warnings.push(ValidationWarning::new(
                "sandbox_network_override",
                "sandbox.macos.deny_network_outbound",
                "[sandbox].allow_network = true, but [sandbox.macos].deny_network_outbound = true keeps outbound network denied on macOS",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::PolicyLoader;

    const REFERENCE_TOML: &str = include_str!("../../../examples/agentwall.toml");

    fn minimal_valid_toml() -> &'static str {
        r#"
version = 1

[defaults]
mcp_action = "ask"
shell_action = "ask"
headless_ask_fallback = "deny"
on_policy_error = "deny"
"#
    }

    #[test]
    fn reference_example_toml_parses_and_validates_with_zero_warnings() {
        let (config, report) =
            PolicyLoader::load_and_validate_str(REFERENCE_TOML).expect("reference config valid");
        assert_eq!(config.version, 1);
        assert_eq!(report.version, 1);
        assert_eq!(report.mcp_rule_count, 10);
        assert_eq!(report.shell_rule_count, 12);
        assert_eq!(report.custom_redaction_rule_count, 1);
        assert_eq!(report.total_rule_count(), 23);
        assert!(
            report.is_clean(),
            "expected zero warnings on examples/agentwall.toml, got: {:?}",
            report.warnings
        );
    }

    #[test]
    fn redaction_and_injection_guard_serialize_with_exact_toml_keys() {
        let config = PolicyLoader::from_str(REFERENCE_TOML).expect("parse reference config");
        let redaction_json =
            serde_json::to_value(&config.redaction).expect("serialize redaction config");
        let obj = redaction_json.as_object().expect("redaction JSON object");
        for key in [
            "enabled",
            "direction",
            "token_format",
            "hash_salt_env",
            "max_scan_bytes",
            "max_regex_size_bytes",
            "detectors",
            "entropy",
            "allowlist",
            "custom_rules",
        ] {
            assert!(obj.contains_key(key), "missing redaction key '{key}'");
        }
        assert_eq!(obj["direction"], "both");
        assert_eq!(obj["token_format"], CANONICAL_TOKEN_FORMAT);

        let ig_json = serde_json::to_value(&config.injection_guard)
            .expect("serialize injection_guard config");
        let ig_obj = ig_json.as_object().expect("injection_guard JSON object");
        for key in [
            "enabled",
            "mode",
            "tool_poisoning_action",
            "response_injection_action",
            "strip_invisible_unicode",
            "sanitize_flagged_responses",
            "sensitivity",
            "custom_patterns",
        ] {
            assert!(
                ig_obj.contains_key(key),
                "missing injection_guard key '{key}'"
            );
        }
        assert_eq!(ig_obj["mode"], "heuristic");
        assert_eq!(ig_obj["sensitivity"], "balanced");
        assert_eq!(ig_obj["tool_poisoning_action"], "deny");
        assert_eq!(ig_obj["response_injection_action"], "ask");
    }

    #[test]
    fn rejects_unknown_top_level_and_nested_keys() {
        let top_level = format!("{}\nunknown_top = true\n", minimal_valid_toml());
        assert!(matches!(
            PolicyLoader::from_str(&top_level),
            Err(PolicyError::TomlParse(_))
        ));

        let nested = format!(
            "{}\n[mcp.http]\nbind_address = \"127.0.0.1:8787\"\ntypo_flag = true\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::from_str(&nested),
            Err(PolicyError::TomlParse(_))
        ));

        let nested_rule = format!(
            "{}\n[[mcp.rules]]\nid = \"r1\"\naction = \"deny\"\ntools = [\"foo\"]\nextra = 1\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::from_str(&nested_rule),
            Err(PolicyError::TomlParse(_))
        ));

        let nested_sandbox = format!(
            "{}\n[sandbox.linux]\nbogus_opt = false\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::from_str(&nested_sandbox),
            Err(PolicyError::TomlParse(_))
        ));
    }

    #[test]
    fn rejects_missing_required_defaults() {
        assert!(matches!(
            PolicyLoader::from_str("version = 1\n"),
            Err(PolicyError::TomlParse(_))
        ));
        assert!(matches!(
            PolicyLoader::from_str("version = 1\n[defaults]\nmcp_action = \"ask\"\n"),
            Err(PolicyError::TomlParse(_))
        ));
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let mut cfg = PolicyLoader::from_str(minimal_valid_toml()).expect("parse");
        cfg.version = 2;
        assert!(matches!(
            validate_config(&cfg),
            Err(PolicyError::UnsupportedVersion {
                found: 2,
                expected: 1
            })
        ));

        cfg.version = 0;
        assert!(matches!(
            validate_config(&cfg),
            Err(PolicyError::UnsupportedVersion {
                found: 0,
                expected: 1
            })
        ));
    }

    #[test]
    fn rejects_v1_fail_closed_and_token_format_invariants() {
        for bad in [Decision::Allow, Decision::Redact, Decision::Ask] {
            let mut cfg = PolicyLoader::from_str(minimal_valid_toml()).expect("parse");
            cfg.defaults.headless_ask_fallback = bad;
            assert!(matches!(
                validate_config(&cfg),
                Err(PolicyError::InvariantViolation { ref field, .. })
                if field == "defaults.headless_ask_fallback"
            ));

            let mut cfg = PolicyLoader::from_str(minimal_valid_toml()).expect("parse");
            cfg.defaults.on_policy_error = bad;
            assert!(matches!(
                validate_config(&cfg),
                Err(PolicyError::InvariantViolation { ref field, .. })
                if field == "defaults.on_policy_error"
            ));
        }

        let mut cfg = PolicyLoader::from_str(minimal_valid_toml()).expect("parse");
        cfg.redaction.token_format = "[MASKED:{kind}]".to_owned();
        assert!(matches!(
            validate_config(&cfg),
            Err(PolicyError::InvariantViolation { ref field, .. })
            if field == "redaction.token_format"
        ));
    }

    #[test]
    fn rejects_duplicate_rule_ids_across_all_rule_tables() {
        let dup_mcp_shell = format!(
            r#"{}
[[mcp.rules]]
id = "shared-id"
action = "deny"
tools = ["bad"]

[[shell.rules]]
id = "shared-id"
action = "deny"
executables = ["rm"]
"#,
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&dup_mcp_shell),
            Err(PolicyError::DuplicateRuleId { ref rule_id }) if rule_id == "shared-id"
        ));

        let dup_shell_custom = format!(
            r#"{}
[[shell.rules]]
id = "dup-custom"
action = "deny"
pipe_to_shell = true

[[redaction.custom_rules]]
id = "dup-custom"
kind = "ACME_KEY"
regex = "acme_[0-9]+"
"#,
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&dup_shell_custom),
            Err(PolicyError::DuplicateRuleId { ref rule_id }) if rule_id == "dup-custom"
        ));
    }

    #[test]
    fn rejects_invalid_custom_redaction_kind() {
        for bad_kind in [
            "",
            "A",
            "lowercase",
            "1STARTS_WITH_DIGIT",
            "HAS-HYPHEN",
            "HAS SPACE",
            &"A".repeat(50),
        ] {
            let toml_str = format!(
                r#"{}
[[redaction.custom_rules]]
id = "custom-1"
kind = "{bad_kind}"
regex = "tok_[0-9]+"
"#,
                minimal_valid_toml()
            );
            assert!(
                matches!(
                    PolicyLoader::load_and_validate_str(&toml_str),
                    Err(PolicyError::InvalidCustomKind { .. })
                ),
                "expected InvalidCustomKind for '{bad_kind}'"
            );
        }

        // Valid boundaries: length 2 and length 49.
        for good_kind in ["AB", "ACME_INTERNAL_TOKEN_2", &"A".repeat(49)] {
            let toml_str = format!(
                r#"{}
[[redaction.custom_rules]]
id = "custom-ok"
kind = "{good_kind}"
regex = "tok_[0-9]+"
"#,
                minimal_valid_toml()
            );
            assert!(
                PolicyLoader::load_and_validate_str(&toml_str).is_ok(),
                "expected valid kind for '{good_kind}'"
            );
        }
    }

    #[test]
    fn rejects_empty_rule_selectors_and_empty_selector_values() {
        let empty_mcp = format!(
            "{}\n[[mcp.rules]]\nid = \"empty-mcp\"\naction = \"deny\"\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&empty_mcp),
            Err(PolicyError::EmptyRuleSelector { ref rule_id, .. }) if rule_id == "empty-mcp"
        ));

        let empty_shell = format!(
            "{}\n[[shell.rules]]\nid = \"empty-shell\"\naction = \"deny\"\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&empty_shell),
            Err(PolicyError::EmptyRuleSelector { ref rule_id, .. }) if rule_id == "empty-shell"
        ));

        let empty_elem = format!(
            "{}\n[[mcp.rules]]\nid = \"blank-tool\"\naction = \"deny\"\ntools = [\"\"]\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&empty_elem),
            Err(PolicyError::EmptySelectorValue { ref rule_id, .. }) if rule_id == "blank-tool"
        ));
    }

    #[test]
    fn rejects_malformed_regex_and_backreferences() {
        let malformed = format!(
            "{}\n[[shell.rules]]\nid = \"bad-rx\"\naction = \"deny\"\ncommand_regexes = [\"(unclosed\"]\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&malformed),
            Err(PolicyError::InvalidRegex { ref rule_id, .. }) if rule_id == "bad-rx"
        ));

        // Lookahead is rejected by Rust's linear-time regex crate.
        let lookahead = format!(
            "{}\n[[mcp.rules]]\nid = \"la-rx\"\naction = \"deny\"\narg_regexes = [\"(?=secret)foo\"]\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&lookahead),
            Err(PolicyError::InvalidRegex { ref rule_id, .. }) if rule_id == "la-rx"
        ));
    }

    #[test]
    fn rejects_oversized_regex() {
        let huge_pattern = format!(
            r#"{}
[redaction]
max_regex_size_bytes = 2048

[[mcp.rules]]
id = "huge-rx"
action = "deny"
arg_regexes = ['[a-zA-Z0-9]{{200}}']
"#,
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&huge_pattern),
            Err(PolicyError::RegexTooLarge { ref rule_id, .. }) if rule_id == "huge-rx"
        ));
    }

    #[test]
    fn rejects_malformed_glob() {
        let bad_glob = format!(
            "{}\n[[mcp.rules]]\nid = \"bad-glob\"\naction = \"deny\"\narg_path_globs = [\"[unclosed\"]\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&bad_glob),
            Err(PolicyError::InvalidGlob { ref rule_id, .. }) if rule_id == "bad-glob"
        ));
    }

    #[test]
    fn rejects_invalid_entropy_scan_and_frame_bounds() {
        for bad_t in [0.0, -1.0, 8.01, f64::NAN, f64::INFINITY] {
            let mut cfg = PolicyLoader::from_str(minimal_valid_toml()).expect("parse");
            cfg.redaction.entropy.base64_threshold = bad_t;
            assert!(matches!(
                validate_config(&cfg),
                Err(PolicyError::InvalidBound { ref field, .. })
                if field == "redaction.entropy.base64_threshold"
            ));
        }

        let mut cfg = PolicyLoader::from_str(minimal_valid_toml()).expect("parse");
        cfg.redaction.max_scan_bytes = 1023;
        assert!(matches!(
            validate_config(&cfg),
            Err(PolicyError::InvalidBound { ref field, .. })
            if field == "redaction.max_scan_bytes"
        ));

        let mut cfg = PolicyLoader::from_str(minimal_valid_toml()).expect("parse");
        cfg.mcp.max_frame_bytes = 512;
        assert!(matches!(
            validate_config(&cfg),
            Err(PolicyError::InvalidBound { ref field, .. })
            if field == "mcp.max_frame_bytes"
        ));

        let mut cfg = PolicyLoader::from_str(minimal_valid_toml()).expect("parse");
        cfg.redaction.entropy.min_length = 64;
        cfg.redaction.entropy.max_length = 32;
        assert!(matches!(
            validate_config(&cfg),
            Err(PolicyError::InvalidBound { ref field, .. })
            if field == "redaction.entropy.max_length"
        ));
    }

    #[test]
    fn rejects_sandbox_network_isolation_conflicts() {
        let linux_conflict = format!(
            "{}\n[sandbox]\nallow_network = false\n[sandbox.linux]\nunshare_net = false\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&linux_conflict),
            Err(PolicyError::SandboxNetworkConflict { ref field, .. })
            if field == "sandbox.linux.unshare_net"
        ));

        let macos_conflict = format!(
            "{}\n[sandbox]\nallow_network = false\n[sandbox.macos]\ndeny_network_outbound = false\n",
            minimal_valid_toml()
        );
        assert!(matches!(
            PolicyLoader::load_and_validate_str(&macos_conflict),
            Err(PolicyError::SandboxNetworkConflict { ref field, .. })
            if field == "sandbox.macos.deny_network_outbound"
        ));
    }

    #[test]
    fn collects_non_fatal_posture_warnings() {
        let permissive = r#"
version = 1

[defaults]
mcp_action = "allow"
shell_action = "allow"

[redaction]
enabled = false

[[mcp.rules]]
id = "allow-everything"
action = "allow"
tools = ["*"]
"#;
        let (_cfg, report) =
            PolicyLoader::load_and_validate_str(permissive).expect("valid with warnings");
        let codes: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        assert!(codes.contains(&"permissive_default"));
        assert!(codes.contains(&"redaction_disabled"));
        assert!(codes.contains(&"broad_allow_rule"));
    }

    #[test]
    fn loads_reference_toml_from_disk() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/agentwall.toml");
        let (cfg, report) = PolicyLoader::load_and_validate_path(&path).expect("load from disk");
        assert_eq!(cfg.version, 1);
        assert!(report.is_clean());
    }

    #[test]
    fn rejects_missing_file_with_io_error() {
        let path = std::path::Path::new("nonexistent-agentwall-policy-file.toml");
        assert!(matches!(
            PolicyLoader::from_path(path),
            Err(PolicyError::Io { .. })
        ));
    }
}
