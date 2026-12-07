use std::path::PathBuf;

use thiserror::Error;

/// Maximum accepted `agentwall.toml` file size (16 MiB) to prevent memory exhaustion on load.
pub const MAX_POLICY_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Errors produced when loading, validating, or compiling an `agentwall.toml` policy.
///
/// All configuration failures are fatal and fail closed (`INV-01`).
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Reading a policy file from disk failed.
    #[error("failed to read policy file '{}': {source}", path.display())]
    Io {
        /// Path that failed to load.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The policy file exceeded [`MAX_POLICY_FILE_BYTES`].
    #[error(
        "policy file '{}' exceeds maximum allowed size of {limit_bytes} bytes",
        path.display()
    )]
    FileTooLarge {
        /// Path of the oversized policy file.
        path: PathBuf,
        /// Configured upper byte bound.
        limit_bytes: u64,
    },

    /// Deserializing TOML failed (syntax error, type mismatch, missing required field,
    /// or unknown key rejected by `#[serde(deny_unknown_fields)]`).
    #[error("failed to parse policy TOML: {0}")]
    TomlParse(#[from] toml::de::Error),

    /// Schema `version` is not supported (only `version = 1` is accepted).
    #[error("unsupported policy schema version {found} (expected {expected})")]
    UnsupportedVersion {
        /// Schema version found in the configuration.
        found: u32,
        /// Supported schema version.
        expected: u32,
    },

    /// A mandatory v1 fail-closed or canonical-format invariant was violated.
    #[error("policy invariant violation at '{field}': {message}")]
    InvariantViolation {
        /// Dotted TOML path of the offending field.
        field: String,
        /// Human-readable description of the violated invariant.
        message: String,
    },

    /// A rule ID appeared more than once across `[[mcp.rules]]`, `[[shell.rules]]`,
    /// or `[[redaction.custom_rules]]`.
    #[error("duplicate rule id '{rule_id}' found across policy rule tables")]
    DuplicateRuleId {
        /// Duplicated rule identifier.
        rule_id: String,
    },

    /// A rule ID was empty or whitespace-only, or collided with a reserved internal ID.
    #[error("invalid rule id '{rule_id}' at '{field}': {reason}")]
    InvalidRuleId {
        /// Dotted TOML path of the rule.
        field: String,
        /// Invalid rule identifier.
        rule_id: String,
        /// Explanation of why the identifier is invalid.
        reason: String,
    },

    /// A rule declared no match selectors (all selector lists empty and flags false).
    #[error("rule '{rule_id}' at '{field}' must specify at least one non-empty match selector")]
    EmptyRuleSelector {
        /// Dotted TOML path of the rule.
        field: String,
        /// Identifier of the rule missing selectors.
        rule_id: String,
    },

    /// A selector list contained an empty or whitespace-only element.
    #[error("empty selector value in '{field}' for rule '{rule_id}'")]
    EmptySelectorValue {
        /// Dotted TOML path of the selector list.
        field: String,
        /// Identifier of the owning rule (or section name).
        rule_id: String,
    },

    /// A `[[redaction.custom_rules]].kind` value did not match `^[A-Z][A-Z0-9_]{1,48}$`.
    #[error(
        "invalid custom redaction rule kind '{kind}' in rule '{rule_id}': must match ^[A-Z][A-Z0-9_]{{1,48}}$"
    )]
    InvalidCustomKind {
        /// Identifier of the offending custom rule.
        rule_id: String,
        /// Offending `kind` string.
        kind: String,
    },

    /// A regex pattern failed linear-time finite-automata syntax compilation.
    #[error("invalid regex in '{field}' (rule '{rule_id}'): {reason}")]
    InvalidRegex {
        /// Dotted TOML path of the regex field.
        field: String,
        /// Identifier of the owning rule (or section name).
        rule_id: String,
        /// Offending regex pattern.
        pattern: String,
        /// Compiler diagnostic from the `regex` crate.
        reason: String,
    },

    /// A compiled regex NFA/DFA exceeded the configured `max_regex_size_bytes` cap.
    #[error(
        "regex in '{field}' (rule '{rule_id}') exceeds compiled size limit of {limit_bytes} bytes"
    )]
    RegexTooLarge {
        /// Dotted TOML path of the regex field.
        field: String,
        /// Identifier of the owning rule (or section name).
        rule_id: String,
        /// Offending regex pattern.
        pattern: String,
        /// Byte limit that was exceeded.
        limit_bytes: usize,
    },

    /// A glob pattern could not be parsed by `globset`.
    #[error("invalid glob pattern '{pattern}' in '{field}' (rule '{rule_id}'): {reason}")]
    InvalidGlob {
        /// Dotted TOML path of the glob field.
        field: String,
        /// Identifier of the owning rule (or section name).
        rule_id: String,
        /// Offending glob pattern.
        pattern: String,
        /// Compiler diagnostic from `globset`.
        reason: String,
    },

    /// A numeric threshold or byte/count bound was out of its permitted range.
    #[error("invalid bound for '{field}': {message}")]
    InvalidBound {
        /// Dotted TOML path of the offending numeric field.
        field: String,
        /// Explanation of the allowed range.
        message: String,
    },

    /// `[sandbox].allow_network = false` conflicted with an OS-specific network override.
    #[error("sandbox network isolation conflict at '{field}': {message}")]
    SandboxNetworkConflict {
        /// Dotted TOML path of the conflicting OS-specific flag.
        field: String,
        /// Explanation of the conflict.
        message: String,
    },
}
