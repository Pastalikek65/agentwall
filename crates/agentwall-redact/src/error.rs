//! Structured error types for `agentwall-redact`.
//!
//! Error messages intentionally omit matched raw secret bytes to uphold `INV-08`.

use thiserror::Error;

/// Errors returned during scanner compilation, configuration validation, or
/// fail-closed payload scanning.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RedactError {
    /// An input segment exceeded the configured `max_scan_bytes` ceiling.
    ///
    /// Callers MUST fail closed (`DENY` per `INV-01` / `INV-03`) and MUST NOT
    /// silently truncate and forward unscanned tail bytes.
    #[error("input length {actual_bytes} bytes exceeds max_scan_bytes limit of {max_bytes} bytes")]
    InputTooLarge {
        /// Actual byte length of the rejected input segment.
        actual_bytes: usize,
        /// Configured upper bound in bytes.
        max_bytes: usize,
    },

    /// JSON traversal exceeded the configured nesting depth bound.
    #[error("JSON nesting depth exceeds maximum allowed depth of {max_depth}")]
    JsonDepthExceeded {
        /// Maximum permitted container nesting depth.
        max_depth: usize,
    },

    /// A regular expression failed finite-automata compilation or exceeded size limits.
    ///
    /// Lookaround assertions (`(?=...)`, `(?<=...)`) and backreferences (`\1`) are
    /// intentionally unsupported to guarantee zero-ReDoS linear-time scanning (`INV-03`).
    #[error(
        "invalid linear-time regex in {context}: {reason} \
         (only finite-automata regex syntax without lookaround or backreferences is permitted)"
    )]
    InvalidRegex {
        /// Rule or configuration field where the regex was defined.
        context: String,
        /// Underlying `regex` crate diagnostic.
        reason: String,
    },

    /// A custom redaction rule `kind` violated the canonical `^[A-Z][A-Z0-9_]{1,48}$` grammar.
    #[error(
        "invalid custom rule kind '{kind}' in rule '{rule_id}': \
         must match ^[A-Z][A-Z0-9_]{{1,48}}$"
    )]
    InvalidCustomKind {
        /// Identifier of the offending custom rule.
        rule_id: String,
        /// Rejected `kind` value.
        kind: String,
    },

    /// The `aho-corasick` multi-literal prefilter automaton failed to build.
    #[error("failed to compile prefilter automaton: {0}")]
    PrefilterBuild(String),

    /// A semantic configuration invariant was violated.
    #[error("invalid redaction configuration: {0}")]
    InvalidConfig(String),
}
