#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Zero-ReDoS secret/PII scanner & redactor (`aho-corasick` + finite-automata
//! `regex` + Luhn + context-aware Shannon entropy) and linear-time tool-poisoning /
//! indirect prompt-injection heuristic analyzer for `agentwall` (`ADR-0001`).
//!
//! All matching executes in guaranteed worst-case linear time $O(m \cdot n)$ without
//! backtracking (`INV-03`). Every detected secret is replaced deterministically with
//! the canonical, strictly idempotent token `[REDACTED:<KIND>:<8-hex-sha256>]` (`INV-04`).
//! Inputs exceeding `max_scan_bytes` fail closed with [`RedactError::InputTooLarge`].
//!
//! **Heuristic Boundary:** [`InjectionAnalyzer`] is strictly defense-in-depth and is
//! **not** a complete semantic NLP oracle; hard security containment comes from
//! fail-closed policy enforcement, tool schema pinning, redaction, and OS sandboxing.

pub mod entropy;
pub mod error;
pub mod finding;
pub mod injection;
pub mod luhn;
pub mod patterns;
pub mod redactor;
pub mod token;
pub mod unicode_norm;

pub use error::RedactError;
pub use finding::{Finding, SecretKind, Severity, Span};
pub use injection::{
    InjectionAnalyzer, InjectionCategory, InjectionGuardConfig, InjectionGuardMode,
    InjectionReport, InjectionSensitivity, InjectionSignal, InjectionSurface,
    SANITIZED_INJECTION_MARKER,
};
pub use redactor::{
    AllowlistConfig, CustomRedactionRule, DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_REGEX_SIZE_BYTES,
    DEFAULT_MAX_SCAN_BYTES, DetectorsConfig, EntropyConfig, RedactionResult, Redactor,
    RedactorConfig,
};
pub use token::{
    CANONICAL_TOKEN_FORMAT, RedactionToken, format_redaction_token, is_redaction_token,
};
pub use unicode_norm::{
    InvisibleCharStats, NormalizedText, decode_unicode_tag, fold_confusable, is_bidi_control,
    is_invisible_control, is_unicode_tag, is_zero_width, normalize_for_scan,
    strip_invisible_unicode,
};
