#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Zero-ReDoS secret and PII scanner/redactor (`aho-corasick` + finite-automata
//! `regex` + Luhn + context-aware Shannon entropy) for `agentwall` (`ADR-0001`).
//!
//! All matching executes in guaranteed worst-case linear time $O(m \cdot n)$ without
//! backtracking (`INV-03`). Every detected secret is replaced deterministically with
//! the canonical, strictly idempotent token `[REDACTED:<KIND>:<8-hex-sha256>]` (`INV-04`).
//! Inputs exceeding `max_scan_bytes` fail closed with [`RedactError::InputTooLarge`].

pub mod entropy;
pub mod error;
pub mod finding;
pub mod luhn;
pub mod patterns;
pub mod redactor;
pub mod token;

pub use error::RedactError;
pub use finding::{Finding, SecretKind, Severity, Span};
pub use redactor::{
    AllowlistConfig, CustomRedactionRule, DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_REGEX_SIZE_BYTES,
    DEFAULT_MAX_SCAN_BYTES, DetectorsConfig, EntropyConfig, RedactionResult, Redactor,
    RedactorConfig,
};
pub use token::{
    CANONICAL_TOKEN_FORMAT, RedactionToken, format_redaction_token, is_redaction_token,
};
