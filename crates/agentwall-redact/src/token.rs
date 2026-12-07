//! Canonical redaction token formatting, parsing, and linear-time recognition (`INV-04`).
//!
//! Every redacted secret is replaced with:
//!
//! ```text
//! [REDACTED:<KIND>:<8-hex-sha256>]
//! ```
//!
//! where `<8-hex-sha256>` is the lowercase first 8 hex characters (32 bits) of
//! `SHA-256(raw_match)`—or `SHA-256(salt || "\0" || raw_match)` when a salt is supplied.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::finding::{SecretKind, Span};

/// Required schema v1 `[redaction].token_format` template (`INV-04`).
pub const CANONICAL_TOKEN_FORMAT: &str = "[REDACTED:{kind}:{sha256_8}]";

/// Fixed literal prefix shared by all canonical redaction tokens.
pub(crate) const TOKEN_PREFIX: &str = "[REDACTED:";

/// Parsed representation of a canonical `[REDACTED:<KIND>:<8-hex-sha256>]` token.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RedactionToken {
    /// Uppercase detector kind identifier (e.g., `"AWS_ACCESS_KEY"`, `"CUSTOM_ACME_TOKEN"`).
    pub kind: String,
    /// First 8 lowercase hexadecimal characters of the SHA-256 correlation digest.
    pub digest_prefix: String,
}

impl RedactionToken {
    /// Parses a complete canonical redaction token string, returning `None` if malformed.
    pub fn parse(input: &str) -> Option<Self> {
        let rest = input.strip_prefix(TOKEN_PREFIX)?.strip_suffix(']')?;
        let (kind, digest) = rest.rsplit_once(':')?;
        if kind.is_empty() || !kind.bytes().all(is_token_kind_byte) {
            return None;
        }
        if digest.len() != 8 || !digest.bytes().all(is_lower_hex_byte) {
            return None;
        }
        Some(Self {
            kind: kind.to_owned(),
            digest_prefix: digest.to_owned(),
        })
    }

    /// Formats this token back into its canonical `[REDACTED:<KIND>:<8-hex-sha256>]` form.
    pub fn as_formatted(&self) -> String {
        format!("[REDACTED:{}:{}]", self.kind, self.digest_prefix)
    }
}

impl fmt::Display for RedactionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED:{}:{}]", self.kind, self.digest_prefix)
    }
}

/// Formats a canonical deterministic replacement token `[REDACTED:<KIND>:<8-hex-sha256>]`.
///
/// When `salt` is `Some(s)`, computes `SHA-256(s || "\0" || raw_match)` to deter offline
/// dictionary probing of low-entropy PII (such as credit card PANs) in audit logs.
pub fn format_redaction_token(kind: &SecretKind, raw_match: &[u8], salt: Option<&[u8]>) -> String {
    let mut hasher = Sha256::new();
    if let Some(salt_bytes) = salt {
        hasher.update(salt_bytes);
        hasher.update(b"\0");
    }
    hasher.update(raw_match);
    let digest = hasher.finalize();
    let prefix = hex::encode(&digest[..4]);
    format!("[REDACTED:{}:{prefix}]", kind.as_token_kind())
}

/// Returns `true` if `candidate` is an exact canonical redaction token
/// matching `\[REDACTED:[A-Z0-9_]+:[0-9a-f]{8}\]`.
pub fn is_redaction_token(candidate: &str) -> bool {
    RedactionToken::parse(candidate).is_some()
}

/// Finds all non-overlapping canonical redaction tokens in `input` in strictly linear
/// worst-case $O(n)$ time (even on adversarial `"[REDACTED:".repeat(N)` inputs).
pub(crate) fn find_redaction_token_spans(input: &str) -> Vec<Span> {
    let bytes = input.as_bytes();
    let prefix = TOKEN_PREFIX.as_bytes();
    let mut spans = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel) = input[cursor..].find(TOKEN_PREFIX) {
        let start = cursor + rel;
        let kind_start = start + prefix.len();
        let mut i = kind_start;

        while i < bytes.len() && is_token_kind_byte(bytes[i]) {
            i += 1;
        }

        let kind_len = i - kind_start;
        // Expect `:` + 8 lowercase hex digits + `]`.
        if kind_len > 0 && i + 10 <= bytes.len() && bytes[i] == b':' && bytes[i + 9] == b']' {
            let digest = &bytes[i + 1..i + 9];
            if digest.iter().copied().all(is_lower_hex_byte) {
                let end = i + 10;
                spans.push(Span::new(start, end));
                cursor = end;
                continue;
            }
        }

        // Advance cursor to `i` (never re-scanning validated kind bytes, while still
        // catching an adjacent `[REDACTED:` starting right at `i`).
        cursor = i.max(kind_start);
    }

    spans
}

/// Returns `true` if `span` overlaps any sorted, non-overlapping span in `masked`.
pub(crate) fn overlaps_any(span: Span, masked: &[Span]) -> bool {
    if masked.is_empty() {
        return false;
    }
    // First masked span whose `end > span.start`.
    let idx = masked.partition_point(|m| m.end <= span.start);
    idx < masked.len() && masked[idx].start < span.end
}

#[inline]
const fn is_token_kind_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

#[inline]
const fn is_lower_hex_byte(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsalted_and_salted_tokens_are_deterministic_and_distinct() {
        let raw = b"synthetic-secret-value";
        let unsalted = format_redaction_token(&SecretKind::AwsAccessKey, raw, None);
        let unsalted_again = format_redaction_token(&SecretKind::AwsAccessKey, raw, None);
        assert_eq!(unsalted, unsalted_again);
        assert!(is_redaction_token(&unsalted));
        assert!(unsalted.starts_with("[REDACTED:AWS_ACCESS_KEY:"));
        assert!(unsalted.ends_with(']'));

        // Verify exact unsalted SHA-256 prefix independently.
        let digest = hex::encode(Sha256::digest(raw));
        assert_eq!(
            unsalted,
            format!("[REDACTED:AWS_ACCESS_KEY:{}]", &digest[..8])
        );

        let salted = format_redaction_token(&SecretKind::AwsAccessKey, raw, Some(b"my-salt"));
        assert!(is_redaction_token(&salted));
        assert_ne!(unsalted, salted);

        // Verify exact domain-separated SHA-256(salt || "\0" || raw).
        let mut h = Sha256::new();
        h.update(b"my-salt\0");
        h.update(raw);
        let salted_digest = hex::encode(h.finalize());
        assert_eq!(
            salted,
            format!("[REDACTED:AWS_ACCESS_KEY:{}]", &salted_digest[..8])
        );
    }

    #[test]
    fn custom_kind_formats_with_custom_prefix() {
        let tok = format_redaction_token(
            &SecretKind::Custom("ACME_INTERNAL_TOKEN".into()),
            b"val",
            None,
        );
        assert!(tok.starts_with("[REDACTED:CUSTOM_ACME_INTERNAL_TOKEN:"));
        assert!(is_redaction_token(&tok));
    }

    #[test]
    fn rejects_malformed_redaction_tokens() {
        assert!(!is_redaction_token(""));
        assert!(!is_redaction_token("[REDACTED::01234567]"));
        assert!(!is_redaction_token("[REDACTED:lowercase:01234567]"));
        assert!(!is_redaction_token("[REDACTED:JWT:0123456]"));
        assert!(!is_redaction_token("[REDACTED:JWT:012345678]"));
        assert!(!is_redaction_token("[REDACTED:JWT:0123456G]"));
        assert!(!is_redaction_token("[REDACTED:JWT:ABCDEF01]"));
        assert!(!is_redaction_token("x[REDACTED:JWT:01234567]"));
        assert!(!is_redaction_token("[REDACTED:JWT:01234567]x"));
        assert!(is_redaction_token("[REDACTED:JWT:01234567]"));
    }

    #[test]
    fn find_spans_handles_adjacent_and_adversarial_prefixes() {
        let s =
            "[REDACTED:[REDACTED:JWT:abcdef01][REDACTED:BAD:ZZ][REDACTED:AWS_ACCESS_KEY:00112233]";
        let spans = find_redaction_token_spans(s);
        assert_eq!(spans.len(), 2);
        assert_eq!(&s[spans[0].start..spans[0].end], "[REDACTED:JWT:abcdef01]");
        assert_eq!(
            &s[spans[1].start..spans[1].end],
            "[REDACTED:AWS_ACCESS_KEY:00112233]"
        );
    }
}
