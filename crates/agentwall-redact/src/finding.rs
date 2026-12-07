//! Finding metadata, byte spans, and canonical secret/PII detector kinds.

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Severity classification shared with `agentwall-core`.
pub use agentwall_core::AuditSeverity as Severity;

/// Half-open UTF-8 byte offset range `[start, end)` within a scanned input string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Span {
    /// Inclusive start byte offset (always on a valid UTF-8 character boundary).
    pub start: usize,
    /// Exclusive end byte offset (always on a valid UTF-8 character boundary, `>= start`).
    pub end: usize,
}

impl Span {
    /// Creates a new half-open byte span `[start, end)`.
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Returns the byte length of this span (`0` if `end <= start`).
    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` when the span covers zero bytes.
    pub const fn is_empty(self) -> bool {
        self.end <= self.start
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// Canonical detector classification for secrets and PII.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// AWS IAM access key ID (`AKIA...` / `ASIA...`).
    AwsAccessKey,
    /// Context-qualified AWS secret access key (40-character base64-like string).
    AwsSecretKey,
    /// GitHub personal access, OAuth, app, or fine-grained token.
    GitHubToken,
    /// `OpenAI` API key (`sk-...`, `sk-proj-...`, `sk-svcacct-...`, `sk-admin-...`).
    OpenAiKey,
    /// Anthropic API key (`sk-ant-...`).
    AnthropicKey,
    /// Google Cloud Platform API key (`AIza...`).
    GcpApiKey,
    /// Slack bot, user, app, refresh, or workspace token (`xox[abprs]-...`).
    SlackToken,
    /// Stripe live secret or restricted API key (`sk_live_...`, `rk_live_...`).
    StripeKey,
    /// JSON Web Token with decoded JSON object header containing `"alg"` and JSON object payload.
    Jwt,
    /// PEM-encoded private key block (`-----BEGIN ... PRIVATE KEY-----`).
    PrivateKeyPem,
    /// Generic HTTP `Bearer` authorization token.
    BearerToken,
    /// Database connection URI credential segment (`user:password`).
    DatabaseUrl,
    /// Luhn-validated payment card primary account number (PAN).
    CreditCardPan,
    /// Structurally valid US Social Security Number (`AAA-GG-SSSS`, opt-in).
    SsnUs,
    /// Context-aware high-entropy secret string.
    HighEntropySecret,
    /// User-defined rule kind from `[[redaction.custom_rules]].kind`.
    ///
    /// Emits `CUSTOM_<KIND>` in canonical redaction tokens (e.g., `CUSTOM_ACME_INTERNAL_TOKEN`).
    Custom(String),
}

impl SecretKind {
    /// Returns the canonical uppercase `<KIND>` identifier embedded inside
    /// `[REDACTED:<KIND>:<8-hex-sha256>]` tokens (`ADR-0001`, `INV-04`).
    pub fn as_token_kind(&self) -> Cow<'_, str> {
        match self {
            Self::AwsAccessKey => Cow::Borrowed("AWS_ACCESS_KEY"),
            Self::AwsSecretKey => Cow::Borrowed("AWS_SECRET_KEY"),
            Self::GitHubToken => Cow::Borrowed("GITHUB_TOKEN"),
            Self::OpenAiKey => Cow::Borrowed("OPENAI_KEY"),
            Self::AnthropicKey => Cow::Borrowed("ANTHROPIC_KEY"),
            Self::GcpApiKey => Cow::Borrowed("GCP_API_KEY"),
            Self::SlackToken => Cow::Borrowed("SLACK_TOKEN"),
            Self::StripeKey => Cow::Borrowed("STRIPE_KEY"),
            Self::Jwt => Cow::Borrowed("JWT"),
            Self::PrivateKeyPem => Cow::Borrowed("PRIVATE_KEY"),
            Self::BearerToken => Cow::Borrowed("BEARER_TOKEN"),
            Self::DatabaseUrl => Cow::Borrowed("DATABASE_URL"),
            Self::CreditCardPan => Cow::Borrowed("CREDIT_CARD"),
            Self::SsnUs => Cow::Borrowed("SSN_US"),
            Self::HighEntropySecret => Cow::Borrowed("HIGH_ENTROPY_SECRET"),
            Self::Custom(kind) => Cow::Owned(format!("CUSTOM_{kind}")),
        }
    }

    /// Validates a custom rule `kind` against `^[A-Z][A-Z0-9_]{1,48}$`.
    pub fn is_valid_custom_kind(kind: &str) -> bool {
        let bytes = kind.as_bytes();
        if !(2..=49).contains(&bytes.len()) {
            return false;
        }
        if !bytes[0].is_ascii_uppercase() {
            return false;
        }
        bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    }

    /// Returns the default severity associated with this secret category.
    pub const fn default_severity(&self) -> Severity {
        match self {
            Self::PrivateKeyPem
            | Self::AwsAccessKey
            | Self::AwsSecretKey
            | Self::DatabaseUrl
            | Self::StripeKey
            | Self::AnthropicKey
            | Self::OpenAiKey
            | Self::GitHubToken
            | Self::GcpApiKey => Severity::Critical,
            Self::SlackToken
            | Self::Jwt
            | Self::BearerToken
            | Self::CreditCardPan
            | Self::SsnUs
            | Self::Custom(_) => Severity::High,
            Self::HighEntropySecret => Severity::Medium,
        }
    }

    /// Returns the deterministic overlap-resolution priority (lower wins on tie).
    pub(crate) const fn priority(&self) -> u8 {
        match self {
            Self::PrivateKeyPem => 0,
            Self::DatabaseUrl => 1,
            Self::AnthropicKey => 2,
            Self::OpenAiKey => 3,
            Self::StripeKey => 4,
            Self::GitHubToken => 5,
            Self::AwsAccessKey => 6,
            Self::GcpApiKey => 7,
            Self::SlackToken => 8,
            Self::Jwt => 9,
            Self::BearerToken => 10,
            Self::Custom(_) => 11,
            Self::AwsSecretKey => 12,
            Self::CreditCardPan => 13,
            Self::SsnUs => 14,
            Self::HighEntropySecret => 15,
        }
    }
}

impl fmt::Display for SecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_token_kind())
    }
}

/// Metadata describing a single redacted secret or PII span.
///
/// Raw secret plaintext is intentionally omitted so findings can be safely
/// serialized to JSON reports and audit records (`INV-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Canonical secret or PII category.
    pub kind: SecretKind,
    /// Stable detector identifier (e.g., `"builtin.aws_access_key"` or a custom rule `id`).
    pub rule_id: String,
    /// Finding severity.
    pub severity: Severity,
    /// Original byte offset span `[start, end)` that was replaced.
    pub span: Span,
    /// Canonical replacement token emitted in place of the matched bytes.
    pub replacement: String,
    /// Optional RFC 6901 JSON Pointer to the string leaf (populated by `redact_json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_path: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_kind_validation_matches_schema_contract() {
        assert!(SecretKind::is_valid_custom_kind("AB"));
        assert!(SecretKind::is_valid_custom_kind("ACME_INTERNAL_TOKEN"));
        assert!(SecretKind::is_valid_custom_kind("K_1234567890"));
        assert!(SecretKind::is_valid_custom_kind(&format!(
            "A{}",
            "B".repeat(48)
        )));

        assert!(!SecretKind::is_valid_custom_kind(""));
        assert!(!SecretKind::is_valid_custom_kind("A"));
        assert!(!SecretKind::is_valid_custom_kind("1ABC"));
        assert!(!SecretKind::is_valid_custom_kind("_ABC"));
        assert!(!SecretKind::is_valid_custom_kind("acme_token"));
        assert!(!SecretKind::is_valid_custom_kind("ACME-TOKEN"));
        assert!(!SecretKind::is_valid_custom_kind(&format!(
            "A{}",
            "B".repeat(49)
        )));
    }

    #[test]
    fn token_kinds_match_canonical_names() {
        assert_eq!(SecretKind::AwsAccessKey.as_token_kind(), "AWS_ACCESS_KEY");
        assert_eq!(SecretKind::PrivateKeyPem.as_token_kind(), "PRIVATE_KEY");
        assert_eq!(SecretKind::CreditCardPan.as_token_kind(), "CREDIT_CARD");
        assert_eq!(
            SecretKind::Custom("ACME_INTERNAL_TOKEN".into()).as_token_kind(),
            "CUSTOM_ACME_INTERNAL_TOKEN"
        );
    }

    #[test]
    fn span_overlap_semantics() {
        let a = Span::new(2, 6);
        assert_eq!(a.len(), 4);
        assert!(!a.is_empty());
        assert!(a.overlaps(Span::new(5, 8)));
        assert!(a.overlaps(Span::new(0, 3)));
        assert!(!a.overlaps(Span::new(6, 10)));
        assert!(!a.overlaps(Span::new(0, 2)));
        assert!(Span::new(4, 4).is_empty());
    }
}
