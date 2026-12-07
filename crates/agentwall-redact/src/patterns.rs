//! Built-in linear-time secret/PII pattern catalog, `aho-corasick` prefilter index,
//! and deterministic post-validators (`ADR-0001`).
//!
//! Every regular expression in this module uses Rust's finite-automata `regex` crate
//! exclusively (zero backtracking, worst-case $O(m \cdot n)$ time, `INV-03`).

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexBuilder};

use crate::entropy::{
    count_char_classes, has_preceding_assignment_context, is_git_sha, is_sri_or_prefixed_hash,
    is_uuid, looks_like_path_or_url, shannon_entropy,
};
use crate::error::RedactError;
use crate::finding::{SecretKind, Severity, Span};
use crate::luhn;
use crate::token::overlaps_any;

/// Maximum byte length inspected for a single PEM private key block (16 KiB, per `ADR-0001`).
pub(crate) const MAX_PEM_BLOCK_BYTES: usize = 16 * 1024;

/// Maximum byte length of a JWT base64url header decoded during post-validation.
const MAX_JWT_HEADER_BYTES: usize = 4 * 1024;

/// Maximum byte length of a JWT base64url payload decoded during post-validation.
const MAX_JWT_PAYLOAD_BYTES: usize = 16 * 1024;

/// Minimum decoded base64 character count required inside a PEM private key body.
const MIN_PEM_BASE64_CHARS: usize = 16;

/// Prefilter tag identifying which detector family or context cue triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrefilterTag {
    AwsAccessKey,
    AwsSecretCue,
    GcpApiKey,
    GitHubToken,
    OpenAiKey,
    AnthropicKey,
    SlackToken,
    StripeKey,
    Jwt,
    PrivateKeyPem,
    DatabaseUrl,
    Bearer,
    SecretCue,
    RedactionToken,
    CustomRule(usize),
}

/// Bitmask of built-in prefilter hits observed in a single `AhoCorasick` pass.
#[derive(Debug, Default)]
pub(crate) struct PrefilterHits {
    pub aws_access_key: bool,
    pub gcp_api_key: bool,
    pub github_token: bool,
    pub openai_key: bool,
    pub anthropic_key: bool,
    pub slack_token: bool,
    pub stripe_key: bool,
    pub jwt: bool,
    pub private_key_pem: bool,
    pub database_url: bool,
    pub bearer: bool,
    pub has_redaction_token_prefix: bool,
    pub secret_cue_spans: Vec<Span>,
    pub aws_secret_cue_spans: Vec<Span>,
    pub custom_rule_hits: Vec<bool>,
}

/// Internal validated match candidate prior to overlap resolution and token formatting.
#[derive(Debug, Clone)]
pub(crate) struct Candidate {
    pub start: usize,
    pub end: usize,
    pub kind: SecretKind,
    pub rule_id: String,
    pub severity: Severity,
    pub priority: u8,
}

/// Compiled bounded finite-automata regexes for built-in detectors.
#[derive(Debug)]
pub(crate) struct BuiltinMatchers {
    pub aws_access_key: Regex,
    pub aws_secret_key: Regex,
    pub gcp_api_key: Regex,
    pub github_token: Regex,
    pub openai_key: Regex,
    pub anthropic_key: Regex,
    pub slack_token: Regex,
    pub stripe_key: Regex,
    pub jwt: Regex,
    pub pem_header: Regex,
    pub database_url: Regex,
    pub bearer_token: Regex,
    pub credit_card: Regex,
    pub ssn_us: Regex,
}

impl BuiltinMatchers {
    /// Compiles all built-in finite-automata matchers under the given NFA/DFA size bound.
    pub(crate) fn compile(max_regex_size_bytes: usize) -> Result<Self, RedactError> {
        let build =
            |name: &str, pattern: &str| compile_bounded_regex(name, pattern, max_regex_size_bytes);
        Ok(Self {
            aws_access_key: build("builtin.aws_access_key", r"(?:AKIA|ASIA)[0-9A-Z]{16}")?,
            aws_secret_key: build(
                "builtin.aws_secret_key",
                r"[A-Za-z0-9/+]{38}(?:[A-Za-z0-9/+]{2}|[A-Za-z0-9/+]=|==)",
            )?,
            gcp_api_key: build("builtin.gcp_api_key", r"AIza[0-9A-Za-z_-]{35}")?,
            github_token: build(
                "builtin.github_token",
                r"(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})",
            )?,
            openai_key: build(
                "builtin.openai_key",
                r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}",
            )?,
            anthropic_key: build(
                "builtin.anthropic_key",
                r"sk-ant-(?:api[0-9]{2}-|admin[0-9]{2}-)?[A-Za-z0-9_-]{20,}",
            )?,
            slack_token: build("builtin.slack_token", r"xox[abprs]-[0-9A-Za-z-]{10,}")?,
            stripe_key: build("builtin.stripe_key", r"(?:sk|rk)_live_[0-9A-Za-z]{24,}")?,
            jwt: build(
                "builtin.jwt",
                r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",
            )?,
            pem_header: build(
                "builtin.private_key_pem",
                r"-----BEGIN ([A-Z0-9 ]{0,40})PRIVATE KEY-----",
            )?,
            database_url: build(
                "builtin.database_url",
                r#"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://([^\s"'<>`@/]+)@([^\s"'<>`/]+)"#,
            )?,
            bearer_token: build(
                "builtin.bearer_token",
                r"(?i)\bbearer[ \t]+([A-Za-z0-9._~+/=-]{20,})",
            )?,
            credit_card: build(
                "builtin.credit_card_luhn",
                r"(?:[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{1,3}|[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{1,7}|[0-9]{4}-[0-9]{6}-[0-9]{4,5}|[0-9]{4} [0-9]{4} [0-9]{4} [0-9]{4} [0-9]{1,3}|[0-9]{4} [0-9]{4} [0-9]{4} [0-9]{1,7}|[0-9]{4} [0-9]{6} [0-9]{4,5}|[0-9]{13,19})",
            )?,
            ssn_us: build("builtin.ssn_us", r"[0-9]{3}-[0-9]{2}-[0-9]{4}")?,
        })
    }
}

/// Compiles a single finite-automata regex with explicit `size_limit` and `dfa_size_limit`.
pub(crate) fn compile_bounded_regex(
    context: &str,
    pattern: &str,
    max_regex_size_bytes: usize,
) -> Result<Regex, RedactError> {
    RegexBuilder::new(pattern)
        .size_limit(max_regex_size_bytes)
        .dfa_size_limit(max_regex_size_bytes)
        .build()
        .map_err(|err| RedactError::InvalidRegex {
            context: context.to_owned(),
            reason: err.to_string(),
        })
}

/// Single compiled ASCII-case-insensitive `AhoCorasick` automaton covering all built-in
/// prefixes, secret context cues, canonical token prefix, and custom rule prefilter literals.
#[derive(Debug)]
pub(crate) struct Prefilter {
    automaton: AhoCorasick,
    tags: Vec<PrefilterTag>,
    custom_rule_count: usize,
}

impl Prefilter {
    /// Builds the combined multi-literal prefilter automaton.
    pub(crate) fn build(custom_literals: &[(usize, &[String])]) -> Result<Self, RedactError> {
        let mut patterns: Vec<&str> = Vec::with_capacity(64);
        let mut tags: Vec<PrefilterTag> = Vec::with_capacity(64);

        let mut push = |lit: &'static str, tag: PrefilterTag| {
            patterns.push(lit);
            tags.push(tag);
        };

        // Structured token prefixes
        push("akia", PrefilterTag::AwsAccessKey);
        push("asia", PrefilterTag::AwsAccessKey);
        push("aiza", PrefilterTag::GcpApiKey);
        push("ghp_", PrefilterTag::GitHubToken);
        push("gho_", PrefilterTag::GitHubToken);
        push("ghu_", PrefilterTag::GitHubToken);
        push("ghs_", PrefilterTag::GitHubToken);
        push("ghr_", PrefilterTag::GitHubToken);
        push("github_pat_", PrefilterTag::GitHubToken);
        push("sk-ant-", PrefilterTag::AnthropicKey);
        push("sk-", PrefilterTag::OpenAiKey);
        push("xoxa-", PrefilterTag::SlackToken);
        push("xoxb-", PrefilterTag::SlackToken);
        push("xoxp-", PrefilterTag::SlackToken);
        push("xoxr-", PrefilterTag::SlackToken);
        push("xoxs-", PrefilterTag::SlackToken);
        push("sk_live_", PrefilterTag::StripeKey);
        push("rk_live_", PrefilterTag::StripeKey);
        push("eyj", PrefilterTag::Jwt);
        push("-----begin ", PrefilterTag::PrivateKeyPem);
        push("postgres://", PrefilterTag::DatabaseUrl);
        push("postgresql://", PrefilterTag::DatabaseUrl);
        push("mysql://", PrefilterTag::DatabaseUrl);
        push("mongodb://", PrefilterTag::DatabaseUrl);
        push("mongodb+srv://", PrefilterTag::DatabaseUrl);
        push("redis://", PrefilterTag::DatabaseUrl);
        push("rediss://", PrefilterTag::DatabaseUrl);
        push("amqp://", PrefilterTag::DatabaseUrl);
        push("amqps://", PrefilterTag::DatabaseUrl);

        // AWS-specific secret context cues (also count as general secret cues)
        push("aws_secret", PrefilterTag::AwsSecretCue);
        push("aws-secret", PrefilterTag::AwsSecretCue);
        push("secret_access_key", PrefilterTag::AwsSecretCue);
        push("secret-access-key", PrefilterTag::AwsSecretCue);
        push("secretaccesskey", PrefilterTag::AwsSecretCue);

        // General secret assignment cues
        push("secret", PrefilterTag::SecretCue);
        push("token", PrefilterTag::SecretCue);
        push("api_key", PrefilterTag::SecretCue);
        push("api-key", PrefilterTag::SecretCue);
        push("apikey", PrefilterTag::SecretCue);
        push("password", PrefilterTag::SecretCue);
        push("passwd", PrefilterTag::SecretCue);
        push("pwd", PrefilterTag::SecretCue);
        push("authorization", PrefilterTag::SecretCue);
        push("bearer", PrefilterTag::Bearer);
        push("private_key", PrefilterTag::SecretCue);
        push("private-key", PrefilterTag::SecretCue);
        push("access_key", PrefilterTag::SecretCue);
        push("access-key", PrefilterTag::SecretCue);
        push("client_secret", PrefilterTag::SecretCue);
        push("client-secret", PrefilterTag::SecretCue);
        push("credential", PrefilterTag::SecretCue);

        // Existing canonical token prefix (to keep zero-copy fast path on clean inputs)
        push("[redacted:", PrefilterTag::RedactionToken);

        // Custom rule prefilter literals
        let mut owned_custom: Vec<(String, PrefilterTag)> = Vec::new();
        for &(rule_idx, lits) in custom_literals {
            for lit in lits {
                if !lit.is_empty() {
                    owned_custom.push((lit.clone(), PrefilterTag::CustomRule(rule_idx)));
                }
            }
        }
        let mut all_patterns: Vec<&str> = patterns;
        for (lit, tag) in &owned_custom {
            all_patterns.push(lit.as_str());
            tags.push(*tag);
        }

        // Standard match semantics with `find_overlapping_iter` guarantees nested literals
        // (e.g., `sk-ant-` vs `sk-`, `aws_secret` vs `secret`, or custom literals overlapping
        // built-in ones) are ALL reported in a single linear pass.
        let automaton = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&all_patterns)
            .map_err(|err| RedactError::PrefilterBuild(err.to_string()))?;

        Ok(Self {
            automaton,
            tags,
            custom_rule_count: custom_literals.len(),
        })
    }

    /// Scans `input` in a single linear pass and records all prefilter hits and cue spans.
    pub(crate) fn scan(&self, input: &str, collect_cues: bool) -> PrefilterHits {
        let mut hits = PrefilterHits {
            custom_rule_hits: vec![false; self.custom_rule_count],
            ..PrefilterHits::default()
        };

        for m in self.automaton.find_overlapping_iter(input) {
            let tag = self.tags[m.pattern().as_usize()];
            match tag {
                PrefilterTag::AwsAccessKey => hits.aws_access_key = true,
                PrefilterTag::GcpApiKey => hits.gcp_api_key = true,
                PrefilterTag::GitHubToken => hits.github_token = true,
                PrefilterTag::OpenAiKey => hits.openai_key = true,
                PrefilterTag::AnthropicKey => hits.anthropic_key = true,
                PrefilterTag::SlackToken => hits.slack_token = true,
                PrefilterTag::StripeKey => hits.stripe_key = true,
                PrefilterTag::Jwt => hits.jwt = true,
                PrefilterTag::PrivateKeyPem => hits.private_key_pem = true,
                PrefilterTag::DatabaseUrl => hits.database_url = true,
                PrefilterTag::RedactionToken => hits.has_redaction_token_prefix = true,
                PrefilterTag::Bearer => {
                    hits.bearer = true;
                    if collect_cues {
                        hits.secret_cue_spans.push(Span::new(m.start(), m.end()));
                    }
                }
                PrefilterTag::AwsSecretCue => {
                    if collect_cues {
                        let span = Span::new(m.start(), m.end());
                        hits.aws_secret_cue_spans.push(span);
                        hits.secret_cue_spans.push(span);
                    }
                }
                PrefilterTag::SecretCue => {
                    if collect_cues {
                        hits.secret_cue_spans.push(Span::new(m.start(), m.end()));
                    }
                }
                PrefilterTag::CustomRule(idx) => {
                    if let Some(slot) = hits.custom_rule_hits.get_mut(idx) {
                        *slot = true;
                    }
                }
            }
        }

        hits
    }
}

/// Returns `true` if a JSON object key name looks like an explicit secret context cue.
pub(crate) fn key_is_secret_cue(key: &str) -> bool {
    const CUES: &[&str] = &[
        "secret",
        "token",
        "api_key",
        "api-key",
        "apikey",
        "password",
        "passwd",
        "pwd",
        "authorization",
        "private_key",
        "private-key",
        "access_key",
        "access-key",
        "credential",
    ];
    let lower = key.to_ascii_lowercase();
    CUES.iter().any(|cue| lower.contains(cue))
}

/// Returns `true` if a JSON object key name looks like an AWS secret access key field.
pub(crate) fn key_is_aws_secret_cue(key: &str) -> bool {
    const CUES: &[&str] = &[
        "aws_secret",
        "aws-secret",
        "secret_access_key",
        "secret-access-key",
        "secretaccesskey",
    ];
    let lower = key.to_ascii_lowercase();
    CUES.iter().any(|cue| lower.contains(cue))
}

/// Checks whether bytes immediately before `start` and immediately after `end` are NOT
/// ASCII identifier characters (`[A-Za-z0-9_]`, or also `'-'` when `include_hyphen` is `true`).
#[inline]
pub(crate) fn has_clean_boundary(
    bytes: &[u8],
    start: usize,
    end: usize,
    include_hyphen: bool,
) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || (include_hyphen && b == b'-');
    let left_ok = start == 0 || !is_word(bytes[start - 1]);
    let right_ok = end == bytes.len() || !is_word(bytes[end]);
    left_ok && right_ok
}

/// Checks PAN boundaries: rejects surrounding alphanumeric/underscore/hyphen chars and
/// embedded decimal dots (`1.4111...` or `...1111.5`), while permitting prose punctuation.
#[inline]
fn has_pan_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let left_ok = start == 0 || {
        let prev = bytes[start - 1];
        !(prev.is_ascii_alphanumeric()
            || prev == b'_'
            || prev == b'-'
            || (prev == b'.' && start >= 2 && bytes[start - 2].is_ascii_digit()))
    };
    let right_ok = end == bytes.len() || {
        let next = bytes[end];
        !(next.is_ascii_alphanumeric()
            || next == b'_'
            || next == b'-'
            || (next == b'.' && end + 1 < bytes.len() && bytes[end + 1].is_ascii_digit()))
    };
    left_ok && right_ok
}

/// Runs AWS access key detector (`AKIA...` / `ASIA...`).
pub(crate) fn collect_aws_access_keys(
    input: &str,
    re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if !overlaps_any(span, masked) && has_clean_boundary(bytes, m.start(), m.end(), false) {
            push_builtin(
                out,
                span,
                SecretKind::AwsAccessKey,
                "builtin.aws_access_key",
            );
        }
    }
}

/// Runs context-qualified AWS secret access key detector (40-char base64-like string).
pub(crate) fn collect_aws_secret_keys(
    input: &str,
    re: &Regex,
    aws_cues: &[Span],
    window_bytes: usize,
    enclosing_key_is_aws_secret: bool,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    let bytes = input.as_bytes();
    let is_whole_value = enclosing_key_is_aws_secret && input.trim().len() == 40;
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if overlaps_any(span, masked) {
            continue;
        }
        // Reject when embedded inside a longer base64/path token. Note `=` immediately
        // before `start` IS permitted (`AWS_SECRET_ACCESS_KEY=...`).
        let left_ok = m.start() == 0 || {
            let prev = bytes[m.start() - 1];
            !(prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'/' | b'+'))
        };
        let right_ok = m.end() == bytes.len() || {
            let next = bytes[m.end()];
            !(next.is_ascii_alphanumeric() || matches!(next, b'_' | b'/' | b'+' | b'='))
        };
        if !left_ok || !right_ok {
            continue;
        }
        let val = m.as_str();
        // Do not match a trailing `=` immediately before an existing `[REDACTED:...]` token
        // (preserves strict idempotency when `val=SECRET` had `SECRET` replaced on pass 1).
        if val.ends_with('=')
            && bytes.get(m.end()) == Some(&b'[')
            && overlaps_any(Span::new(m.end(), m.end() + 1), masked)
        {
            continue;
        }
        if is_git_sha(val) || looks_like_path_or_url(val) {
            continue;
        }
        if count_char_classes(val.as_bytes()) < 2 || shannon_entropy(val.as_bytes()) < 4.0 {
            continue;
        }
        let in_context = (is_whole_value && input.trim() == val)
            || has_preceding_assignment_context(input, m.start(), window_bytes, aws_cues, masked);
        if in_context {
            push_builtin(
                out,
                span,
                SecretKind::AwsSecretKey,
                "builtin.aws_secret_key",
            );
        }
    }
}

/// Runs GCP API key detector (`AIza...`).
pub(crate) fn collect_gcp_keys(input: &str, re: &Regex, masked: &[Span], out: &mut Vec<Candidate>) {
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if overlaps_any(span, masked) || !has_clean_boundary(bytes, m.start(), m.end(), true) {
            continue;
        }
        // Prevent a trailing `-` from matching on pass 2 after an adjacent token was replaced
        // with `[REDACTED:...]` (e.g., `AIza<34>-AKIA...`).
        if m.as_str().ends_with('-')
            && bytes.get(m.end()) == Some(&b'[')
            && overlaps_any(Span::new(m.end(), m.end() + 1), masked)
        {
            continue;
        }
        push_builtin(out, span, SecretKind::GcpApiKey, "builtin.gcp_api_key");
    }
}

/// Runs GitHub token detector (`gh[pousr]_...` and `github_pat_...`).
pub(crate) fn collect_github_tokens(
    input: &str,
    re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if !overlaps_any(span, masked) && has_clean_boundary(bytes, m.start(), m.end(), false) {
            push_builtin(out, span, SecretKind::GitHubToken, "builtin.github_token");
        }
    }
}

/// Runs `OpenAI` API key detector (`sk-...`, `sk-proj-...`, `sk-svcacct-...`, `sk-admin-...`).
pub(crate) fn collect_openai_keys(
    input: &str,
    re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let val = m.as_str();
        // Anthropic keys (`sk-ant-...`) belong exclusively to `anthropic_keys`.
        if val.starts_with("sk-ant-") {
            continue;
        }
        let span = Span::new(m.start(), m.end());
        if overlaps_any(span, masked) || !has_clean_boundary(bytes, m.start(), m.end(), true) {
            continue;
        }
        let (has_scoped_prefix, suffix) = if let Some(s) = val.strip_prefix("sk-proj-") {
            (true, s)
        } else if let Some(s) = val.strip_prefix("sk-svcacct-") {
            (true, s)
        } else if let Some(s) = val.strip_prefix("sk-admin-") {
            (true, s)
        } else if let Some(s) = val.strip_prefix("sk-") {
            (false, s)
        } else {
            continue;
        };
        if shannon_entropy(suffix.as_bytes()) < 3.0 {
            continue;
        }
        // Reject plain lowercase hyphenated CSS/slug strings like `sk-navigation-header-item`.
        if !has_scoped_prefix
            && !suffix
                .bytes()
                .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        {
            continue;
        }
        push_builtin(out, span, SecretKind::OpenAiKey, "builtin.openai_key");
    }
}

/// Runs Anthropic API key detector (`sk-ant-...`).
pub(crate) fn collect_anthropic_keys(
    input: &str,
    re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if overlaps_any(span, masked) || !has_clean_boundary(bytes, m.start(), m.end(), true) {
            continue;
        }
        let val = m.as_str();
        let suffix = val.strip_prefix("sk-ant-").unwrap_or(val);
        // Strip optional `api03-` / `admin01-` segment before checking entropy.
        let body = if let Some(rest) = suffix
            .strip_prefix("api")
            .and_then(|s| s.get(3..))
            .filter(|_| suffix.as_bytes().get(5) == Some(&b'-'))
        {
            rest
        } else if let Some(rest) = suffix
            .strip_prefix("admin")
            .and_then(|s| s.get(3..))
            .filter(|_| suffix.as_bytes().get(7) == Some(&b'-'))
        {
            rest
        } else {
            suffix
        };
        if shannon_entropy(body.as_bytes()) < 2.8 {
            continue;
        }
        push_builtin(out, span, SecretKind::AnthropicKey, "builtin.anthropic_key");
    }
}

/// Runs Slack token detector (`xox[abprs]-...`).
pub(crate) fn collect_slack_tokens(
    input: &str,
    re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if overlaps_any(span, masked) || !has_clean_boundary(bytes, m.start(), m.end(), true) {
            continue;
        }
        let body = m.as_str().get(5..).unwrap_or("");
        if !body.bytes().any(|b| b.is_ascii_digit() || b == b'-') {
            continue;
        }
        if shannon_entropy(body.as_bytes()) < 2.0 {
            continue;
        }
        push_builtin(out, span, SecretKind::SlackToken, "builtin.slack_token");
    }
}

/// Runs Stripe live secret/restricted key detector (`sk_live_...`, `rk_live_...`).
pub(crate) fn collect_stripe_keys(
    input: &str,
    re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if overlaps_any(span, masked) || !has_clean_boundary(bytes, m.start(), m.end(), false) {
            continue;
        }
        let suffix = m.as_str().get(8..).unwrap_or("");
        if shannon_entropy(suffix.as_bytes()) < 3.0 {
            continue;
        }
        push_builtin(out, span, SecretKind::StripeKey, "builtin.stripe_key");
    }
}

/// Runs JWT detector with strict base64url + JSON header (`alg`) & payload object decoding.
pub(crate) fn collect_jwts(input: &str, re: &Regex, masked: &[Span], out: &mut Vec<Candidate>) {
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if overlaps_any(span, masked) || !has_clean_boundary(bytes, m.start(), m.end(), true) {
            continue;
        }
        if is_valid_jwt_structure(m.as_str()) {
            push_builtin(out, span, SecretKind::Jwt, "builtin.jwt");
        }
    }
}

/// Validates that `token` is a 3-part base64url JWT whose header decodes to a JSON object
/// with a non-empty string `"alg"` field and whose payload decodes to a JSON object.
fn is_valid_jwt_structure(token: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(_sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if header_b64.is_empty()
        || payload_b64.is_empty()
        || header_b64.len() > MAX_JWT_HEADER_BYTES
        || payload_b64.len() > MAX_JWT_PAYLOAD_BYTES
    {
        return false;
    }
    let Some(header_bytes) = decode_base64url(header_b64) else {
        return false;
    };
    let Ok(serde_json::Value::Object(header_map)) =
        serde_json::from_slice::<serde_json::Value>(&header_bytes)
    else {
        return false;
    };
    let has_alg = header_map
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|alg| !alg.is_empty());
    if !has_alg {
        return false;
    }
    let Some(payload_bytes) = decode_base64url(payload_b64) else {
        return false;
    };
    matches!(
        serde_json::from_slice::<serde_json::Value>(&payload_bytes),
        Ok(serde_json::Value::Object(_))
    )
}

/// Strict pure-Rust RFC 4648 base64url decoder (unpadded or optional `=` padding).
pub(crate) fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    let pad_len = input.len() - trimmed.len();
    if pad_len > 2 {
        return None;
    }
    if pad_len > 0 && input.len() % 4 != 0 {
        return None;
    }
    if trimmed.len() % 4 == 1 {
        return None;
    }

    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut chunks = bytes.chunks_exact(4);

    for chunk in &mut chunks {
        let a = b64url_val(chunk[0])?;
        let b = b64url_val(chunk[1])?;
        let c = b64url_val(chunk[2])?;
        let d = b64url_val(chunk[3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }

    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        2 => {
            let a = b64url_val(rem[0])?;
            let b = b64url_val(rem[1])?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = b64url_val(rem[0])?;
            let b = b64url_val(rem[1])?;
            let c = b64url_val(rem[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return None,
    }

    Some(out)
}

#[inline]
const fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Runs strictly single-pass bounded PEM private key block detection (16 KiB per block).
///
/// Inspects every input byte at most once even on repeated unclosed `-----BEGIN PRIVATE KEY-----`
/// floods by stopping immediately on any nested `-----BEGIN ` marker or invalid body byte.
pub(crate) fn collect_pem_private_keys(
    input: &str,
    header_re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    let bytes = input.as_bytes();
    let mut cursor = 0usize;

    while let Some(caps) = header_re.captures_at(input, cursor) {
        let Some(full_hdr) = caps.get(0) else {
            break;
        };
        let label = caps.get(1).map_or("", |m| m.as_str());
        let block_start = full_hdr.start();
        let body_start = full_hdr.end();
        let footer = format!("-----END {label}PRIVATE KEY-----");
        let max_end = block_start
            .saturating_add(MAX_PEM_BLOCK_BYTES)
            .min(bytes.len());

        let mut pos = body_start;
        let mut base64_chars = 0usize;
        let mut matched_end: Option<usize> = None;

        while pos < max_end {
            // Check for matching footer or nested header marker starting at `-----`.
            if bytes[pos] == b'-' && bytes[pos..].starts_with(b"-----") {
                if bytes[pos..max_end].starts_with(footer.as_bytes()) {
                    if base64_chars >= MIN_PEM_BASE64_CHARS {
                        matched_end = Some(pos + footer.len());
                    } else {
                        pos += footer.len();
                    }
                }
                // Stop scanning this block whether we hit a footer, a nested BEGIN, or stray `-----`.
                break;
            }

            // Skip line breaks and horizontal whitespace.
            let b = bytes[pos];
            if matches!(b, b'\r' | b'\n' | b' ' | b'\t') {
                pos += 1;
                continue;
            }

            // Allow standard encrypted-PEM metadata header lines before base64 body begins.
            if base64_chars == 0
                && (bytes[pos..max_end].starts_with(b"Proc-Type:")
                    || bytes[pos..max_end].starts_with(b"DEK-Info:"))
            {
                while pos < max_end && bytes[pos] != b'\n' && bytes[pos] != b'\r' {
                    pos += 1;
                }
                continue;
            }

            // Strictly allow only standard base64 characters in body (never `[` or `]`).
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
                base64_chars += 1;
                pos += 1;
            } else {
                pos += 1;
                break;
            }
        }

        if let Some(end) = matched_end {
            let span = Span::new(block_start, end);
            if !overlaps_any(span, masked) {
                push_builtin(
                    out,
                    span,
                    SecretKind::PrivateKeyPem,
                    "builtin.private_key_pem",
                );
            }
            cursor = end;
        } else {
            // Resume at `pos` (without skipping past a nested `-----BEGIN ` at `pos`).
            cursor = pos.max(body_start);
        }
    }
}

/// Runs database URL credential detector, redacting the `user:password` segment while
/// preserving scheme and host for safe diagnostics (`ADR-0001`).
pub(crate) fn collect_database_urls(
    input: &str,
    re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    for caps in re.captures_iter(input) {
        let (Some(userinfo), Some(host)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let span = Span::new(userinfo.start(), userinfo.end());
        if overlaps_any(span, masked) {
            continue;
        }
        let ui = userinfo.as_str();
        // Require `:` separator and non-empty password (empty user allowed, e.g. `redis://:pw@host`).
        let Some((_user, password)) = ui.split_once(':') else {
            continue;
        };
        if password.is_empty() {
            continue;
        }
        let host_first = host.as_str().as_bytes().first().copied();
        if !host_first.is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'[' | b'_' | b'.'))
        {
            continue;
        }
        push_builtin(out, span, SecretKind::DatabaseUrl, "builtin.database_url");
    }
}

/// Runs generic `Bearer` token detector, redacting only the credential token value so
/// higher-specificity detectors (e.g., `JWT`) win on identical spans.
pub(crate) fn collect_bearer_tokens(
    input: &str,
    re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    let bytes = input.as_bytes();
    for caps in re.captures_iter(input) {
        let Some(tok) = caps.get(1) else {
            continue;
        };
        let span = Span::new(tok.start(), tok.end());
        if overlaps_any(span, masked) {
            continue;
        }
        let right_ok = tok.end() == bytes.len()
            || !(bytes[tok.end()].is_ascii_alphanumeric() || bytes[tok.end()] == b'_');
        if !right_ok {
            continue;
        }
        let val = tok.as_str();
        if is_uuid(val) || is_sri_or_prefixed_hash(val) || looks_like_path_or_url(val) {
            continue;
        }
        if count_char_classes(val.as_bytes()) < 2 || shannon_entropy(val.as_bytes()) < 3.3 {
            continue;
        }
        push_builtin(out, span, SecretKind::BearerToken, "builtin.bearer_token");
    }
}

/// Runs Luhn + known-IIN payment card PAN detector.
pub(crate) fn collect_credit_cards(
    input: &str,
    re: &Regex,
    masked: &[Span],
    out: &mut Vec<Candidate>,
) {
    if input.len() < luhn::MIN_PAN_DIGITS || !input.bytes().any(|b| b.is_ascii_digit()) {
        return;
    }
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if overlaps_any(span, masked) || !has_pan_boundary(bytes, m.start(), m.end()) {
            continue;
        }
        if luhn::is_known_iin_pan(m.as_str()) {
            push_builtin(
                out,
                span,
                SecretKind::CreditCardPan,
                "builtin.credit_card_luhn",
            );
        }
    }
}

/// Runs opt-in US SSN detector (`AAA-GG-SSSS`) with SSA structural validity rules.
pub(crate) fn collect_us_ssns(input: &str, re: &Regex, masked: &[Span], out: &mut Vec<Candidate>) {
    if input.len() < 11 || !input.bytes().any(|b| b.is_ascii_digit()) {
        return;
    }
    let bytes = input.as_bytes();
    for m in re.find_iter(input) {
        let span = Span::new(m.start(), m.end());
        if overlaps_any(span, masked) || !has_clean_boundary(bytes, m.start(), m.end(), true) {
            continue;
        }
        if is_structurally_valid_us_ssn(m.as_str()) {
            push_builtin(out, span, SecretKind::SsnUs, "builtin.ssn_us");
        }
    }
}

/// Validates SSA structural rules for `AAA-GG-SSSS`:
/// - Area (`AAA`): not `000`, not `666`, and `< 900`.
/// - Group (`GG`): not `00`.
/// - Serial (`SSSS`): not `0000`.
pub(crate) fn is_structurally_valid_us_ssn(ssn: &str) -> bool {
    let b = ssn.as_bytes();
    if b.len() != 11 || b[3] != b'-' || b[6] != b'-' {
        return false;
    }
    let Ok(area) = ssn[0..3].parse::<u16>() else {
        return false;
    };
    let Ok(group) = ssn[4..6].parse::<u16>() else {
        return false;
    };
    let Ok(serial) = ssn[7..11].parse::<u16>() else {
        return false;
    };
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

fn push_builtin(out: &mut Vec<Candidate>, span: Span, kind: SecretKind, rule_id: &str) {
    let severity = kind.default_severity();
    let priority = kind.priority();
    out.push(Candidate {
        start: span.start,
        end: span.end,
        kind,
        rule_id: rule_id.to_owned(),
        severity,
        priority,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_round_trips_jwt_json_segments() {
        // `{"alg":"HS256","typ":"JWT"}`
        let hdr = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
        let decoded = decode_base64url(hdr).expect("valid base64url");
        assert_eq!(decoded, br#"{"alg":"HS256","typ":"JWT"}"#);

        // `{"sub":"123"}` (unpadded remainder 3)
        let pay = "eyJzdWIiOiIxMjMifQ";
        let decoded_pay = decode_base64url(pay).expect("valid base64url");
        assert_eq!(decoded_pay, br#"{"sub":"123"}"#);

        // Invalid length mod 4 == 1
        assert!(decode_base64url("abcde").is_none());
        // Invalid character
        assert!(decode_base64url("abc+").is_none());
    }

    #[test]
    fn ssn_structural_bounds() {
        assert!(is_structurally_valid_us_ssn("123-45-6789"));
        assert!(is_structurally_valid_us_ssn("899-99-9999"));
        assert!(!is_structurally_valid_us_ssn("000-45-6789"));
        assert!(!is_structurally_valid_us_ssn("666-45-6789"));
        assert!(!is_structurally_valid_us_ssn("900-45-6789"));
        assert!(!is_structurally_valid_us_ssn("999-45-6789"));
        assert!(!is_structurally_valid_us_ssn("123-00-6789"));
        assert!(!is_structurally_valid_us_ssn("123-45-0000"));
    }
}
