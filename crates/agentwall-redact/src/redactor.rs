//! Configuration schema, deterministic span resolution, and `Redactor` engine.
//!
//! `RedactorConfig` mirrors `[redaction]` in `examples/agentwall.toml` 1:1 with
//! `#[serde(deny_unknown_fields)]` so callers (such as `agentwall-cli`) can bridge
//! policy configs cleanly via `serde_json::from_value(serde_json::to_value(&policy.redaction)?)`.

use std::collections::HashSet;

use agentwall_core::{Direction, normalize_path};
use regex::{Regex, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::entropy::{
    has_preceding_assignment_context, passes_entropy_filter, preceded_by_url_scheme,
    scan_candidate_tokens, shannon_entropy,
};
use crate::error::RedactError;
use crate::finding::{Finding, SecretKind, Span};
use crate::patterns::{
    BuiltinMatchers, Candidate, Prefilter, collect_anthropic_keys, collect_aws_access_keys,
    collect_aws_secret_keys, collect_bearer_tokens, collect_credit_cards, collect_database_urls,
    collect_gcp_keys, collect_github_tokens, collect_jwts, collect_openai_keys,
    collect_pem_private_keys, collect_slack_tokens, collect_stripe_keys, collect_us_ssns,
    compile_bounded_regex, key_is_aws_secret_cue, key_is_secret_cue,
};
use crate::token::{
    CANONICAL_TOKEN_FORMAT, find_redaction_token_spans, format_redaction_token, overlaps_any,
};

/// Default per-segment scan size limit (4 MiB, matching `examples/agentwall.toml`).
pub const DEFAULT_MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;

/// Default compiled NFA/DFA size limit per regex (10 MiB, matching `examples/agentwall.toml`).
pub const DEFAULT_MAX_REGEX_SIZE_BYTES: usize = 10 * 1024 * 1024;

/// Default maximum JSON container nesting depth (`[mcp].max_json_depth = 64`).
pub const DEFAULT_MAX_JSON_DEPTH: usize = 64;

/// Top-level redaction configuration matching `[redaction]` in `examples/agentwall.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactorConfig {
    /// Master toggle for secret/PII scanning.
    pub enabled: bool,
    /// Traffic direction to inspect (`"outbound"`, `"inbound"`, or `"both"`).
    pub direction: Direction,
    /// Canonical replacement token template; schema v1 requires `"[REDACTED:{kind}:{sha256_8}]"`.
    pub token_format: String,
    /// Optional host environment variable holding a local salt mixed into the SHA-256 digest.
    #[serde(default)]
    pub hash_salt_env: Option<String>,
    /// Hard fail-closed upper bound in bytes per scanned string segment.
    pub max_scan_bytes: usize,
    /// Hard upper bound in bytes for compiled NFA/DFA size of each regex.
    pub max_regex_size_bytes: usize,
    /// Built-in detector toggle switches (`[redaction.detectors]`).
    #[serde(default)]
    pub detectors: DetectorsConfig,
    /// Context-aware Shannon entropy scanner settings (`[redaction.entropy]`).
    #[serde(default)]
    pub entropy: EntropyConfig,
    /// False-positive suppression allowlist (`[redaction.allowlist]`).
    #[serde(default)]
    pub allowlist: AllowlistConfig,
    /// Organization-specific linear-time custom secret rules (`[[redaction.custom_rules]]`).
    #[serde(default)]
    pub custom_rules: Vec<CustomRedactionRule>,
}

impl Default for RedactorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            direction: Direction::Both,
            token_format: CANONICAL_TOKEN_FORMAT.to_owned(),
            hash_salt_env: Some("AGENTWALL_REDACT_SALT".to_owned()),
            max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
            max_regex_size_bytes: DEFAULT_MAX_REGEX_SIZE_BYTES,
            detectors: DetectorsConfig::default(),
            entropy: EntropyConfig::default(),
            allowlist: AllowlistConfig::default(),
            custom_rules: Vec::new(),
        }
    }
}

/// Built-in detector enablement toggles matching `[redaction.detectors]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectorsConfig {
    /// Detect AWS access key IDs (`AKIA`/`ASIA`) and context-qualified AWS secret access keys.
    pub aws_keys: bool,
    /// Detect GCP API keys (`AIza...`).
    pub gcp_keys: bool,
    /// Detect GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`).
    pub github_tokens: bool,
    /// Detect `OpenAI` API keys (`sk-`, `sk-proj-`, `sk-svcacct-`, `sk-admin-`).
    pub openai_keys: bool,
    /// Detect Anthropic API keys (`sk-ant-...`).
    pub anthropic_keys: bool,
    /// Detect Slack tokens (`xox[abprs]-...`).
    pub slack_tokens: bool,
    /// Detect Stripe live secret/restricted keys (`sk_live_`, `rk_live_`).
    pub stripe_keys: bool,
    /// Detect structurally valid 3-part base64url JSON Web Tokens.
    pub jwt_tokens: bool,
    /// Detect PEM-encoded private key blocks (bounded to 16 KiB per block).
    pub private_keys_pem: bool,
    /// Detect database connection URL credentials (`user:password@host`).
    pub database_urls: bool,
    /// Detect generic `Bearer` authorization tokens.
    pub generic_bearer_tokens: bool,
    /// Detect Luhn-validated payment card PANs matching known card network IINs.
    pub credit_cards_luhn: bool,
    /// Detect structurally valid US SSNs (`AAA-GG-SSSS`; opt-in, default `false`).
    pub ssn_us: bool,
    /// Detect context-aware high-entropy secrets.
    pub high_entropy: bool,
}

impl Default for DetectorsConfig {
    fn default() -> Self {
        Self {
            aws_keys: true,
            gcp_keys: true,
            github_tokens: true,
            openai_keys: true,
            anthropic_keys: true,
            slack_tokens: true,
            stripe_keys: true,
            jwt_tokens: true,
            private_keys_pem: true,
            database_urls: true,
            generic_bearer_tokens: true,
            credit_cards_luhn: true,
            ssn_us: false,
            high_entropy: true,
        }
    }
}

/// Context-aware Shannon entropy detector configuration matching `[redaction.entropy]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntropyConfig {
    /// Enable Shannon entropy scoring (requires `detectors.high_entropy = true` as well).
    pub enabled: bool,
    /// Minimum token length in bytes for entropy scoring.
    pub min_length: usize,
    /// Maximum token length in bytes for entropy scoring.
    pub max_length: usize,
    /// Minimum bits/byte entropy threshold for base64 / mixed-charset tokens.
    pub base64_threshold: f64,
    /// Minimum bits/byte entropy threshold for hexadecimal tokens (`min 32` bytes).
    pub hex_threshold: f64,
    /// Require an explicit secret-assignment cue before the token.
    pub require_secret_context: bool,
    /// Maximum byte distance between a preceding context cue and the candidate token.
    pub context_window_bytes: usize,
}

impl Default for EntropyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_length: 20,
            max_length: 256,
            base64_threshold: 4.5,
            hex_threshold: 3.2,
            require_secret_context: true,
            context_window_bytes: 64,
        }
    }
}

/// False-positive suppression entries matching `[redaction.allowlist]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistConfig {
    /// Exact literal candidate values suppressed from redaction.
    #[serde(default)]
    pub literal_values: Vec<String>,
    /// Linear-time regular expressions suppressing matching candidate values.
    #[serde(default)]
    pub regexes: Vec<String>,
    /// Glob patterns identifying mock/fixture file paths (evaluated via [`Redactor::is_path_allowlisted`]).
    #[serde(default)]
    pub path_globs: Vec<String>,
}

impl Default for AllowlistConfig {
    fn default() -> Self {
        Self {
            literal_values: vec![
                "AKIAIOSFODNN7EXAMPLE".to_owned(),
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            ],
            regexes: vec![
                "^ghp_0{36}$".to_owned(),
                "^sk-test-placeholder-[0-9]+$".to_owned(),
            ],
            path_globs: vec![
                "**/testdata/fake_secrets/**".to_owned(),
                "**/fixtures/mock_keys/**".to_owned(),
            ],
        }
    }
}

/// Custom linear-time secret detection rule matching `[[redaction.custom_rules]]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRedactionRule {
    /// Unique stable rule identifier (e.g., `"custom-acme-internal-token"`).
    pub id: String,
    /// Uppercase kind matching `^[A-Z][A-Z0-9_]{1,48}$`; emitted as `CUSTOM_<KIND>`.
    pub kind: String,
    /// Finite-automata regular expression (no lookaround or backreferences).
    pub regex: String,
    /// Optional literal anchors fed into the shared `AhoCorasick` prefilter.
    #[serde(default)]
    pub prefilter_literals: Vec<String>,
    /// Optional minimum Shannon entropy (bits/byte) required for a match to trigger.
    #[serde(default)]
    pub min_entropy: Option<f64>,
}

/// Output of [`Redactor::redact_str`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionResult {
    /// Output string with all validated secrets replaced by canonical tokens.
    pub redacted: String,
    /// Ordered, non-overlapping finding metadata (never contains raw secret plaintext).
    pub findings: Vec<Finding>,
    /// `true` if at least one span was replaced.
    pub was_modified: bool,
}

#[derive(Debug)]
struct CompiledCustomRule {
    id: String,
    kind: SecretKind,
    regex: Regex,
    has_prefilter: bool,
    min_entropy: Option<f64>,
}

/// Compiled, immutable, thread-safe zero-ReDoS secret and PII redactor (`INV-03`, `INV-04`).
///
/// Construct once at startup (e.g., inside `Arc<Redactor>`) and reuse across frames.
#[derive(Debug)]
pub struct Redactor {
    config: RedactorConfig,
    salt: Option<Vec<u8>>,
    prefilter: Prefilter,
    builtins: BuiltinMatchers,
    custom_rules: Vec<CompiledCustomRule>,
    allowlist_literals: HashSet<String>,
    allowlist_regexes: Option<RegexSet>,
    allowlist_path_regexes: Option<RegexSet>,
}

impl Redactor {
    /// Validates `config`, reads the optional digest salt from `config.hash_salt_env`
    /// (if set and non-empty in the process environment), and compiles the prefilter
    /// and bounded finite-automata matchers.
    pub fn new(config: RedactorConfig) -> Result<Self, RedactError> {
        let salt = config
            .hash_salt_env
            .as_deref()
            .filter(|name| !name.is_empty())
            .and_then(|name| std::env::var(name).ok())
            .filter(|val| !val.is_empty())
            .map(String::into_bytes);
        Self::with_salt(config, salt)
    }

    /// Compiles a `Redactor` with an explicit optional SHA-256 correlation salt,
    /// bypassing host environment lookup (useful for deterministic testing or injected keys).
    pub fn with_salt(config: RedactorConfig, salt: Option<Vec<u8>>) -> Result<Self, RedactError> {
        validate_config(&config)?;

        let builtins = BuiltinMatchers::compile(config.max_regex_size_bytes)?;

        let mut custom_rules = Vec::with_capacity(config.custom_rules.len());
        let mut custom_lits: Vec<(usize, &[String])> =
            Vec::with_capacity(config.custom_rules.len());
        for (idx, rule) in config.custom_rules.iter().enumerate() {
            let regex = compile_bounded_regex(
                &format!("custom_rules[{}]", rule.id),
                &rule.regex,
                config.max_regex_size_bytes,
            )?;
            let has_prefilter = rule.prefilter_literals.iter().any(|lit| !lit.is_empty());
            custom_lits.push((idx, rule.prefilter_literals.as_slice()));
            custom_rules.push(CompiledCustomRule {
                id: rule.id.clone(),
                kind: SecretKind::Custom(rule.kind.clone()),
                regex,
                has_prefilter,
                min_entropy: rule.min_entropy,
            });
        }

        let prefilter = Prefilter::build(&custom_lits)?;

        let allowlist_literals: HashSet<String> =
            config.allowlist.literal_values.iter().cloned().collect();

        let allowlist_regexes = if config.allowlist.regexes.is_empty() {
            None
        } else {
            let set = RegexSetBuilder::new(&config.allowlist.regexes)
                .size_limit(config.max_regex_size_bytes)
                .dfa_size_limit(config.max_regex_size_bytes)
                .build()
                .map_err(|err| RedactError::InvalidRegex {
                    context: "redaction.allowlist.regexes".to_owned(),
                    reason: err.to_string(),
                })?;
            Some(set)
        };

        let allowlist_path_regexes =
            compile_path_glob_set(&config.allowlist.path_globs, config.max_regex_size_bytes)?;

        Ok(Self {
            config,
            salt,
            prefilter,
            builtins,
            custom_rules,
            allowlist_literals,
            allowlist_regexes,
            allowlist_path_regexes,
        })
    }

    /// Returns a reference to the underlying [`RedactorConfig`].
    pub const fn config(&self) -> &RedactorConfig {
        &self.config
    }

    /// Returns `true` if `path` (normalized lexically via `agentwall_core::normalize_path`)
    /// matches any configured `[redaction.allowlist].path_globs` pattern.
    pub fn is_path_allowlisted(&self, path: &str) -> bool {
        let Some(set) = &self.allowlist_path_regexes else {
            return false;
        };
        let normalized = normalize_path(path);
        set.is_match(&normalized)
    }

    /// Scans `input` and replaces all validated secrets/PII with canonical tokens
    /// `[REDACTED:<KIND>:<8-hex-sha256>]`.
    ///
    /// Fails closed with [`RedactError::InputTooLarge`] whenever `input.len()` exceeds
    /// `config.max_scan_bytes`. Existing canonical tokens are skipped so redaction is
    /// strictly idempotent (`redact(redact(s)) == redact(s)`, `INV-04`).
    pub fn redact_str(&self, input: &str) -> Result<RedactionResult, RedactError> {
        self.redact_str_with_key_context(input, false, false)
    }

    /// Recursively traverses a parsed [`serde_json::Value`] up to [`DEFAULT_MAX_JSON_DEPTH`]
    /// (`64`) and redacts every `Value::String` leaf.
    ///
    /// **Leaves only:** Object keys are NOT mutated (preserving JSON-RPC schema field names);
    /// however, object key names provide secret/AWS assignment context when inspecting their
    /// immediate string leaf value (e.g., `{"api_key": "<high-entropy>"}`).
    ///
    /// Operating on decoded `serde_json::Value::String` leaves closes JSON `\uXXXX` Unicode
    /// escape evasion (`ADR-0001`). Each emitted [`Finding`] records its RFC 6901 `json_path`.
    pub fn redact_json(&self, value: &Value) -> Result<(Value, Vec<Finding>), RedactError> {
        self.redact_json_with_max_depth(value, DEFAULT_MAX_JSON_DEPTH)
    }

    /// Variant of [`Redactor::redact_json`] accepting an explicit maximum JSON nesting depth.
    pub fn redact_json_with_max_depth(
        &self,
        value: &Value,
        max_depth: usize,
    ) -> Result<(Value, Vec<Finding>), RedactError> {
        let mut findings = Vec::new();
        let mut path = String::new();
        let redacted =
            self.redact_json_node(value, 0, max_depth, &mut path, None, &mut findings)?;
        Ok((redacted, findings))
    }

    fn redact_json_node(
        &self,
        value: &Value,
        depth: usize,
        max_depth: usize,
        path: &mut String,
        parent_key: Option<&str>,
        findings: &mut Vec<Finding>,
    ) -> Result<Value, RedactError> {
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => Ok(value.clone()),
            Value::String(s) => {
                let is_secret_key = parent_key.is_some_and(key_is_secret_cue);
                let is_aws_key = parent_key.is_some_and(key_is_aws_secret_cue);
                let result = self.redact_str_with_key_context(s, is_secret_key, is_aws_key)?;
                for mut f in result.findings {
                    f.json_path = Some(if path.is_empty() {
                        "/".to_owned()
                    } else {
                        path.clone()
                    });
                    findings.push(f);
                }
                Ok(Value::String(result.redacted))
            }
            Value::Array(items) => {
                if depth >= max_depth {
                    return Err(RedactError::JsonDepthExceeded { max_depth });
                }
                let mut out = Vec::with_capacity(items.len());
                let saved_len = path.len();
                for (idx, item) in items.iter().enumerate() {
                    path.push('/');
                    path.push_str(&idx.to_string());
                    out.push(self.redact_json_node(
                        item,
                        depth + 1,
                        max_depth,
                        path,
                        parent_key,
                        findings,
                    )?);
                    path.truncate(saved_len);
                }
                Ok(Value::Array(out))
            }
            Value::Object(map) => {
                if depth >= max_depth {
                    return Err(RedactError::JsonDepthExceeded { max_depth });
                }
                let mut out = serde_json::Map::with_capacity(map.len());
                let saved_len = path.len();
                for (key, val) in map {
                    path.push('/');
                    push_json_pointer_escaped(path, key);
                    let next_val = self.redact_json_node(
                        val,
                        depth + 1,
                        max_depth,
                        path,
                        Some(key.as_str()),
                        findings,
                    )?;
                    path.truncate(saved_len);
                    out.insert(key.clone(), next_val);
                }
                Ok(Value::Object(out))
            }
        }
    }

    fn redact_str_with_key_context(
        &self,
        input: &str,
        enclosing_key_is_secret: bool,
        enclosing_key_is_aws_secret: bool,
    ) -> Result<RedactionResult, RedactError> {
        if !self.config.enabled {
            return Ok(RedactionResult {
                redacted: input.to_owned(),
                findings: Vec::new(),
                was_modified: false,
            });
        }
        if input.len() > self.config.max_scan_bytes {
            return Err(RedactError::InputTooLarge {
                actual_bytes: input.len(),
                max_bytes: self.config.max_scan_bytes,
            });
        }
        if input.is_empty() {
            return Ok(RedactionResult {
                redacted: String::new(),
                findings: Vec::new(),
                was_modified: false,
            });
        }

        let det = &self.config.detectors;
        let entropy_active = det.high_entropy && self.config.entropy.enabled;
        let collect_cues = det.aws_keys || entropy_active;

        // Stage 1: Single-pass SIMD-accelerated Aho-Corasick prefilter.
        let hits = self.prefilter.scan(input, collect_cues);

        // Locate any existing canonical `[REDACTED:<KIND>:<8-hex>]` tokens to enforce idempotency.
        let masked = if hits.has_redaction_token_prefix {
            find_redaction_token_spans(input)
        } else {
            Vec::new()
        };

        // Stage 2 & 3: Finite-automata extraction + deterministic Rust post-validators.
        let mut candidates = Vec::new();

        if det.private_keys_pem && hits.private_key_pem {
            collect_pem_private_keys(input, &self.builtins.pem_header, &masked, &mut candidates);
        }
        if det.database_urls && hits.database_url {
            collect_database_urls(input, &self.builtins.database_url, &masked, &mut candidates);
        }
        if det.anthropic_keys && hits.anthropic_key {
            collect_anthropic_keys(
                input,
                &self.builtins.anthropic_key,
                &masked,
                &mut candidates,
            );
        }
        if det.openai_keys && hits.openai_key {
            collect_openai_keys(input, &self.builtins.openai_key, &masked, &mut candidates);
        }
        if det.stripe_keys && hits.stripe_key {
            collect_stripe_keys(input, &self.builtins.stripe_key, &masked, &mut candidates);
        }
        if det.github_tokens && hits.github_token {
            collect_github_tokens(input, &self.builtins.github_token, &masked, &mut candidates);
        }
        if det.aws_keys {
            if hits.aws_access_key {
                collect_aws_access_keys(
                    input,
                    &self.builtins.aws_access_key,
                    &masked,
                    &mut candidates,
                );
            }
            if enclosing_key_is_aws_secret || !hits.aws_secret_cue_spans.is_empty() {
                collect_aws_secret_keys(
                    input,
                    &self.builtins.aws_secret_key,
                    &hits.aws_secret_cue_spans,
                    self.config.entropy.context_window_bytes,
                    enclosing_key_is_aws_secret,
                    &masked,
                    &mut candidates,
                );
            }
        }
        if det.gcp_keys && hits.gcp_api_key {
            collect_gcp_keys(input, &self.builtins.gcp_api_key, &masked, &mut candidates);
        }
        if det.slack_tokens && hits.slack_token {
            collect_slack_tokens(input, &self.builtins.slack_token, &masked, &mut candidates);
        }
        if det.jwt_tokens && hits.jwt {
            collect_jwts(input, &self.builtins.jwt, &masked, &mut candidates);
        }
        if det.generic_bearer_tokens && hits.bearer {
            collect_bearer_tokens(input, &self.builtins.bearer_token, &masked, &mut candidates);
        }
        if det.credit_cards_luhn {
            collect_credit_cards(input, &self.builtins.credit_card, &masked, &mut candidates);
        }
        if det.ssn_us {
            collect_us_ssns(input, &self.builtins.ssn_us, &masked, &mut candidates);
        }

        // Custom user-configured linear-time rules.
        for (idx, rule) in self.custom_rules.iter().enumerate() {
            if rule.has_prefilter && !hits.custom_rule_hits.get(idx).copied().unwrap_or(false) {
                continue;
            }
            for m in rule.regex.find_iter(input) {
                if m.start() == m.end() {
                    continue;
                }
                let span = Span::new(m.start(), m.end());
                if overlaps_any(span, &masked) {
                    continue;
                }
                if let Some(min_e) = rule.min_entropy {
                    if shannon_entropy(m.as_str().as_bytes()) < min_e {
                        continue;
                    }
                }
                candidates.push(Candidate {
                    start: span.start,
                    end: span.end,
                    kind: rule.kind.clone(),
                    rule_id: rule.id.clone(),
                    severity: rule.kind.default_severity(),
                    priority: rule.kind.priority(),
                });
            }
        }

        // Context-aware Shannon entropy scanner.
        if entropy_active
            && (!self.config.entropy.require_secret_context
                || enclosing_key_is_secret
                || !hits.secret_cue_spans.is_empty())
        {
            self.collect_high_entropy_candidates(
                input,
                &hits.secret_cue_spans,
                enclosing_key_is_secret,
                &masked,
                &mut candidates,
            );
        }

        // Allowlist filtering prior to overlap resolution (`ADR-0001`).
        candidates.retain(|c| {
            input
                .get(c.start..c.end)
                .is_some_and(|raw| !self.is_allowlisted(raw))
        });

        if candidates.is_empty() {
            return Ok(RedactionResult {
                redacted: input.to_owned(),
                findings: Vec::new(),
                was_modified: false,
            });
        }

        // Stage 4: Deterministic overlap resolution & canonical token substitution.
        let resolved = resolve_overlaps(candidates);

        let mut redacted = String::with_capacity(input.len());
        let mut findings = Vec::with_capacity(resolved.len());
        let mut cursor = 0usize;

        for c in resolved {
            // Defensive UTF-8 boundary guard (should always hold for `regex` & ASCII scans).
            if !input.is_char_boundary(c.start)
                || !input.is_char_boundary(c.end)
                || c.start < cursor
                || c.end > input.len()
            {
                continue;
            }
            redacted.push_str(&input[cursor..c.start]);
            let raw = &input[c.start..c.end];
            let token = format_redaction_token(&c.kind, raw.as_bytes(), self.salt.as_deref());
            redacted.push_str(&token);
            findings.push(Finding {
                kind: c.kind,
                rule_id: c.rule_id,
                severity: c.severity,
                span: Span::new(c.start, c.end),
                replacement: token,
                json_path: None,
            });
            cursor = c.end;
        }
        redacted.push_str(&input[cursor..]);

        let was_modified = !findings.is_empty();
        Ok(RedactionResult {
            redacted,
            findings,
            was_modified,
        })
    }

    fn collect_high_entropy_candidates(
        &self,
        input: &str,
        cue_spans: &[Span],
        enclosing_key_is_secret: bool,
        masked: &[Span],
        out: &mut Vec<Candidate>,
    ) {
        let cfg = &self.config.entropy;
        let trimmed = input.trim();
        let whole_leaf_is_single_token = enclosing_key_is_secret
            && !trimmed.is_empty()
            && !trimmed.bytes().any(|b| b.is_ascii_whitespace());

        for span in scan_candidate_tokens(input) {
            if span.len() < cfg.min_length || span.len() > cfg.max_length {
                continue;
            }
            if overlaps_any(span, masked) {
                continue;
            }
            if preceded_by_url_scheme(input, span.start) {
                continue;
            }
            let Some(tok) = input.get(span.start..span.end) else {
                continue;
            };
            let has_explicit_context = (whole_leaf_is_single_token && tok == trimmed)
                || has_preceding_assignment_context(
                    input,
                    span.start,
                    cfg.context_window_bytes,
                    cue_spans,
                    masked,
                );
            if cfg.require_secret_context && !has_explicit_context {
                continue;
            }
            if passes_entropy_filter(
                tok,
                cfg.min_length,
                cfg.max_length,
                cfg.hex_threshold,
                cfg.base64_threshold,
                has_explicit_context,
            ) {
                out.push(Candidate {
                    start: span.start,
                    end: span.end,
                    kind: SecretKind::HighEntropySecret,
                    rule_id: "builtin.high_entropy".to_owned(),
                    severity: SecretKind::HighEntropySecret.default_severity(),
                    priority: SecretKind::HighEntropySecret.priority(),
                });
            }
        }
    }

    fn is_allowlisted(&self, raw: &str) -> bool {
        if self.allowlist_literals.contains(raw) {
            return true;
        }
        self.allowlist_regexes
            .as_ref()
            .is_some_and(|set| set.is_match(raw))
    }
}

/// Resolves overlapping candidate spans deterministically:
/// - Sort by `(start ASC, len DESC, priority ASC, rule_id ASC)`.
/// - Contained spans are covered by the winning outermost span.
/// - Partial overlaps (`next.start < cur.end && next.end > cur.end`) extend `cur.end`
///   so zero raw secret tail bytes can survive (`INV-04`), retaining the higher-specificity
///   (lower `priority`) detector kind when merging.
fn resolve_overlaps(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    candidates.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.priority.cmp(&b.priority))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let mut resolved: Vec<Candidate> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        if let Some(last) = resolved.last_mut() {
            if cand.start < last.end {
                if cand.end > last.end {
                    last.end = cand.end;
                    if cand.priority < last.priority {
                        last.kind = cand.kind;
                        last.rule_id = cand.rule_id;
                        last.severity = cand.severity;
                        last.priority = cand.priority;
                    }
                }
                continue;
            }
        }
        resolved.push(cand);
    }
    resolved
}

fn validate_config(config: &RedactorConfig) -> Result<(), RedactError> {
    if config.token_format != CANONICAL_TOKEN_FORMAT {
        return Err(RedactError::InvalidConfig(format!(
            "token_format must equal '{CANONICAL_TOKEN_FORMAT}' in schema v1 (got '{}')",
            config.token_format
        )));
    }
    if config.max_scan_bytes == 0 {
        return Err(RedactError::InvalidConfig(
            "max_scan_bytes must be greater than 0".to_owned(),
        ));
    }
    if config.max_regex_size_bytes == 0 {
        return Err(RedactError::InvalidConfig(
            "max_regex_size_bytes must be greater than 0".to_owned(),
        ));
    }
    if config.detectors.high_entropy && config.entropy.enabled {
        let e = &config.entropy;
        if e.min_length == 0 || e.min_length > e.max_length {
            return Err(RedactError::InvalidConfig(format!(
                "invalid entropy length bounds: min_length={} max_length={}",
                e.min_length, e.max_length
            )));
        }
        validate_entropy_threshold("entropy.base64_threshold", e.base64_threshold)?;
        validate_entropy_threshold("entropy.hex_threshold", e.hex_threshold)?;
    }
    let mut seen_ids = HashSet::with_capacity(config.custom_rules.len());
    for rule in &config.custom_rules {
        if rule.id.is_empty() {
            return Err(RedactError::InvalidConfig(
                "custom_rules entry has an empty id".to_owned(),
            ));
        }
        if !seen_ids.insert(rule.id.as_str()) {
            return Err(RedactError::InvalidConfig(format!(
                "duplicate custom redaction rule id '{}'",
                rule.id
            )));
        }
        if !SecretKind::is_valid_custom_kind(&rule.kind) {
            return Err(RedactError::InvalidCustomKind {
                rule_id: rule.id.clone(),
                kind: rule.kind.clone(),
            });
        }
        if let Some(min_e) = rule.min_entropy {
            validate_entropy_threshold(&format!("custom_rules[{}].min_entropy", rule.id), min_e)?;
        }
    }
    Ok(())
}

fn validate_entropy_threshold(field: &str, value: f64) -> Result<(), RedactError> {
    if !value.is_finite() || value <= 0.0 || value > 8.0 {
        return Err(RedactError::InvalidConfig(format!(
            "{field} must be finite and in (0.0, 8.0] (got {value})"
        )));
    }
    Ok(())
}

/// Translates simple glob patterns (`**/`, `**`, `*`, `?`) into a bounded linear-time
/// `RegexSet` without introducing extra crate dependencies.
fn compile_path_glob_set(
    globs: &[String],
    max_regex_size_bytes: usize,
) -> Result<Option<RegexSet>, RedactError> {
    if globs.is_empty() {
        return Ok(None);
    }
    let patterns: Vec<String> = globs.iter().map(|g| glob_to_regex(g)).collect();
    let set = RegexSetBuilder::new(&patterns)
        .size_limit(max_regex_size_bytes)
        .dfa_size_limit(max_regex_size_bytes)
        .build()
        .map_err(|err| RedactError::InvalidRegex {
            context: "redaction.allowlist.path_globs".to_owned(),
            reason: err.to_string(),
        })?;
    Ok(Some(set))
}

fn glob_to_regex(glob: &str) -> String {
    let normalized = glob.replace('\\', "/");
    let chars: Vec<char> = normalized.chars().collect();
    let mut out = String::with_capacity(normalized.len() * 2 + 4);
    out.push('^');
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] == '*' {
            if i + 2 < chars.len() && chars[i + 2] == '/' {
                out.push_str("(?:.*/)?");
                i += 3;
            } else {
                out.push_str(".*");
                i += 2;
            }
        } else if chars[i] == '*' {
            out.push_str("[^/]*");
            i += 1;
        } else if chars[i] == '?' {
            out.push_str("[^/]");
            i += 1;
        } else {
            let mut buf = [0u8; 4];
            let s = chars[i].encode_utf8(&mut buf);
            out.push_str(&regex::escape(s));
            i += 1;
        }
    }
    out.push('$');
    out
}

/// Appends `segment` escaped per RFC 6901 JSON Pointer (`~` -> `~0`, `/` -> `~1`).
fn push_json_pointer_escaped(out: &mut String, segment: &str) {
    for ch in segment.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            _ => out.push(ch),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::is_redaction_token;

    fn unsalted_redactor(mut cfg: RedactorConfig) -> Redactor {
        cfg.hash_salt_env = None;
        Redactor::with_salt(cfg, None).expect("compile redactor")
    }

    // Helper: assemble synthetic keys via concatenation so no literal resembles a real secret.
    fn fake_aws_key() -> String {
        ["AK", "IA", "Z9X8C7V6", "B5N4M3K2"].concat()
    }

    fn fake_aws_secret() -> String {
        ["kL9mN2pQ", "4rS6tU8v", "W1xY3zA5", "+bC7dE9f", "/gH2jK4m"].concat()
    }

    fn fake_github_pat() -> String {
        ["gh", "p_", "aB3dE5fG7hI9", "jK1lM3nO5pQ7", "rS9tU1vW3xY5"].concat()
    }

    fn fake_github_fine_grained() -> String {
        [
            "github_",
            "pat_",
            "11ABCDEFGH0123456789ab",
            "_",
            "cdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012345678",
        ]
        .concat()
    }

    fn fake_openai_key() -> String {
        ["sk", "-proj-", "Ab12Cd34Ef56", "Gh78Ij90KlMn", "OpQr"].concat()
    }

    fn fake_anthropic_key() -> String {
        [
            "sk",
            "-ant-",
            "api03-",
            "Zy98Xw76Vu54",
            "Ts32Rq10PoNm",
            "LkJi",
        ]
        .concat()
    }

    fn fake_gcp_key() -> String {
        ["AI", "za", "SyD9x8C7v6B5n4M3k2J1h0G9f8E7d6C5b4A"].concat()
    }

    fn fake_slack_token() -> String {
        [
            "xo",
            "xb-",
            "1234567890",
            "-9876543210",
            "-aBcDeFgHiJkLmNoPqRsTuVwX",
        ]
        .concat()
    }

    fn fake_stripe_key() -> String {
        ["sk_", "live_", "9xK2mP4qR6sT8uV0wX2yZ4aB6cD"].concat()
    }

    fn fake_jwt() -> String {
        // Header: {"alg":"HS256","typ":"JWT"}
        // Payload: {"sub":"user-42","role":"tester"}
        [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiJ1c2VyLTQyIiwicm9sZSI6InRlc3RlciJ9",
            "syntheticSigSegment_1234567890abcdef",
        ]
        .join(".")
    }

    fn fake_pem_block() -> String {
        [
            "-----BEGIN ",
            "RSA PRIVATE KEY-----\n",
            "MIIBOgIBAAJBALeFakeSyntheticBodyLine0123456789+/\n",
            "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ==\n",
            "-----END ",
            "RSA PRIVATE KEY-----",
        ]
        .concat()
    }

    #[test]
    fn detects_all_builtin_secret_families_and_preserves_idempotency() {
        let mut cfg = RedactorConfig::default();
        cfg.detectors.ssn_us = true;
        let redactor = unsalted_redactor(cfg);

        let aws_k = fake_aws_key();
        let aws_s = fake_aws_secret();
        let gh = fake_github_pat();
        let gh_fg = fake_github_fine_grained();
        let oai = fake_openai_key();
        let ant = fake_anthropic_key();
        let gcp = fake_gcp_key();
        let slack = fake_slack_token();
        let stripe = fake_stripe_key();
        let jwt = fake_jwt();
        let pem = fake_pem_block();
        let bearer = ["qR7tY9uI2oP4", "aS6dF8gH0jK3", "lZ5xC"].concat();
        let db_pass = ["pG_s3cr3t", "P4ss!99"].concat();
        let pan = ["4111", "1111", "1111", "1111"].join("-");
        let ssn = ["123", "45", "6789"].join("-");
        let hi_ent = ["9zX8cV7bN6mK5jH4gF3dS2aQ1wE0rT9y"].concat();

        let doc = format!(
            "aws={aws_k}\n\
             aws_secret_access_key={aws_s}\n\
             gh={gh}\n\
             gh_fg={gh_fg}\n\
             oai={oai}\n\
             ant={ant}\n\
             gcp={gcp}\n\
             slack={slack}\n\
             stripe={stripe}\n\
             jwt={jwt}\n\
             {pem}\n\
             Authorization: Bearer {bearer}\n\
             url=postgres://alice:{db_pass}@db.internal:5432/app\n\
             card={pan}\n\
             ssn={ssn}\n\
             client_secret={hi_ent}\n"
        );

        let r1 = redactor.redact_str(&doc).expect("first pass");
        assert!(r1.was_modified);

        for raw in [
            &aws_k, &aws_s, &gh, &gh_fg, &oai, &ant, &gcp, &slack, &stripe, &jwt, &pem, &bearer,
            &db_pass, &pan, &ssn, &hi_ent,
        ] {
            assert!(
                !r1.redacted.contains(raw.as_str()),
                "raw secret leaked into output: kind sample len={}",
                raw.len()
            );
        }

        // Verify expected canonical token kinds appeared.
        for expected_tag in [
            "AWS_ACCESS_KEY",
            "AWS_SECRET_KEY",
            "GITHUB_TOKEN",
            "OPENAI_KEY",
            "ANTHROPIC_KEY",
            "GCP_API_KEY",
            "SLACK_TOKEN",
            "STRIPE_KEY",
            "JWT",
            "PRIVATE_KEY",
            "BEARER_TOKEN",
            "DATABASE_URL",
            "CREDIT_CARD",
            "SSN_US",
            "HIGH_ENTROPY_SECRET",
        ] {
            assert!(
                r1.findings
                    .iter()
                    .any(|f| f.kind.as_token_kind() == expected_tag),
                "missing expected finding kind {expected_tag}; got {:?}",
                r1.findings
                    .iter()
                    .map(|f| f.kind.to_string())
                    .collect::<Vec<_>>()
            );
        }

        for f in &r1.findings {
            assert!(is_redaction_token(&f.replacement));
        }

        // DB host remains intact while credentials were replaced.
        assert!(r1.redacted.contains("@db.internal:5432/app"));

        // Strict idempotency on second pass.
        let r2 = redactor.redact_str(&r1.redacted).expect("second pass");
        assert!(!r2.was_modified);
        assert_eq!(r2.findings, []);
        assert_eq!(r2.redacted, r1.redacted);
    }

    #[test]
    fn suppresses_benign_inputs_and_allowlisted_fixtures() {
        let redactor = unsalted_redactor(RedactorConfig::default());
        let ghp_zeros = ["gh", "p_", &"0".repeat(36)].concat();
        let benign = format!(
            "doc_aws=AKIAIOSFODNN7EXAMPLE\n\
             aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n\
             fake_gh={ghp_zeros}\n\
             placeholder=sk-test-placeholder-12345\n\
             slug=sk-navigation-header-component-item\n\
             stripe_pub=pk_live_9xK2mP4qR6sT8uV0wX2yZ4aB6cD\n\
             uuid_secret=550e8400-e29b-41d4-a716-446655440000\n\
             commit=e3b0c44298fc1c149afbf4c8996fb92427ae41e4\n\
             sri_token=sha512-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/\n\
             secret_path=/usr/local/share/AbCdEfGhIjKlMnOpQrStUv/file.txt\n\
             db_no_pass=postgres://readonly@localhost:5432/app\n\
             bad_jwt=eyJub3RfanNvbg.eyJzdWIiOiIxIn0.sig\n\
             default_ssn_off=123-45-6789\n\
             ts=1700000000000\n"
        );
        let res = redactor.redact_str(&benign).expect("scan benign");
        assert!(
            !res.was_modified,
            "unexpected findings on benign input: {:?}",
            res.findings
        );
        assert_eq!(res.redacted, benign);
    }

    #[test]
    fn honors_detector_toggles_and_custom_rules() {
        let mut cfg = RedactorConfig::default();
        cfg.detectors.aws_keys = false;
        cfg.detectors.high_entropy = false;
        cfg.custom_rules.push(CustomRedactionRule {
            id: "custom-acme-internal-token".to_owned(),
            kind: "ACME_INTERNAL_TOKEN".to_owned(),
            regex: r"\bacme_live_[A-Za-z0-9]{32}\b".to_owned(),
            prefilter_literals: vec!["acme_live_".to_owned()],
            min_entropy: Some(3.5),
        });
        let redactor = unsalted_redactor(cfg);

        let aws_k = fake_aws_key();
        let acme = ["acme_", "live_", "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW"].concat();
        let low_ent_acme = ["acme_", "live_", &"a".repeat(32)].concat();

        let text = format!("aws={aws_k} tok={acme} low={low_ent_acme}");
        let res = redactor.redact_str(&text).expect("redact");
        assert!(res.redacted.contains(&aws_k));
        assert!(!res.redacted.contains(&acme));
        assert!(res.redacted.contains(&low_ent_acme));
        assert_eq!(res.findings.len(), 1);
        assert_eq!(
            res.findings[0].kind.as_token_kind(),
            "CUSTOM_ACME_INTERNAL_TOKEN"
        );
        assert_eq!(res.findings[0].rule_id, "custom-acme-internal-token");
    }

    #[test]
    fn fails_closed_on_input_too_large() {
        let cfg = RedactorConfig {
            max_scan_bytes: 32,
            ..RedactorConfig::default()
        };
        let redactor = unsalted_redactor(cfg);
        let err = redactor
            .redact_str(&"x".repeat(33))
            .expect_err("must fail closed");
        assert_eq!(
            err,
            RedactError::InputTooLarge {
                actual_bytes: 33,
                max_bytes: 32,
            }
        );
    }

    #[test]
    fn redact_json_decodes_unicode_escapes_and_uses_key_context() {
        let redactor = unsalted_redactor(RedactorConfig::default());
        // `\u0041` decodes to `A`, forming a synthetic AWS key inside JSON.
        let raw_json = r#"{"params":{"key":"\u0041KIAZ9X8C7V6B5N4M3K2","api_key":"9zX8cV7bN6mK5jH4gF3dS2aQ1wE0rT9y","nested/tilde~key":"safe"}}"#;
        let parsed: Value = serde_json::from_str(raw_json).expect("valid json");

        let (redacted_val, findings) = redactor.redact_json(&parsed).expect("redact json");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].json_path.as_deref(), Some("/params/api_key"));
        assert_eq!(findings[1].json_path.as_deref(), Some("/params/key"));

        let serialized = serde_json::to_string(&redacted_val).expect("re-serialize");
        assert!(!serialized.contains(&fake_aws_key()));
        assert!(!serialized.contains("9zX8cV7bN6mK5jH4gF3dS2aQ1wE0rT9y"));

        // Second pass over JSON is strictly idempotent.
        let (redacted_again, findings2) = redactor.redact_json(&redacted_val).expect("second pass");
        assert_eq!(findings2, []);
        assert_eq!(redacted_again, redacted_val);
    }

    #[test]
    fn bearer_jwt_prefers_jwt_over_generic_bearer() {
        let redactor = unsalted_redactor(RedactorConfig::default());
        let jwt = fake_jwt();
        let text = format!("Authorization: Bearer {jwt}");
        let res = redactor.redact_str(&text).expect("redact");
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.findings[0].kind, SecretKind::Jwt);
        assert!(
            res.redacted
                .starts_with("Authorization: Bearer [REDACTED:JWT:")
        );
    }

    #[test]
    fn rejects_lookaround_custom_regex_and_unknown_config_fields() {
        let mut cfg = RedactorConfig::default();
        cfg.custom_rules.push(CustomRedactionRule {
            id: "bad-lookahead".to_owned(),
            kind: "BAD_RULE".to_owned(),
            regex: r"(?=foo)bar".to_owned(),
            prefilter_literals: vec![],
            min_entropy: None,
        });
        assert!(matches!(
            Redactor::with_salt(cfg, None),
            Err(RedactError::InvalidRegex { .. })
        ));

        let unknown_field_json = serde_json::json!({
            "enabled": true,
            "direction": "both",
            "token_format": "[REDACTED:{kind}:{sha256_8}]",
            "max_scan_bytes": 4_194_304,
            "max_regex_size_bytes": 10_485_760,
            "unexpected_typo": true
        });
        assert!(serde_json::from_value::<RedactorConfig>(unknown_field_json).is_err());
    }

    #[test]
    fn path_allowlist_globs_match_normalized_paths() {
        let redactor = unsalted_redactor(RedactorConfig::default());
        assert!(redactor.is_path_allowlisted("repo/testdata/fake_secrets/aws.env"));
        assert!(redactor.is_path_allowlisted(r"C:\repo\fixtures\mock_keys\test.pem"));
        assert!(!redactor.is_path_allowlisted("repo/src/secrets.rs"));
    }

    #[test]
    fn salted_redactor_changes_digest_prefix() {
        let cfg = RedactorConfig::default();
        let aws_k = fake_aws_key();
        let r_unsalted = Redactor::with_salt(cfg.clone(), None)
            .expect("unsalted")
            .redact_str(&aws_k)
            .expect("redact");
        let r_salted = Redactor::with_salt(cfg, Some(b"local-salt".to_vec()))
            .expect("salted")
            .redact_str(&aws_k)
            .expect("redact");
        assert_ne!(r_unsalted.redacted, r_salted.redacted);
        assert!(is_redaction_token(&r_salted.redacted));
    }

    #[test]
    fn json_depth_limit_fails_closed() {
        let redactor = unsalted_redactor(RedactorConfig::default());
        let mut val = Value::String("ok".to_owned());
        for _ in 0..5 {
            val = Value::Array(vec![val]);
        }
        assert!(matches!(
            redactor.redact_json_with_max_depth(&val, 4),
            Err(RedactError::JsonDepthExceeded { max_depth: 4 })
        ));
    }

    #[test]
    fn config_bridges_example_toml_schema_fields() {
        let full = serde_json::json!({
            "enabled": true,
            "direction": "both",
            "token_format": "[REDACTED:{kind}:{sha256_8}]",
            "hash_salt_env": "AGENTWALL_REDACT_SALT",
            "max_scan_bytes": 4_194_304,
            "max_regex_size_bytes": 10_485_760,
            "detectors": {
                "aws_keys": true,
                "gcp_keys": true,
                "github_tokens": true,
                "openai_keys": true,
                "anthropic_keys": true,
                "slack_tokens": true,
                "stripe_keys": true,
                "jwt_tokens": true,
                "private_keys_pem": true,
                "database_urls": true,
                "generic_bearer_tokens": true,
                "credit_cards_luhn": true,
                "ssn_us": false,
                "high_entropy": true
            },
            "entropy": {
                "enabled": true,
                "min_length": 20,
                "max_length": 256,
                "base64_threshold": 4.5,
                "hex_threshold": 3.2,
                "require_secret_context": true,
                "context_window_bytes": 64
            },
            "allowlist": {
                "literal_values": [
                    "AKIAIOSFODNN7EXAMPLE",
                    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
                ],
                "regexes": [
                    "^ghp_0{36}$",
                    "^sk-test-placeholder-[0-9]+$"
                ],
                "path_globs": [
                    "**/testdata/fake_secrets/**",
                    "**/fixtures/mock_keys/**"
                ]
            },
            "custom_rules": [
                {
                    "id": "custom-acme-internal-token",
                    "kind": "ACME_INTERNAL_TOKEN",
                    "regex": "\\bacme_live_[A-Za-z0-9]{32}\\b",
                    "prefilter_literals": ["acme_live_"],
                    "min_entropy": 3.5
                }
            ]
        });
        let cfg: RedactorConfig = serde_json::from_value(full).expect("bridge full config");
        assert!(Redactor::with_salt(cfg, None).is_ok());

        // Verify omitted optional fields (as emitted with `skip_serializing_if`) deserialize cleanly.
        let minimal = serde_json::json!({
            "enabled": true,
            "direction": "outbound",
            "token_format": "[REDACTED:{kind}:{sha256_8}]",
            "max_scan_bytes": 4_194_304,
            "max_regex_size_bytes": 10_485_760,
            "detectors": serde_json::to_value(DetectorsConfig::default()).expect("ser"),
            "entropy": serde_json::to_value(EntropyConfig::default()).expect("ser"),
            "allowlist": {}
        });
        let min_cfg: RedactorConfig = serde_json::from_value(minimal).expect("bridge minimal");
        assert_eq!(min_cfg.hash_salt_env, None);
        assert_eq!(min_cfg.allowlist.literal_values, Vec::<String>::new());
        assert_eq!(min_cfg.custom_rules, vec![]);
    }

    #[test]
    fn trailing_equals_before_redacted_token_stays_idempotent() {
        let redactor = unsalted_redactor(RedactorConfig::default());
        // Regression from proptest: `=` followed by a redacted token must not be absorbed
        // as base64 padding on pass 2 and push a borderline token over the entropy threshold.
        let sample = [
            "password=acme_live_H23fcB0C30CI1nDfDgaA0oEj=",
            "AK",
            "IA00A0A00AAA00A0AA",
        ]
        .concat();
        let r1 = redactor.redact_str(&sample).expect("pass 1");
        let r2 = redactor.redact_str(&r1.redacted).expect("pass 2");
        assert!(!r2.was_modified);
        assert_eq!(r2.findings, []);
        assert_eq!(r2.redacted, r1.redacted);
    }
}
