use agentwall_core::{AuditSeverity, Decision, Direction};
use serde::{Deserialize, Serialize};

/// Supported `agentwall.toml` schema version.
pub const POLICY_SCHEMA_VERSION: u32 = 1;

/// Canonical v1 redaction replacement token template (`INV-04`).
pub const CANONICAL_TOKEN_FORMAT: &str = "[REDACTED:{kind}:{sha256_8}]";

/// Default maximum MCP JSON-RPC frame size in bytes (16 MiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum scanned payload segment size in bytes (4 MiB).
pub const DEFAULT_MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum compiled NFA/DFA regex size in bytes (10 MiB).
pub const DEFAULT_MAX_REGEX_SIZE_BYTES: usize = 10 * 1024 * 1024;

/// Minimum allowed byte bound for `max_scan_bytes`, `max_frame_bytes`, and `max_body_bytes`.
pub const MIN_SIZE_BOUND_BYTES: usize = 1024;

/// Root configuration structure corresponding 1:1 to `examples/agentwall.toml` (`version = 1`).
///
/// Every configuration struct uses `#[serde(deny_unknown_fields)]` so typos or unrecognized keys
/// fail closed at load time (`INV-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Policy schema version (must equal `1`).
    pub version: u32,
    /// Fail-closed baseline fallback decisions when no rule matches.
    pub defaults: DefaultsConfig,
    /// Interactive controlling-TTY approval gate configuration.
    #[serde(default)]
    pub approval: ApprovalConfig,
    /// Tamper-evident SQLite WAL hash-chained audit configuration.
    #[serde(default)]
    pub audit: AuditConfig,
    /// Transparent JSON-RPC 2.0 MCP proxy settings and `[[mcp.rules]]`.
    #[serde(default)]
    pub mcp: McpConfig,
    /// Shell command guard settings and `[[shell.rules]]`.
    #[serde(default)]
    pub shell: ShellConfig,
    /// Zero-ReDoS secret/PII scanner and redaction configuration (`[redaction]`).
    #[serde(default)]
    pub redaction: RedactionConfig,
    /// Tool-poisoning and indirect prompt-injection heuristic configuration (`[injection_guard]`).
    #[serde(default)]
    pub injection_guard: InjectionGuardConfig,
    /// Cross-platform OS sandbox wrapper configuration (`[sandbox]`).
    #[serde(default)]
    pub sandbox: SandboxConfig,
}

/// `[defaults]` — fail-closed baseline verdicts when no explicit rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    /// Fallback decision for MCP operations (`tools/call`, `resources/read`, `prompts/get`).
    pub mcp_action: Decision,
    /// Fallback decision for `agentwall run -- <cmd>` shell executions.
    pub shell_action: Decision,
    /// Fallback when a rule evaluates to `ask` with no interactive TTY attached.
    /// Schema v1 restricts this strictly to `deny` (`INV-01`).
    #[serde(default)]
    pub headless_ask_fallback: Decision,
    /// Fallback when a policy matcher or redactor encounters a runtime error.
    /// Schema v1 restricts this strictly to `deny` (`INV-01`).
    #[serde(default)]
    pub on_policy_error: Decision,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            mcp_action: Decision::Ask,
            shell_action: Decision::Ask,
            headless_ask_fallback: Decision::Deny,
            on_policy_error: Decision::Deny,
        }
    }
}

/// Controlling terminal acquisition mode for `[approval].tty_mode`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TtyMode {
    /// Open `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows); fall back on absence.
    #[default]
    Auto,
    /// Require a controlling TTY at startup; abort if unavailable.
    TtyOnly,
    /// Never prompt interactively; treat every `ask` verdict as `deny`.
    HeadlessDeny,
}

/// `[approval]` — interactive TUI approval gate configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalConfig {
    /// Seconds to wait for operator input before failing closed to `deny`.
    #[serde(default = "default_approval_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Controlling terminal acquisition mode.
    #[serde(default)]
    pub tty_mode: TtyMode,
    /// Strip ANSI escapes, control chars, and Unicode bidi controls in TUI previews (`INV-10`).
    #[serde(default = "default_true")]
    pub sanitize_terminal_escapes: bool,
    /// Maximum bytes of untrusted preview rendered in the approval TUI.
    #[serde(default = "default_max_preview_bytes")]
    pub max_preview_bytes: usize,
    /// Allow operator to remember identical approvals in memory for the current session.
    #[serde(default = "default_true")]
    pub allow_session_remember: bool,
    /// Require explicit confirmation for `high` or `critical` severity rules.
    #[serde(default = "default_true")]
    pub require_confirmation_for_high_risk: bool,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            timeout_seconds: default_approval_timeout_seconds(),
            tty_mode: TtyMode::Auto,
            sanitize_terminal_escapes: true,
            max_preview_bytes: default_max_preview_bytes(),
            allow_session_remember: true,
            require_confirmation_for_high_risk: true,
        }
    }
}

/// `[audit]` — tamper-evident hash-chained SQLite audit store configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Enable or disable audit persistence.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Path to SQLite WAL audit database (supports leading `~` expansion at runtime).
    #[serde(default = "default_audit_db_path")]
    pub db_path: String,
    /// Enable SHA-256 hash chaining over canonical sorted-key JSON payloads (`INV-09`).
    #[serde(default = "default_true")]
    pub hash_chain: bool,
    /// Scrub secrets/PII before hashing and persisting audit events (`INV-08`).
    #[serde(default = "default_true")]
    pub redact_before_write: bool,
    /// Optional external checkpoint anchor file path for tail-truncation detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_path: Option<String>,
    /// Update external checkpoint every N audit events (and on graceful shutdown).
    #[serde(default = "default_checkpoint_interval_events")]
    pub checkpoint_interval_events: u64,
    /// Optional environment variable name storing an HMAC-SHA256 checkpoint signing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_key_env: Option<String>,
    /// Store full redacted request/response previews instead of summaries + digest only.
    #[serde(default)]
    pub store_raw_payload_preview: bool,
    /// Maximum bytes retained per audit event payload before truncation and hashing.
    #[serde(default = "default_max_payload_bytes")]
    pub max_payload_bytes: usize,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            db_path: default_audit_db_path(),
            hash_chain: true,
            redact_before_write: true,
            checkpoint_path: Some("~/.local/share/agentwall/audit.checkpoint.json".to_owned()),
            checkpoint_interval_events: default_checkpoint_interval_events(),
            hmac_key_env: Some("AGENTWALL_AUDIT_HMAC_KEY".to_owned()),
            store_raw_payload_preview: false,
            max_payload_bytes: default_max_payload_bytes(),
        }
    }
}

/// `tools/list` SHA-256 schema-pinning mode (`INV-07`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolPinningMode {
    /// Do not pin tool definitions.
    Off,
    /// Log/audit schema changes without blocking.
    Warn,
    /// Record digest on first observation and trigger `on_tool_pin_mismatch` on mutation.
    #[default]
    PinOnFirstUse,
    /// Block any tool not pre-registered in `tool_pin_store_path`.
    RequirePinned,
}

/// Action taken when a pinned MCP tool schema mutates (`INV-07`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolPinMismatchAction {
    /// Block the mutated tool (fail-closed default).
    #[default]
    Deny,
    /// Prompt operator interactively via controlling TTY.
    Ask,
    /// Emit an audit warning without blocking.
    Warn,
}

/// Direction selector for `[[mcp.rules]]` (`request`, `response`, or `both`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpRuleDirection {
    /// Outbound request (`agent -> MCP server`).
    Request,
    /// Inbound response (`MCP server -> agent`).
    Response,
    /// Both request and response (wildcard on the direction axis).
    #[default]
    Both,
}

impl McpRuleDirection {
    /// Converts this schema direction to [`agentwall_core::Direction`].
    pub const fn to_core_direction(self) -> Direction {
        match self {
            Self::Request => Direction::Outbound,
            Self::Response => Direction::Inbound,
            Self::Both => Direction::Both,
        }
    }
}

/// `[mcp.http]` — Streamable HTTP and legacy SSE transport security settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpHttpConfig {
    /// Socket address to bind (loopback recommended by default).
    #[serde(default = "default_http_bind_address")]
    pub bind_address: String,
    /// Validate HTTP `Origin` and `Host` headers against DNS rebinding.
    #[serde(default = "default_true")]
    pub require_origin_check: bool,
    /// Permitted `Origin` header values when `require_origin_check` is enabled.
    #[serde(default = "default_allowed_origins")]
    pub allowed_origins: Vec<String>,
    /// Maximum HTTP request/response body size in bytes.
    #[serde(default = "default_max_frame_bytes")]
    pub max_body_bytes: usize,
}

impl Default for McpHttpConfig {
    fn default() -> Self {
        Self {
            bind_address: default_http_bind_address(),
            require_origin_check: true,
            allowed_origins: default_allowed_origins(),
            max_body_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }
}

/// `[mcp]` — transparent JSON-RPC 2.0 MCP proxy configuration and rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    /// Hard upper bound on a single JSON-RPC 2.0 frame in bytes (`INV-05`).
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
    /// Maximum JSON nesting depth accepted during frame parsing and argument traversal.
    #[serde(default = "default_max_json_depth")]
    pub max_json_depth: usize,
    /// Per-request timeout in seconds for upstream MCP server responses.
    #[serde(default = "default_request_timeout_seconds")]
    pub request_timeout_seconds: u64,
    /// Maximum concurrent pending requests tracked in the ID correlation table (`INV-06`).
    #[serde(default = "default_max_inflight_requests")]
    pub max_inflight_requests: usize,
    /// Forward raw bytes untouched for unmodified `allow` frames (`INV-05`).
    #[serde(default = "default_true")]
    pub passthrough_unmodified_bytes: bool,
    /// `tools/list` schema pinning strategy (`INV-07`).
    #[serde(default)]
    pub tool_pinning: ToolPinningMode,
    /// Path to persistent JSON lockfile of approved tool schema SHA-256 digests.
    #[serde(default = "default_tool_pin_store_path")]
    pub tool_pin_store_path: String,
    /// Action taken on tool schema pin mismatch.
    #[serde(default)]
    pub on_tool_pin_mismatch: ToolPinMismatchAction,
    /// Drop and audit unsolicited JSON-RPC responses (`INV-06`).
    #[serde(default = "default_true")]
    pub drop_unsolicited_responses: bool,
    /// Optional server allowlist (empty permits any server not in `denied_servers`).
    #[serde(default)]
    pub allowed_servers: Vec<String>,
    /// Explicit server blocklist (always overrides `allowed_servers`).
    #[serde(default)]
    pub denied_servers: Vec<String>,
    /// Streamable HTTP and legacy SSE transport security settings.
    #[serde(default)]
    pub http: McpHttpConfig,
    /// Declarative MCP policy rules (`[[mcp.rules]]`).
    #[serde(default)]
    pub rules: Vec<McpRule>,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_json_depth: default_max_json_depth(),
            request_timeout_seconds: default_request_timeout_seconds(),
            max_inflight_requests: default_max_inflight_requests(),
            passthrough_unmodified_bytes: true,
            tool_pinning: ToolPinningMode::PinOnFirstUse,
            tool_pin_store_path: default_tool_pin_store_path(),
            on_tool_pin_mismatch: ToolPinMismatchAction::Deny,
            drop_unsolicited_responses: true,
            allowed_servers: Vec::new(),
            denied_servers: Vec::new(),
            http: McpHttpConfig::default(),
            rules: Vec::new(),
        }
    }
}

/// `[[mcp.rules]]` — declarative policy rule for MCP operations.
///
/// Distinct matcher fields are combined with logical AND; elements inside any list field
/// are combined with logical OR. Empty list fields act as wildcards on their axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpRule {
    /// Globally unique rule identifier.
    pub id: String,
    /// Optional human-readable explanation displayed in approval UI and audit logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Enforcement decision when this rule matches.
    pub action: Decision,
    /// Risk severity label (`info`, `low`, `medium`, `high`, `critical`).
    #[serde(default)]
    pub severity: AuditSeverity,
    /// Direction axis (`request`, `response`, or `both`).
    #[serde(default)]
    pub direction: McpRuleDirection,
    /// Exact JSON-RPC method names (e.g., `tools/call`, `resources/read`, `prompts/get`).
    #[serde(default)]
    pub methods: Vec<String>,
    /// Glob patterns matched against the MCP server identifier.
    #[serde(default)]
    pub servers: Vec<String>,
    /// Glob patterns matched against MCP tool names.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Glob patterns matched against MCP prompt names.
    #[serde(default)]
    pub prompts: Vec<String>,
    /// Glob patterns matched against normalized resource URIs (`normalize_file_uri`).
    #[serde(default)]
    pub resource_uri_globs: Vec<String>,
    /// Glob patterns matched against JSON argument object keys (also scopes `arg_path_globs`
    /// and `arg_regexes` when specified).
    #[serde(default)]
    pub arg_keys: Vec<String>,
    /// Glob patterns matched against lexically normalized argument paths (`normalize_path`).
    #[serde(default)]
    pub arg_path_globs: Vec<String>,
    /// Linear-time regex patterns matched against JSON argument string values.
    #[serde(default)]
    pub arg_regexes: Vec<String>,
}

impl McpRule {
    /// Returns `true` if at least one match selector list is non-empty.
    pub fn has_any_selector(&self) -> bool {
        !self.methods.is_empty()
            || !self.servers.is_empty()
            || !self.tools.is_empty()
            || !self.prompts.is_empty()
            || !self.resource_uri_globs.is_empty()
            || !self.arg_keys.is_empty()
            || !self.arg_path_globs.is_empty()
            || !self.arg_regexes.is_empty()
    }
}

/// Command parsing strategy for `[shell].parse_mode`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellParseMode {
    /// Structured AST/tokenizer command parsing.
    #[default]
    AstTokenizer,
}

/// `[shell]` — command guard configuration for `agentwall run -- <cmd>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellConfig {
    /// Enable shell command evaluation (when `false`, shell commands fail closed to `deny`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Shell parser mode.
    #[serde(default)]
    pub parse_mode: ShellParseMode,
    /// Flag and elevate shell smuggling vectors (`sh -c`, `eval`, `$(...)`, encoded commands).
    #[serde(default = "default_true")]
    pub block_shell_smuggling: bool,
    /// Lexically normalize paths prior to matching `path_globs`.
    #[serde(default = "default_true")]
    pub normalize_paths: bool,
    /// Maximum accepted shell command-line byte length (oversized commands fail closed).
    #[serde(default = "default_max_command_bytes")]
    pub max_command_bytes: usize,
    /// Declarative shell guard rules (`[[shell.rules]]`).
    #[serde(default)]
    pub rules: Vec<ShellRule>,
}

impl Default for ShellConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            parse_mode: ShellParseMode::AstTokenizer,
            block_shell_smuggling: true,
            normalize_paths: true,
            max_command_bytes: default_max_command_bytes(),
            rules: Vec::new(),
        }
    }
}

/// `[[shell.rules]]` — declarative policy rule for shell commands.
///
/// Distinct matcher fields are combined with logical AND; elements inside list fields are
/// combined with logical OR. Empty list fields and `pipe_to_shell = false` act as wildcards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellRule {
    /// Globally unique rule identifier.
    pub id: String,
    /// Optional human-readable explanation displayed in approval UI and audit logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Enforcement decision when this rule matches.
    pub action: Decision,
    /// Risk severity label (`info`, `low`, `medium`, `high`, `critical`).
    #[serde(default)]
    pub severity: AuditSeverity,
    /// Glob patterns matched against normalized lowercase executable basenames (`normalize_command_name`).
    #[serde(default)]
    pub executables: Vec<String>,
    /// Linear-time regex patterns matched against the command line string.
    #[serde(default)]
    pub command_regexes: Vec<String>,
    /// Glob patterns matched against lexically normalized command/argument paths.
    #[serde(default)]
    pub path_globs: Vec<String>,
    /// When `true`, matches only commands flagged as piping payloads directly into a shell.
    #[serde(default)]
    pub pipe_to_shell: bool,
}

impl ShellRule {
    /// Returns `true` if at least one match selector is active.
    pub fn has_any_selector(&self) -> bool {
        !self.executables.is_empty()
            || !self.command_regexes.is_empty()
            || !self.path_globs.is_empty()
            || self.pipe_to_shell
    }
}

/// `[redaction]` — zero-ReDoS secret/PII scanner configuration.
///
/// Field names and `snake_case` enum representations intentionally match `examples/agentwall.toml`
/// and `agentwall-redact::RedactorConfig` 1:1 so the CLI can bridge via `serde_json::to_value`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionConfig {
    /// Enable global secret and PII scanning.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Traffic direction scanned (`outbound`, `inbound`, or `both`).
    #[serde(default = "default_direction_both")]
    pub direction: Direction,
    /// Canonical replacement token template (must equal `[REDACTED:{kind}:{sha256_8}]` in v1).
    #[serde(default = "default_token_format")]
    pub token_format: String,
    /// Optional environment variable name providing a local digest salt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_salt_env: Option<String>,
    /// Hard upper bound in bytes per scanned string segment (fails closed above cap).
    #[serde(default = "default_max_scan_bytes")]
    pub max_scan_bytes: usize,
    /// Upper bound in bytes for compiled NFA/DFA size of linear-time regex patterns.
    #[serde(default = "default_max_regex_size_bytes")]
    pub max_regex_size_bytes: usize,
    /// Built-in secret and PII detector toggles.
    #[serde(default)]
    pub detectors: RedactionDetectorsConfig,
    /// Context-aware Shannon entropy detector configuration.
    #[serde(default)]
    pub entropy: RedactionEntropyConfig,
    /// Allowlist exemptions for known synthetic/fixture values.
    #[serde(default)]
    pub allowlist: RedactionAllowlistConfig,
    /// Organization-specific custom linear-time secret detectors.
    #[serde(default)]
    pub custom_rules: Vec<CustomRedactionRule>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            direction: Direction::Both,
            token_format: default_token_format(),
            hash_salt_env: None,
            max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
            max_regex_size_bytes: DEFAULT_MAX_REGEX_SIZE_BYTES,
            detectors: RedactionDetectorsConfig::default(),
            entropy: RedactionEntropyConfig::default(),
            allowlist: RedactionAllowlistConfig::default(),
            custom_rules: Vec::new(),
        }
    }
}

/// `[redaction.detectors]` — toggles for built-in zero-ReDoS secret/PII detectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionDetectorsConfig {
    /// Detect AWS access and secret keys.
    #[serde(default = "default_true")]
    pub aws_keys: bool,
    /// Detect Google Cloud Platform API keys.
    #[serde(default = "default_true")]
    pub gcp_keys: bool,
    /// Detect GitHub personal/app/OAuth access tokens.
    #[serde(default = "default_true")]
    pub github_tokens: bool,
    /// Detect `OpenAI` API keys.
    #[serde(default = "default_true")]
    pub openai_keys: bool,
    /// Detect Anthropic API keys.
    #[serde(default = "default_true")]
    pub anthropic_keys: bool,
    /// Detect Slack tokens.
    #[serde(default = "default_true")]
    pub slack_tokens: bool,
    /// Detect Stripe live/restricted API keys.
    #[serde(default = "default_true")]
    pub stripe_keys: bool,
    /// Detect JSON Web Tokens (JWTs).
    #[serde(default = "default_true")]
    pub jwt_tokens: bool,
    /// Detect PEM-encoded private key blocks.
    #[serde(default = "default_true")]
    pub private_keys_pem: bool,
    /// Detect database connection URLs containing embedded credentials.
    #[serde(default = "default_true")]
    pub database_urls: bool,
    /// Detect generic `Authorization: Bearer` tokens.
    #[serde(default = "default_true")]
    pub generic_bearer_tokens: bool,
    /// Detect Luhn-valid payment card numbers (PANs).
    #[serde(default = "default_true")]
    pub credit_cards_luhn: bool,
    /// Detect US Social Security Numbers (disabled by default to minimize false positives).
    #[serde(default)]
    pub ssn_us: bool,
    /// Detect context-qualified high-entropy secrets.
    #[serde(default = "default_true")]
    pub high_entropy: bool,
}

impl Default for RedactionDetectorsConfig {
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

/// `[redaction.entropy]` — context-aware Shannon entropy scanner settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionEntropyConfig {
    /// Enable Shannon entropy detection.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Minimum candidate token length in bytes.
    #[serde(default = "default_entropy_min_length")]
    pub min_length: usize,
    /// Maximum candidate token length in bytes.
    #[serde(default = "default_entropy_max_length")]
    pub max_length: usize,
    /// Minimum Shannon entropy threshold (bits/byte, `0.0 < threshold <= 8.0`) for base64-like tokens.
    #[serde(default = "default_base64_threshold")]
    pub base64_threshold: f64,
    /// Minimum Shannon entropy threshold (bits/byte, `0.0 < threshold <= 8.0`) for hex tokens.
    #[serde(default = "default_hex_threshold")]
    pub hex_threshold: f64,
    /// Require nearby secret-assignment keywords to suppress generic hashes/UUIDs.
    #[serde(default = "default_true")]
    pub require_secret_context: bool,
    /// Byte window scanned around a candidate token for secret context keywords.
    #[serde(default = "default_context_window_bytes")]
    pub context_window_bytes: usize,
}

impl Default for RedactionEntropyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_length: default_entropy_min_length(),
            max_length: default_entropy_max_length(),
            base64_threshold: default_base64_threshold(),
            hex_threshold: default_hex_threshold(),
            require_secret_context: true,
            context_window_bytes: default_context_window_bytes(),
        }
    }
}

/// `[redaction.allowlist]` — false-positive suppression rules for known fixtures/examples.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionAllowlistConfig {
    /// Exact literal strings excluded from redaction.
    #[serde(default)]
    pub literal_values: Vec<String>,
    /// Linear-time regex patterns excluded from redaction.
    #[serde(default)]
    pub regexes: Vec<String>,
    /// Normalized path globs excluded from redaction.
    #[serde(default)]
    pub path_globs: Vec<String>,
}

/// `[[redaction.custom_rules]]` — user-defined linear-time secret detector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRedactionRule {
    /// Globally unique rule identifier.
    pub id: String,
    /// Uppercase kind matching `^[A-Z][A-Z0-9_]{1,48}$` (emits `CUSTOM_<KIND>` token kind).
    pub kind: String,
    /// Linear-time finite-automata regex pattern.
    pub regex: String,
    /// Optional literal prefixes fed into the `aho-corasick` prefilter.
    #[serde(default)]
    pub prefilter_literals: Vec<String>,
    /// Optional minimum Shannon entropy filter (`0.0 < min_entropy <= 8.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_entropy: Option<f64>,
}

/// Operating mode for `[injection_guard].mode`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionGuardMode {
    /// Disable prompt-injection heuristics.
    Off,
    /// Deterministic linear-time heuristic scanning (defense-in-depth).
    #[default]
    Heuristic,
}

/// Heuristic rulepack sensitivity level for `[injection_guard].sensitivity`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionSensitivity {
    /// Only high-confidence patterns trigger.
    Low,
    /// Balanced precision/recall baseline.
    #[default]
    Balanced,
    /// Aggressive heuristic matching.
    High,
}

/// `[injection_guard]` — tool-poisoning and indirect prompt-injection heuristic configuration.
///
/// Field names and `snake_case` enum representations intentionally match `examples/agentwall.toml`
/// and `agentwall-redact::InjectionGuardConfig` 1:1 so the CLI can bridge via `serde_json::to_value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InjectionGuardConfig {
    /// Enable heuristic tool-poisoning and prompt-injection scanning.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Heuristic operating mode (`off` or `heuristic`).
    #[serde(default)]
    pub mode: InjectionGuardMode,
    /// Decision when `tools/list` metadata triggers tool-poisoning heuristics.
    #[serde(default)]
    pub tool_poisoning_action: Decision,
    /// Decision when inbound tool/resource/prompt responses trigger injection heuristics.
    #[serde(default = "default_decision_ask")]
    pub response_injection_action: Decision,
    /// Detect and strip invisible Unicode Tag, zero-width, and bidi override characters.
    #[serde(default = "default_true")]
    pub strip_invisible_unicode: bool,
    /// Strip or quarantine flagged injection spans when a response proceeds.
    #[serde(default = "default_true")]
    pub sanitize_flagged_responses: bool,
    /// Heuristic rulepack sensitivity (`low`, `balanced`, or `high`).
    #[serde(default)]
    pub sensitivity: InjectionSensitivity,
    /// Optional additional linear-time regex patterns for domain-specific attacks.
    #[serde(default)]
    pub custom_patterns: Vec<String>,
}

impl Default for InjectionGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: InjectionGuardMode::Heuristic,
            tool_poisoning_action: Decision::Deny,
            response_injection_action: Decision::Ask,
            strip_invisible_unicode: true,
            sanitize_flagged_responses: true,
            sensitivity: InjectionSensitivity::Balanced,
            custom_patterns: Vec::new(),
        }
    }
}

/// Linux sandbox backend selection (`[sandbox.linux].backend`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxSandboxBackend {
    /// Automatically choose strongest available backend.
    #[default]
    Auto,
    /// Bubblewrap (`bwrap`) user/mount/PID/IPC/network namespaces.
    Bwrap,
    /// Linux Landlock LSM filesystem confinement.
    Landlock,
    /// Combine Bubblewrap namespaces with Landlock LSM.
    BwrapAndLandlock,
}

/// macOS sandbox backend selection (`[sandbox.macos].backend`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacOsSandboxBackend {
    /// Seatbelt (`sandbox-exec`) profile generator.
    #[default]
    Seatbelt,
    /// Disable macOS-specific sandbox enforcement.
    None,
}

/// Windows sandbox backend selection (`[sandbox.windows].backend`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsSandboxBackend {
    /// Win32 Job Object process-tree containment and restricted token wrapper.
    #[default]
    JobObject,
    /// Disable Windows-specific sandbox wrapper.
    None,
}

/// `[sandbox.linux]` — Linux-specific isolation settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxSandboxConfig {
    /// Selected Linux isolation backend.
    #[serde(default)]
    pub backend: LinuxSandboxBackend,
    /// Path or executable name for `bwrap`.
    #[serde(default = "default_bwrap_path")]
    pub bwrap_path: String,
    /// Unshare network namespace (must be `true` whenever `[sandbox].allow_network = false`).
    #[serde(default = "default_true")]
    pub unshare_net: bool,
    /// Unshare PID namespace.
    #[serde(default = "default_true")]
    pub unshare_pid: bool,
    /// Unshare IPC namespace.
    #[serde(default = "default_true")]
    pub unshare_ipc: bool,
    /// Terminate child tree if parent `agentwall` process exits.
    #[serde(default = "default_true")]
    pub die_with_parent: bool,
    /// Minimum required Landlock ABI revision.
    #[serde(default = "default_landlock_abi_min")]
    pub landlock_abi_min: u32,
}

impl Default for LinuxSandboxConfig {
    fn default() -> Self {
        Self {
            backend: LinuxSandboxBackend::Auto,
            bwrap_path: default_bwrap_path(),
            unshare_net: true,
            unshare_pid: true,
            unshare_ipc: true,
            die_with_parent: true,
            landlock_abi_min: default_landlock_abi_min(),
        }
    }
}

/// `[sandbox.macos]` — macOS-specific Seatbelt isolation settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacOsSandboxConfig {
    /// Selected macOS isolation backend.
    #[serde(default)]
    pub backend: MacOsSandboxBackend,
    /// Path to `sandbox-exec`.
    #[serde(default = "default_sandbox_exec_path")]
    pub sandbox_exec_path: String,
    /// Explicit acknowledgement of Apple's formal deprecation of `sandbox-exec`.
    #[serde(default = "default_true")]
    pub acknowledge_apple_deprecation: bool,
    /// Deny outbound networking (must be `true` whenever `[sandbox].allow_network = false`).
    #[serde(default = "default_true")]
    pub deny_network_outbound: bool,
    /// Allowed Mach service lookup names inside Seatbelt profile.
    #[serde(default)]
    pub allow_mach_lookup: Vec<String>,
}

impl Default for MacOsSandboxConfig {
    fn default() -> Self {
        Self {
            backend: MacOsSandboxBackend::Seatbelt,
            sandbox_exec_path: default_sandbox_exec_path(),
            acknowledge_apple_deprecation: true,
            deny_network_outbound: true,
            allow_mach_lookup: Vec::new(),
        }
    }
}

/// `[sandbox.windows]` — Windows Job Object wrapper settings (`INV-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsSandboxConfig {
    /// Selected Windows wrapper backend.
    #[serde(default)]
    pub backend: WindowsSandboxBackend,
    /// Assign `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` to reap child process trees.
    #[serde(default = "default_true")]
    pub kill_on_job_close: bool,
    /// Drop elevated privileges via `CreateRestrictedToken` where supported.
    #[serde(default = "default_true")]
    pub restricted_token: bool,
    /// Emit explicit disclosure that Windows Job Objects lack kernel MAC FS/network isolation.
    #[serde(default = "default_true")]
    pub warn_no_kernel_fs_isolation: bool,
}

impl Default for WindowsSandboxConfig {
    fn default() -> Self {
        Self {
            backend: WindowsSandboxBackend::JobObject,
            kill_on_job_close: true,
            restricted_token: true,
            warn_no_kernel_fs_isolation: true,
        }
    }
}

/// `[sandbox]` — cross-platform OS isolation wrapper settings (`INV-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxConfig {
    /// Enable OS sandbox wrapper.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Fail closed on platforms unable to enforce kernel MAC filesystem isolation.
    #[serde(default)]
    pub require_kernel_isolation: bool,
    /// Allow outbound network access inside the sandbox.
    #[serde(default)]
    pub allow_network: bool,
    /// Host paths mounted read-only into the sandbox.
    #[serde(default)]
    pub read_only_paths: Vec<String>,
    /// Host paths mounted writable inside the sandbox.
    #[serde(default)]
    pub writable_paths: Vec<String>,
    /// Host paths explicitly masked/denied inside the sandbox.
    #[serde(default)]
    pub denied_paths: Vec<String>,
    /// Clear inherited environment variables before keeping only `env_allowlist`.
    #[serde(default = "default_true")]
    pub env_clear: bool,
    /// Environment variable names preserved when `env_clear = true`.
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    /// Defense-in-depth glob patterns scrubbed from child environments even if `env_clear = false`.
    #[serde(default)]
    pub env_denylist_globs: Vec<String>,
    /// Maximum child memory limit in MiB.
    #[serde(default = "default_max_memory_mb")]
    pub max_memory_mb: u64,
    /// Maximum concurrent child process count.
    #[serde(default = "default_max_processes")]
    pub max_processes: u32,
    /// Maximum command runtime in seconds before termination.
    #[serde(default = "default_sandbox_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Linux-specific sandbox configuration (`[sandbox.linux]`).
    #[serde(default)]
    pub linux: LinuxSandboxConfig,
    /// macOS-specific sandbox configuration (`[sandbox.macos]`).
    #[serde(default)]
    pub macos: MacOsSandboxConfig,
    /// Windows-specific sandbox configuration (`[sandbox.windows]`).
    #[serde(default)]
    pub windows: WindowsSandboxConfig,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            require_kernel_isolation: false,
            allow_network: false,
            read_only_paths: Vec::new(),
            writable_paths: Vec::new(),
            denied_paths: Vec::new(),
            env_clear: true,
            env_allowlist: Vec::new(),
            env_denylist_globs: Vec::new(),
            max_memory_mb: default_max_memory_mb(),
            max_processes: default_max_processes(),
            timeout_seconds: default_sandbox_timeout_seconds(),
            linux: LinuxSandboxConfig::default(),
            macos: MacOsSandboxConfig::default(),
            windows: WindowsSandboxConfig::default(),
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_approval_timeout_seconds() -> u64 {
    60
}

const fn default_max_preview_bytes() -> usize {
    8192
}

fn default_audit_db_path() -> String {
    "~/.local/share/agentwall/audit.db".to_owned()
}

const fn default_checkpoint_interval_events() -> u64 {
    100
}

const fn default_max_payload_bytes() -> usize {
    65536
}

const fn default_max_frame_bytes() -> usize {
    DEFAULT_MAX_FRAME_BYTES
}

const fn default_max_json_depth() -> usize {
    64
}

const fn default_request_timeout_seconds() -> u64 {
    120
}

const fn default_max_inflight_requests() -> usize {
    256
}

fn default_tool_pin_store_path() -> String {
    "~/.local/share/agentwall/tool-pins.json".to_owned()
}

fn default_http_bind_address() -> String {
    "127.0.0.1:8787".to_owned()
}

fn default_allowed_origins() -> Vec<String> {
    vec!["http://127.0.0.1".to_owned(), "http://localhost".to_owned()]
}

const fn default_max_command_bytes() -> usize {
    65536
}

const fn default_direction_both() -> Direction {
    Direction::Both
}

fn default_token_format() -> String {
    CANONICAL_TOKEN_FORMAT.to_owned()
}

const fn default_max_scan_bytes() -> usize {
    DEFAULT_MAX_SCAN_BYTES
}

const fn default_max_regex_size_bytes() -> usize {
    DEFAULT_MAX_REGEX_SIZE_BYTES
}

const fn default_entropy_min_length() -> usize {
    20
}

const fn default_entropy_max_length() -> usize {
    256
}

const fn default_base64_threshold() -> f64 {
    4.5
}

const fn default_hex_threshold() -> f64 {
    3.2
}

const fn default_context_window_bytes() -> usize {
    64
}

const fn default_decision_ask() -> Decision {
    Decision::Ask
}

fn default_bwrap_path() -> String {
    "bwrap".to_owned()
}

const fn default_landlock_abi_min() -> u32 {
    1
}

fn default_sandbox_exec_path() -> String {
    "/usr/bin/sandbox-exec".to_owned()
}

const fn default_max_memory_mb() -> u64 {
    2048
}

const fn default_max_processes() -> u32 {
    64
}

const fn default_sandbox_timeout_seconds() -> u64 {
    300
}
