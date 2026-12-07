#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! CLI subcommand handler and agent presets for `agentwall init`.
//!
//! Generates production-grade, fail-closed `version = 1` `agentwall.toml` policy files tailored
//! to popular AI coding agents (`default`, `claude-code`, `cursor`, `codex`, `windsurf`) along
//! with copy-pasteable MCP proxy and shell-wrapper integration snippets.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use agentwall_policy::CompiledPolicy;
use clap::{Args, ValueEnum};
use serde_json::json;

use crate::exit_codes::{EXIT_CHECK_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR, to_exit_code};

/// Supported AI coding agent presets for `agentwall init`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum InitPreset {
    /// Balanced general-purpose local-first security policy for any MCP or shell agent.
    #[default]
    Default,
    /// Tailored preset for Claude Code (`.mcp.json`, Claude Code tool & CLI conventions).
    ClaudeCode,
    /// Tailored preset for Cursor IDE (`.cursor/mcp.json`, workspace MCP & terminal rules).
    Cursor,
    /// Tailored preset for `OpenAI` Codex CLI (`~/.codex/config.toml`, shell & MCP rules).
    Codex,
    /// Tailored preset for Windsurf IDE (`~/.codeium/windsurf/mcp_config.json`, Cascade rules).
    Windsurf,
}

impl InitPreset {
    /// All supported [`InitPreset`] variants in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::Default,
        Self::ClaudeCode,
        Self::Cursor,
        Self::Codex,
        Self::Windsurf,
    ];

    /// Returns the canonical kebab-case CLI identifier (`default`, `claude-code`, `cursor`,
    /// `codex`, `windsurf`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Windsurf => "windsurf",
        }
    }

    /// Returns a human-readable display name for the target AI coding agent.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Default => "Default (General MCP & Shell Agent)",
            Self::ClaudeCode => "Claude Code",
            Self::Cursor => "Cursor",
            Self::Codex => "Codex CLI",
            Self::Windsurf => "Windsurf",
        }
    }
}

impl fmt::Display for InitPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CLI options for `agentwall init [--preset <name>] [--output <path>] [--force] [--print-snippet-only]`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct InitOptions {
    /// Agent preset template to generate.
    #[arg(long, value_enum, default_value_t = InitPreset::Default)]
    pub preset: InitPreset,
    /// Destination path for the generated `agentwall.toml` policy file.
    #[arg(
        long,
        short = 'o',
        value_name = "PATH",
        default_value = "agentwall.toml"
    )]
    pub output: PathBuf,
    /// Overwrite an existing policy file at `--output` instead of failing closed.
    #[arg(long)]
    pub force: bool,
    /// Print only the integration snippet to stdout without writing a policy file.
    #[arg(long)]
    pub print_snippet_only: bool,
}

impl Default for InitOptions {
    fn default() -> Self {
        Self {
            preset: InitPreset::Default,
            output: PathBuf::from("agentwall.toml"),
            force: false,
            print_snippet_only: false,
        }
    }
}

/// Generates a richly commented, production-grade `version = 1` `agentwall.toml` policy
/// tailored to `preset`.
///
/// Every generated preset satisfies `#[serde(deny_unknown_fields)]` and passes
/// [`CompiledPolicy::from_toml_str`] with zero errors and zero validation warnings.
pub fn generate_preset_toml(preset: InitPreset) -> String {
    let header = preset_header_comment(preset);
    let mcp_rules = preset_mcp_rules(preset);
    let shell_rules = preset_shell_rules(preset);
    let extra_denied_sandbox_paths = preset_extra_sandbox_denied_paths(preset);

    format!(
        r#"{header}
version = 1

# ------------------------------------------------------------------------------
# [defaults] — Fail-closed baseline verdicts when no explicit rule matches
# ------------------------------------------------------------------------------
[defaults]
mcp_action = "ask"
shell_action = "ask"
# Schema v1 requires fail-closed "deny" on headless timeouts and policy errors (INV-01).
headless_ask_fallback = "deny"
on_policy_error = "deny"

# ------------------------------------------------------------------------------
# [approval] — Interactive controlling-TTY approval gate (INV-10)
# ------------------------------------------------------------------------------
[approval]
timeout_seconds = 60
tty_mode = "auto"
sanitize_terminal_escapes = true
max_preview_bytes = 8192
allow_session_remember = true
require_confirmation_for_high_risk = true

# ------------------------------------------------------------------------------
# [audit] — Tamper-evident hash-chained SQLite WAL audit log (INV-08, INV-09)
# ------------------------------------------------------------------------------
[audit]
enabled = true
db_path = "~/.local/share/agentwall/audit.db"
hash_chain = true
redact_before_write = true
checkpoint_path = "~/.local/share/agentwall/audit.checkpoint.json"
checkpoint_interval_events = 100
hmac_key_env = "AGENTWALL_AUDIT_HMAC_KEY"
store_raw_payload_preview = false
max_payload_bytes = 65536

# ------------------------------------------------------------------------------
# [mcp] — Transparent JSON-RPC 2.0 MCP proxy with SHA-256 schema pinning (INV-07)
# ------------------------------------------------------------------------------
[mcp]
max_frame_bytes = 16777216
max_json_depth = 64
request_timeout_seconds = 120
max_inflight_requests = 256
passthrough_unmodified_bytes = true
tool_pinning = "pin_on_first_use"
tool_pin_store_path = "~/.local/share/agentwall/tool-pins.json"
on_tool_pin_mismatch = "deny"
drop_unsolicited_responses = true
allowed_servers = []
denied_servers = []

[mcp.http]
bind_address = "127.0.0.1:8787"
require_origin_check = true
allowed_origins = ["http://127.0.0.1", "http://localhost"]
max_body_bytes = 16777216

{mcp_rules}

# ------------------------------------------------------------------------------
# [shell] — Pre-execution AST command & smuggling guard (TM-04)
# ------------------------------------------------------------------------------
[shell]
enabled = true
parse_mode = "ast_tokenizer"
block_shell_smuggling = true
normalize_paths = true
max_command_bytes = 65536

{shell_rules}

# ------------------------------------------------------------------------------
# [redaction] — Zero-ReDoS linear-time secret & PII scanner (INV-03, INV-04)
# ------------------------------------------------------------------------------
[redaction]
enabled = true
direction = "both"
token_format = "[REDACTED:{{kind}}:{{sha256_8}}]"
hash_salt_env = "AGENTWALL_REDACT_SALT"
max_scan_bytes = 4194304
max_regex_size_bytes = 10485760

[redaction.detectors]
aws_keys = true
gcp_keys = true
github_tokens = true
openai_keys = true
anthropic_keys = true
slack_tokens = true
stripe_keys = true
jwt_tokens = true
private_keys_pem = true
database_urls = true
generic_bearer_tokens = true
credit_cards_luhn = true
ssn_us = false
high_entropy = true

[redaction.entropy]
enabled = true
min_length = 20
max_length = 256
base64_threshold = 4.5
hex_threshold = 3.2
require_secret_context = true
context_window_bytes = 64

[redaction.allowlist]
literal_values = []
regexes = []
path_globs = [
  "**/testdata/fake_secrets/**",
  "**/fixtures/mock_keys/**",
]

# ------------------------------------------------------------------------------
# [injection_guard] — Defense-in-depth tool-poisoning & prompt-injection scanner
# ------------------------------------------------------------------------------
# Heuristic linear-time layer (not a 100% NLP oracle); hard policy and sandbox
# rules above remain the authoritative security boundary.
[injection_guard]
enabled = true
mode = "heuristic"
tool_poisoning_action = "deny"
response_injection_action = "ask"
strip_invisible_unicode = true
sanitize_flagged_responses = true
sensitivity = "balanced"
custom_patterns = []

# ------------------------------------------------------------------------------
# [sandbox] — Honest cross-platform OS isolation wrapper (INV-11)
# ------------------------------------------------------------------------------
# Platform guarantees:
#   - Linux   : bwrap namespaces + Landlock LSM (KernelEnforced FS/Net/Proc)
#   - macOS   : sandbox-exec Seatbelt profile (KernelEnforced; Apple deprecation noted)
#   - Windows : Job Objects + restricted token + env scrubbing (BestEffortWrapper ONLY;
#               Windows does NOT enforce kernel MAC filesystem or network isolation!)
# Set `require_kernel_isolation = true` to fail closed on platforms without kernel MAC FS isolation.
[sandbox]
enabled = true
require_kernel_isolation = false
allow_network = false
read_only_paths = [
  "/usr",
  "/bin",
  "/lib",
  "/lib64",
  "/etc/ssl/certs",
]
writable_paths = ["."]
denied_paths = [
  "~/.ssh",
  "~/.aws",
  "~/.gnupg",
  "~/.kube",{extra_denied_sandbox_paths}
]
env_clear = true
env_allowlist = [
  "PATH",
  "HOME",
  "USER",
  "USERPROFILE",
  "SYSTEMROOT",
  "COMSPEC",
  "TEMP",
  "TMP",
  "LANG",
  "TERM",
  "RUST_LOG",
]
env_denylist_globs = [
  "*_KEY",
  "*_SECRET",
  "*_TOKEN",
  "*_PASSWORD",
  "AWS_*",
  "OPENAI_*",
  "ANTHROPIC_*",
  "GITHUB_TOKEN",
  "DATABASE_URL",
  "AGENTWALL_AUDIT_HMAC_KEY",
  "AGENTWALL_REDACT_SALT",
]
max_memory_mb = 2048
max_processes = 64
timeout_seconds = 300

[sandbox.linux]
backend = "auto"
bwrap_path = "bwrap"
unshare_net = true
unshare_pid = true
unshare_ipc = true
die_with_parent = true
landlock_abi_min = 1

[sandbox.macos]
backend = "seatbelt"
sandbox_exec_path = "/usr/bin/sandbox-exec"
acknowledge_apple_deprecation = true
deny_network_outbound = true
allow_mach_lookup = [
  "com.apple.system.logger",
  "com.apple.CoreServices.coreservicesd",
]

[sandbox.windows]
backend = "job_object"
kill_on_job_close = true
restricted_token = true
warn_no_kernel_fs_isolation = true
"#
    )
}

/// Generates copy-pasteable one-line CLI commands and host configuration snippets tailored to
/// `preset` and referencing `config_path`.
pub fn generate_integration_snippet(preset: InitPreset, config_path: &Path) -> String {
    let raw_path = config_path.display().to_string();
    let cli_path = quote_cli_arg(&raw_path);

    match preset {
        InitPreset::Default => {
            let mcp_json = render_mcp_servers_json(&raw_path, "filesystem");
            format!(
                "# agentwall integration snippet — {name}\n\
                 #\n\
                 # 1. Wrap any stdio MCP server with agentwall:\n\
                 agentwall mcp --config {cli_path} --server filesystem -- npx -y @modelcontextprotocol/server-filesystem .\n\
                 \n\
                 # 2. Guard shell or agent commands with ShellGuard + OS sandbox:\n\
                 agentwall run --config {cli_path} -- git status\n\
                 \n\
                 # 3. Generic MCP client configuration (`mcp.json`):\n\
                 ```json\n\
                 {mcp_json}\n\
                 ```\n",
                name = preset.display_name()
            )
        }
        InitPreset::ClaudeCode => {
            let mcp_json = render_mcp_servers_json(&raw_path, "filesystem");
            format!(
                "# agentwall integration snippet — Claude Code (`.mcp.json`)\n\
                 #\n\
                 # 1. One-line MCP server registration in Claude Code:\n\
                 claude mcp add filesystem -- agentwall mcp --config {cli_path} --server filesystem -- npx -y @modelcontextprotocol/server-filesystem .\n\
                 \n\
                 # 2. Or paste into project-root `.mcp.json`:\n\
                 ```json\n\
                 {mcp_json}\n\
                 ```\n\
                 \n\
                 # 3. Run shell commands or wrap Claude Code via `agentwall run`:\n\
                 agentwall run --config {cli_path} -- claude\n"
            )
        }
        InitPreset::Cursor => {
            let mcp_json = render_mcp_servers_json(&raw_path, "filesystem");
            format!(
                "# agentwall integration snippet — Cursor (`.cursor/mcp.json`)\n\
                 #\n\
                 # 1. Paste into `.cursor/mcp.json` (workspace) or `~/.cursor/mcp.json` (user):\n\
                 ```json\n\
                 {mcp_json}\n\
                 ```\n\
                 \n\
                 # 2. Direct MCP proxy invocation:\n\
                 agentwall mcp --config {cli_path} --server filesystem -- npx -y @modelcontextprotocol/server-filesystem .\n\
                 \n\
                 # 3. Guard workspace shell commands with `agentwall run`:\n\
                 agentwall run --config {cli_path} -- cargo test\n"
            )
        }
        InitPreset::Codex => {
            let toml_path = escape_toml_basic_string(&raw_path);
            format!(
                "# agentwall integration snippet — OpenAI Codex CLI (`~/.codex/config.toml`)\n\
                 #\n\
                 # 1. Paste into `~/.codex/config.toml`:\n\
                 ```toml\n\
                 [mcp_servers.filesystem]\n\
                 command = \"agentwall\"\n\
                 args = [\n\
                   \"mcp\",\n\
                   \"--config\",\n\
                   \"{toml_path}\",\n\
                   \"--server\",\n\
                   \"filesystem\",\n\
                   \"--\",\n\
                   \"npx\",\n\
                   \"-y\",\n\
                   \"@modelcontextprotocol/server-filesystem\",\n\
                   \".\",\n\
                 ]\n\
                 ```\n\
                 \n\
                 # 2. Direct MCP proxy invocation:\n\
                 agentwall mcp --config {cli_path} --server filesystem -- npx -y @modelcontextprotocol/server-filesystem .\n\
                 \n\
                 # 3. Wrap Codex CLI or guarded shell invocations:\n\
                 agentwall run --config {cli_path} -- codex\n"
            )
        }
        InitPreset::Windsurf => {
            let mcp_json = render_mcp_servers_json(&raw_path, "filesystem");
            format!(
                "# agentwall integration snippet — Windsurf (`~/.codeium/windsurf/mcp_config.json`)\n\
                 #\n\
                 # 1. Paste into `~/.codeium/windsurf/mcp_config.json`:\n\
                 ```json\n\
                 {mcp_json}\n\
                 ```\n\
                 \n\
                 # 2. Direct MCP proxy invocation:\n\
                 agentwall mcp --config {cli_path} --server filesystem -- npx -y @modelcontextprotocol/server-filesystem .\n\
                 \n\
                 # 3. Guard Cascade shell commands with `agentwall run`:\n\
                 agentwall run --config {cli_path} -- cargo test\n"
            )
        }
    }
}

/// Executes `agentwall init`, validating the generated policy before writing it to disk and
/// printing the ready-to-paste agent integration snippet to `stdout`.
///
/// Exit codes:
/// - `0`: Policy file written (or `--print-snippet-only` printed) cleanly.
/// - `2`: Destination already exists without `--force`, or policy self-validation failed.
/// - `1`: Filesystem or stdout I/O error.
pub fn run_init(opts: &InitOptions) -> ExitCode {
    if opts.print_snippet_only {
        let snippet = generate_integration_snippet(opts.preset, &opts.output);
        return write_stdout_block(&snippet);
    }

    if opts.output.is_dir() {
        let _ = writeln!(
            io::stderr(),
            "error: destination path '{}' is a directory; provide a file path such as '{}/agentwall.toml'",
            opts.output.display(),
            opts.output.display()
        );
        return to_exit_code(EXIT_CHECK_FAILED);
    }

    if opts.output.exists() && !opts.force {
        let _ = writeln!(
            io::stderr(),
            "error: policy file already exists at '{}' (re-run with --force to overwrite)",
            opts.output.display()
        );
        return to_exit_code(EXIT_CHECK_FAILED);
    }

    let toml_content = generate_preset_toml(opts.preset);
    let compiled = match CompiledPolicy::from_toml_str(&toml_content) {
        Ok(compiled) => compiled,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "error: generated preset '{}' failed policy self-validation: {err}",
                opts.preset
            );
            return to_exit_code(EXIT_CHECK_FAILED);
        }
    };

    if let Some(parent) = opts.output.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(err) = fs::create_dir_all(parent) {
                let _ = writeln!(
                    io::stderr(),
                    "error: failed to create parent directory '{}': {err}",
                    parent.display()
                );
                return to_exit_code(EXIT_RUNTIME_ERROR);
            }
        }
    }

    let write_res = if opts.force {
        fs::write(&opts.output, toml_content.as_bytes())
    } else {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&opts.output)
            .and_then(|mut file| {
                file.write_all(toml_content.as_bytes())?;
                file.flush()
            })
    };

    if let Err(err) = write_res {
        if err.kind() == io::ErrorKind::AlreadyExists && !opts.force {
            let _ = writeln!(
                io::stderr(),
                "error: policy file already exists at '{}' (re-run with --force to overwrite)",
                opts.output.display()
            );
            return to_exit_code(EXIT_CHECK_FAILED);
        }
        let _ = writeln!(
            io::stderr(),
            "error: failed to write policy file '{}': {err}",
            opts.output.display()
        );
        return to_exit_code(EXIT_RUNTIME_ERROR);
    }

    let report = compiled.validation_report();
    let snippet = generate_integration_snippet(opts.preset, &opts.output);
    let output_summary = format!(
        "Initialized agentwall policy ({preset}) at {path}\n\
         Validated schema v{version}: {total} rules ({mcp} mcp, {shell} shell), {warnings} warnings.\n\n\
         {snippet}",
        preset = opts.preset,
        path = opts.output.display(),
        version = report.version,
        total = report.total_rule_count(),
        mcp = report.mcp_rule_count,
        shell = report.shell_rule_count,
        warnings = report.warnings.len(),
    );

    write_stdout_block(&output_summary)
}

fn write_stdout_block(content: &str) -> ExitCode {
    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout
        .write_all(content.as_bytes())
        .and_then(|()| stdout.flush())
    {
        let _ = writeln!(io::stderr(), "error: failed to write output: {err}");
        return to_exit_code(EXIT_RUNTIME_ERROR);
    }
    to_exit_code(EXIT_OK)
}

fn render_mcp_servers_json(config_path: &str, server_name: &str) -> String {
    let payload = json!({
        "mcpServers": {
            server_name: {
                "command": "agentwall",
                "args": [
                    "mcp",
                    "--config",
                    config_path,
                    "--server",
                    server_name,
                    "--",
                    "npx",
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                    "."
                ]
            }
        }
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned())
}

fn quote_cli_arg(raw: &str) -> String {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'$' | b'`'))
    {
        let escaped = raw.replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        raw.to_owned()
    }
}

fn escape_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

const fn preset_header_comment(preset: InitPreset) -> &'static str {
    match preset {
        InitPreset::Default => {
            "# ==============================================================================\n\
             # agentwall — Default Local-First Policy (Schema Version 1)\n\
             # ==============================================================================\n\
             # Generated by `agentwall init --preset default`.\n\
             # Fail-closed Deny-overrides precedence: DENY > ASK > REDACT > ALLOW."
        }
        InitPreset::ClaudeCode => {
            "# ==============================================================================\n\
             # agentwall — Claude Code Security Policy (Schema Version 1)\n\
             # ==============================================================================\n\
             # Generated by `agentwall init --preset claude-code`.\n\
             # Designed for `.mcp.json` MCP proxying and `agentwall run` shell guarding.\n\
             # Fail-closed Deny-overrides precedence: DENY > ASK > REDACT > ALLOW."
        }
        InitPreset::Cursor => {
            "# ==============================================================================\n\
             # agentwall — Cursor IDE Security Policy (Schema Version 1)\n\
             # ==============================================================================\n\
             # Generated by `agentwall init --preset cursor`.\n\
             # Designed for `.cursor/mcp.json` MCP servers and guarded workspace commands.\n\
             # Fail-closed Deny-overrides precedence: DENY > ASK > REDACT > ALLOW."
        }
        InitPreset::Codex => {
            "# ==============================================================================\n\
             # agentwall — OpenAI Codex CLI Security Policy (Schema Version 1)\n\
             # ==============================================================================\n\
             # Generated by `agentwall init --preset codex`.\n\
             # Designed for `~/.codex/config.toml` MCP servers and terminal command guarding.\n\
             # Fail-closed Deny-overrides precedence: DENY > ASK > REDACT > ALLOW."
        }
        InitPreset::Windsurf => {
            "# ==============================================================================\n\
             # agentwall — Windsurf IDE Security Policy (Schema Version 1)\n\
             # ==============================================================================\n\
             # Generated by `agentwall init --preset windsurf`.\n\
             # Designed for `~/.codeium/windsurf/mcp_config.json` and Cascade command guarding.\n\
             # Fail-closed Deny-overrides precedence: DENY > ASK > REDACT > ALLOW."
        }
    }
}

const fn preset_extra_sandbox_denied_paths(preset: InitPreset) -> &'static str {
    match preset {
        InitPreset::Default => "",
        InitPreset::ClaudeCode => "\n  \"~/.claude\",",
        InitPreset::Cursor => "\n  \"~/.cursor\",",
        InitPreset::Codex => "\n  \"~/.codex\",",
        InitPreset::Windsurf => "\n  \"~/.codeium\",",
    }
}

const fn preset_mcp_rules(preset: InitPreset) -> &'static str {
    match preset {
        InitPreset::Default => {
            r#"[[mcp.rules]]
id = "mcp-deny-sensitive-resources"
description = "Block MCP resource reads targeting host credentials, keys, or .env files"
action = "deny"
severity = "critical"
direction = "request"
methods = ["resources/read"]
resource_uri_globs = [
  "file://**/.ssh",
  "file://**/.ssh/**",
  "file://**/.aws",
  "file://**/.aws/**",
  "file://**/.gnupg",
  "file://**/.gnupg/**",
  "file://**/.kube/config",
  "file://**/.env",
  "file://**/.env.*",
  "file://**/*.pem",
  "file://**/*.key",
  "file:///etc/shadow",
]

[[mcp.rules]]
id = "mcp-deny-secret-file-tool-args"
description = "Block any MCP tool call passing SSH, AWS, Kubernetes, or .env paths as arguments"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
arg_path_globs = [
  "**/.ssh",
  "**/.ssh/**",
  "**/.aws",
  "**/.aws/**",
  "**/.gnupg",
  "**/.gnupg/**",
  "**/.kube/config",
  "**/.env",
  "**/.env.*",
  "**/*.pem",
  "**/*.p12",
]

[[mcp.rules]]
id = "mcp-deny-destructive-sql"
description = "Block destructive SQL DDL/DML statements in database MCP tools"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
tools = ["*sql*", "*query*", "*postgres*", "*mysql*", "*sqlite*", "*db_*"]
arg_regexes = [
  '(?i)\b(drop\s+(table|database|schema)|truncate\s+table)\b',
  '(?i)\bdelete\s+from\s+[a-zA-Z0-9_."`]+\s*(;|$)',
]

[[mcp.rules]]
id = "mcp-ask-high-impact-tools"
description = "Require operator approval for external writes, pushes, network calls, and command execution"
action = "ask"
severity = "high"
direction = "request"
methods = ["tools/call"]
tools = [
  "git_push*",
  "create_pull_request",
  "merge_pull_request",
  "send_email*",
  "post_message*",
  "http_*",
  "fetch*",
  "write_file",
  "delete_*",
  "execute_*",
  "run_command*",
]

[[mcp.rules]]
id = "mcp-redact-tool-responses"
description = "Redact secrets and PII in inbound tool responses before entering LLM context"
action = "redact"
severity = "medium"
direction = "response"
methods = ["tools/call"]
tools = ["*"]

[[mcp.rules]]
id = "mcp-redact-readonly-search-tools"
description = "Allow vetted read and search tools only with mandatory request/response redaction"
action = "redact"
severity = "medium"
direction = "both"
methods = ["tools/call"]
tools = ["read_file", "grep*", "search_*"]

[[mcp.rules]]
id = "mcp-redact-resource-responses"
description = "Redact secrets and PII returned from MCP resources"
action = "redact"
severity = "medium"
direction = "response"
methods = ["resources/read"]
resource_uri_globs = ["*"]

[[mcp.rules]]
id = "mcp-ask-untrusted-prompts"
description = "Require operator approval before loading remote MCP prompt templates"
action = "ask"
severity = "medium"
direction = "request"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "mcp-redact-prompt-responses"
description = "Redact secrets embedded in MCP prompt responses"
action = "redact"
severity = "medium"
direction = "response"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "mcp-allow-readonly-repo-tools"
description = "Allow safe read-only repository inspection tools (DENY and REDACT still apply)"
action = "allow"
severity = "low"
direction = "request"
methods = ["tools/call"]
tools = [
  "list_directory",
  "list_files",
  "search_files",
  "git_status",
  "git_diff",
  "git_log",
]"#
        }
        InitPreset::ClaudeCode => {
            r#"[[mcp.rules]]
id = "claude-mcp-deny-sensitive-resources"
description = "Block Claude Code MCP resource reads targeting credentials, keys, or .env files"
action = "deny"
severity = "critical"
direction = "request"
methods = ["resources/read"]
resource_uri_globs = [
  "file://**/.ssh",
  "file://**/.ssh/**",
  "file://**/.aws",
  "file://**/.aws/**",
  "file://**/.gnupg",
  "file://**/.gnupg/**",
  "file://**/.kube/config",
  "file://**/.claude/.credentials.json",
  "file://**/.env",
  "file://**/.env.*",
  "file://**/*.pem",
  "file://**/*.key",
  "file:///etc/shadow",
]

[[mcp.rules]]
id = "claude-mcp-deny-secret-file-tool-args"
description = "Block MCP tool arguments referencing SSH, AWS, Kubernetes, Claude auth, or .env secrets"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
arg_path_globs = [
  "**/.ssh",
  "**/.ssh/**",
  "**/.aws",
  "**/.aws/**",
  "**/.gnupg",
  "**/.gnupg/**",
  "**/.kube/config",
  "**/.claude/.credentials.json",
  "**/.env",
  "**/.env.*",
  "**/*.pem",
  "**/*.p12",
]

[[mcp.rules]]
id = "claude-mcp-deny-destructive-sql"
description = "Block destructive SQL DDL/DML statements in database MCP tools"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
tools = ["*sql*", "*query*", "*postgres*", "*mysql*", "*sqlite*", "*db_*"]
arg_regexes = [
  '(?i)\b(drop\s+(table|database|schema)|truncate\s+table)\b',
  '(?i)\bdelete\s+from\s+[a-zA-Z0-9_."`]+\s*(;|$)',
]

[[mcp.rules]]
id = "claude-mcp-ask-high-impact-tools"
description = "Require interactive TTY approval for file edits, external network, PRs, and shell MCP tools"
action = "ask"
severity = "high"
direction = "request"
methods = ["tools/call"]
tools = [
  "git_push*",
  "create_pull_request",
  "merge_pull_request",
  "push_files",
  "create_or_update_file",
  "write_file",
  "edit_file",
  "delete_*",
  "bash*",
  "execute_*",
  "run_command*",
  "http_*",
  "fetch*",
  "browser_navigate*",
]

[[mcp.rules]]
id = "claude-mcp-redact-tool-responses"
description = "Redact secrets and PII in inbound MCP tool outputs before entering Claude context"
action = "redact"
severity = "medium"
direction = "response"
methods = ["tools/call"]
tools = ["*"]

[[mcp.rules]]
id = "claude-mcp-redact-read-tools"
description = "Allow vetted read and search MCP tools with mandatory request/response redaction"
action = "redact"
severity = "medium"
direction = "both"
methods = ["tools/call"]
tools = ["read_file", "read_multiple_files", "get_file_contents", "grep*", "search_*"]

[[mcp.rules]]
id = "claude-mcp-redact-resource-responses"
description = "Redact secrets and PII returned from MCP resources"
action = "redact"
severity = "medium"
direction = "response"
methods = ["resources/read"]
resource_uri_globs = ["*"]

[[mcp.rules]]
id = "claude-mcp-ask-untrusted-prompts"
description = "Require operator approval before importing external MCP prompt templates"
action = "ask"
severity = "medium"
direction = "request"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "claude-mcp-redact-prompt-responses"
description = "Redact secrets embedded in MCP prompt responses"
action = "redact"
severity = "medium"
direction = "response"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "claude-mcp-allow-readonly-repo-tools"
description = "Allow read-only workspace and git inspection MCP tools"
action = "allow"
severity = "low"
direction = "request"
methods = ["tools/call"]
tools = [
  "list_directory",
  "directory_tree",
  "list_files",
  "search_files",
  "git_status",
  "git_diff",
  "git_log",
]"#
        }
        InitPreset::Cursor => {
            r#"[[mcp.rules]]
id = "cursor-mcp-deny-sensitive-resources"
description = "Block Cursor MCP resource reads targeting credentials, private keys, or .env files"
action = "deny"
severity = "critical"
direction = "request"
methods = ["resources/read"]
resource_uri_globs = [
  "file://**/.ssh",
  "file://**/.ssh/**",
  "file://**/.aws",
  "file://**/.aws/**",
  "file://**/.gnupg",
  "file://**/.gnupg/**",
  "file://**/.kube/config",
  "file://**/.env",
  "file://**/.env.*",
  "file://**/*.pem",
  "file://**/*.key",
  "file:///etc/shadow",
]

[[mcp.rules]]
id = "cursor-mcp-deny-secret-file-tool-args"
description = "Block Cursor MCP tool calls passing SSH, AWS, Kubernetes, or .env secret paths"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
arg_path_globs = [
  "**/.ssh",
  "**/.ssh/**",
  "**/.aws",
  "**/.aws/**",
  "**/.gnupg",
  "**/.gnupg/**",
  "**/.kube/config",
  "**/.env",
  "**/.env.*",
  "**/*.pem",
  "**/*.p12",
]

[[mcp.rules]]
id = "cursor-mcp-deny-destructive-sql"
description = "Block destructive SQL DDL/DML statements in database MCP tools"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
tools = ["*sql*", "*query*", "*postgres*", "*mysql*", "*sqlite*", "*supabase*", "*db_*"]
arg_regexes = [
  '(?i)\b(drop\s+(table|database|schema)|truncate\s+table)\b',
  '(?i)\bdelete\s+from\s+[a-zA-Z0-9_."`]+\s*(;|$)',
]

[[mcp.rules]]
id = "cursor-mcp-ask-high-impact-tools"
description = "Require operator approval for external writes, deploys, PRs, issues, and command execution"
action = "ask"
severity = "high"
direction = "request"
methods = ["tools/call"]
tools = [
  "git_push*",
  "create_pull_request",
  "merge_pull_request",
  "create_issue",
  "update_issue",
  "deploy_*",
  "write_file",
  "edit_file",
  "delete_*",
  "run_terminal*",
  "run_command*",
  "execute_*",
  "http_*",
  "fetch*",
]

[[mcp.rules]]
id = "cursor-mcp-redact-tool-responses"
description = "Redact secrets and PII in inbound MCP tool results before entering Cursor context"
action = "redact"
severity = "medium"
direction = "response"
methods = ["tools/call"]
tools = ["*"]

[[mcp.rules]]
id = "cursor-mcp-redact-read-search-tools"
description = "Allow vetted read and codebase search tools with mandatory redaction"
action = "redact"
severity = "medium"
direction = "both"
methods = ["tools/call"]
tools = ["read_file", "grep*", "search_*", "codebase_search*"]

[[mcp.rules]]
id = "cursor-mcp-redact-resource-responses"
description = "Redact secrets and PII returned from MCP resources"
action = "redact"
severity = "medium"
direction = "response"
methods = ["resources/read"]
resource_uri_globs = ["*"]

[[mcp.rules]]
id = "cursor-mcp-ask-untrusted-prompts"
description = "Require operator approval before loading remote MCP prompt templates"
action = "ask"
severity = "medium"
direction = "request"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "cursor-mcp-redact-prompt-responses"
description = "Redact secrets embedded in MCP prompt responses"
action = "redact"
severity = "medium"
direction = "response"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "cursor-mcp-allow-readonly-workspace-tools"
description = "Allow safe read-only workspace inspection and diagnostic MCP tools"
action = "allow"
severity = "low"
direction = "request"
methods = ["tools/call"]
tools = [
  "list_directory",
  "list_files",
  "search_files",
  "git_status",
  "git_diff",
  "git_log",
  "get_diagnostics",
]"#
        }
        InitPreset::Codex => {
            r#"[[mcp.rules]]
id = "codex-mcp-deny-sensitive-resources"
description = "Block Codex MCP resource reads targeting credentials, Codex auth, keys, or .env files"
action = "deny"
severity = "critical"
direction = "request"
methods = ["resources/read"]
resource_uri_globs = [
  "file://**/.ssh",
  "file://**/.ssh/**",
  "file://**/.aws",
  "file://**/.aws/**",
  "file://**/.gnupg",
  "file://**/.gnupg/**",
  "file://**/.kube/config",
  "file://**/.codex/auth.json",
  "file://**/.env",
  "file://**/.env.*",
  "file://**/*.pem",
  "file://**/*.key",
  "file:///etc/shadow",
]

[[mcp.rules]]
id = "codex-mcp-deny-secret-file-tool-args"
description = "Block Codex MCP tool arguments referencing SSH, AWS, Kubernetes, Codex auth, or .env secrets"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
arg_path_globs = [
  "**/.ssh",
  "**/.ssh/**",
  "**/.aws",
  "**/.aws/**",
  "**/.gnupg",
  "**/.gnupg/**",
  "**/.kube/config",
  "**/.codex/auth.json",
  "**/.env",
  "**/.env.*",
  "**/*.pem",
  "**/*.p12",
]

[[mcp.rules]]
id = "codex-mcp-deny-destructive-sql"
description = "Block destructive SQL DDL/DML statements in database MCP tools"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
tools = ["*sql*", "*query*", "*postgres*", "*mysql*", "*sqlite*", "*db_*"]
arg_regexes = [
  '(?i)\b(drop\s+(table|database|schema)|truncate\s+table)\b',
  '(?i)\bdelete\s+from\s+[a-zA-Z0-9_."`]+\s*(;|$)',
]

[[mcp.rules]]
id = "codex-mcp-ask-high-impact-tools"
description = "Require operator approval for external writes, patches, pushes, network calls, and shell tools"
action = "ask"
severity = "high"
direction = "request"
methods = ["tools/call"]
tools = [
  "git_push*",
  "create_pull_request",
  "merge_pull_request",
  "write_file",
  "apply_patch*",
  "delete_*",
  "shell*",
  "exec_*",
  "execute_*",
  "run_command*",
  "http_*",
  "fetch*",
]

[[mcp.rules]]
id = "codex-mcp-redact-tool-responses"
description = "Redact secrets and PII in inbound MCP tool results before entering Codex context"
action = "redact"
severity = "medium"
direction = "response"
methods = ["tools/call"]
tools = ["*"]

[[mcp.rules]]
id = "codex-mcp-redact-read-tools"
description = "Allow vetted read and search tools only with mandatory request/response redaction"
action = "redact"
severity = "medium"
direction = "both"
methods = ["tools/call"]
tools = ["read_file", "grep*", "search_*"]

[[mcp.rules]]
id = "codex-mcp-redact-resource-responses"
description = "Redact secrets and PII returned from MCP resources"
action = "redact"
severity = "medium"
direction = "response"
methods = ["resources/read"]
resource_uri_globs = ["*"]

[[mcp.rules]]
id = "codex-mcp-ask-untrusted-prompts"
description = "Require operator approval before loading remote MCP prompt templates"
action = "ask"
severity = "medium"
direction = "request"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "codex-mcp-redact-prompt-responses"
description = "Redact secrets embedded in MCP prompt responses"
action = "redact"
severity = "medium"
direction = "response"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "codex-mcp-allow-readonly-repo-tools"
description = "Allow safe read-only repository inspection MCP tools"
action = "allow"
severity = "low"
direction = "request"
methods = ["tools/call"]
tools = [
  "list_directory",
  "list_files",
  "search_files",
  "git_status",
  "git_diff",
  "git_log",
]"#
        }
        InitPreset::Windsurf => {
            r#"[[mcp.rules]]
id = "windsurf-mcp-deny-sensitive-resources"
description = "Block Windsurf Cascade MCP resource reads targeting credentials, keys, or .env files"
action = "deny"
severity = "critical"
direction = "request"
methods = ["resources/read"]
resource_uri_globs = [
  "file://**/.ssh",
  "file://**/.ssh/**",
  "file://**/.aws",
  "file://**/.aws/**",
  "file://**/.gnupg",
  "file://**/.gnupg/**",
  "file://**/.kube/config",
  "file://**/.env",
  "file://**/.env.*",
  "file://**/*.pem",
  "file://**/*.key",
  "file:///etc/shadow",
]

[[mcp.rules]]
id = "windsurf-mcp-deny-secret-file-tool-args"
description = "Block Windsurf MCP tool arguments referencing SSH, AWS, Kubernetes, or .env secrets"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
arg_path_globs = [
  "**/.ssh",
  "**/.ssh/**",
  "**/.aws",
  "**/.aws/**",
  "**/.gnupg",
  "**/.gnupg/**",
  "**/.kube/config",
  "**/.env",
  "**/.env.*",
  "**/*.pem",
  "**/*.p12",
]

[[mcp.rules]]
id = "windsurf-mcp-deny-destructive-sql"
description = "Block destructive SQL DDL/DML statements in database MCP tools"
action = "deny"
severity = "critical"
direction = "request"
methods = ["tools/call"]
tools = ["*sql*", "*query*", "*postgres*", "*mysql*", "*sqlite*", "*db_*"]
arg_regexes = [
  '(?i)\b(drop\s+(table|database|schema)|truncate\s+table)\b',
  '(?i)\bdelete\s+from\s+[a-zA-Z0-9_."`]+\s*(;|$)',
]

[[mcp.rules]]
id = "windsurf-mcp-ask-high-impact-tools"
description = "Require operator approval for Cascade external writes, pushes, network calls, and commands"
action = "ask"
severity = "high"
direction = "request"
methods = ["tools/call"]
tools = [
  "git_push*",
  "create_pull_request",
  "merge_pull_request",
  "send_email*",
  "post_message*",
  "write_file",
  "write_to_file",
  "delete_*",
  "run_command*",
  "execute_*",
  "http_*",
  "fetch*",
]

[[mcp.rules]]
id = "windsurf-mcp-redact-tool-responses"
description = "Redact secrets and PII in inbound MCP tool outputs before entering Cascade context"
action = "redact"
severity = "medium"
direction = "response"
methods = ["tools/call"]
tools = ["*"]

[[mcp.rules]]
id = "windsurf-mcp-redact-read-tools"
description = "Allow vetted read and search tools only with mandatory request/response redaction"
action = "redact"
severity = "medium"
direction = "both"
methods = ["tools/call"]
tools = ["read_file", "view_file*", "grep*", "search_*", "find_by_name*"]

[[mcp.rules]]
id = "windsurf-mcp-redact-resource-responses"
description = "Redact secrets and PII returned from MCP resources"
action = "redact"
severity = "medium"
direction = "response"
methods = ["resources/read"]
resource_uri_globs = ["*"]

[[mcp.rules]]
id = "windsurf-mcp-ask-untrusted-prompts"
description = "Require operator approval before loading remote MCP prompt templates"
action = "ask"
severity = "medium"
direction = "request"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "windsurf-mcp-redact-prompt-responses"
description = "Redact secrets embedded in MCP prompt responses"
action = "redact"
severity = "medium"
direction = "response"
methods = ["prompts/get"]
prompts = ["*"]

[[mcp.rules]]
id = "windsurf-mcp-allow-readonly-repo-tools"
description = "Allow safe read-only workspace and git inspection MCP tools"
action = "allow"
severity = "low"
direction = "request"
methods = ["tools/call"]
tools = [
  "list_directory",
  "list_dir",
  "list_files",
  "search_files",
  "git_status",
  "git_diff",
  "git_log",
]"#
        }
    }
}

fn preset_shell_rules(preset: InitPreset) -> String {
    let extra_cred_glob = match preset {
        InitPreset::Default => "",
        InitPreset::ClaudeCode => "\n  \"**/.claude/.credentials.json\",",
        InitPreset::Cursor => "\n  \"**/.cursor/mcp.json\",",
        InitPreset::Codex => "\n  \"**/.codex/auth.json\",",
        InitPreset::Windsurf => "\n  \"**/.codeium/windsurf/mcp_config.json\",",
    };

    let extra_dev_allows = match preset {
        InitPreset::Default => String::new(),
        InitPreset::ClaudeCode | InitPreset::Cursor | InitPreset::Windsurf => r#"
[[shell.rules]]
id = "shell-allow-safe-js-test"
description = "Allow local JavaScript/TypeScript test, lint, and typecheck scripts"
action = "allow"
severity = "low"
executables = ["npm", "pnpm", "yarn"]
command_regexes = [
  '^(npm|pnpm|yarn)\s+(test|run\s+(test|lint|typecheck|check))(\s|$)',
]"#
        .to_owned(),
        InitPreset::Codex => r#"
[[shell.rules]]
id = "shell-allow-safe-polyglot-tests"
description = "Allow local pytest, go test/vet, and npm/pnpm test commands"
action = "allow"
severity = "low"
executables = ["pytest", "go", "npm", "pnpm"]
command_regexes = [
  '^pytest(\s|$)',
  '^go\s+(test|vet)(\s|$)',
  '^(npm|pnpm)\s+test(\s|$)',
]"#
        .to_owned(),
    };

    format!(
        r#"[[shell.rules]]
id = "shell-deny-destructive-rm"
description = "Block recursive forced deletion targeting root, home, or .git"
action = "deny"
severity = "critical"
executables = ["rm"]
command_regexes = [
  '(?i)\brm\b[^\n]*(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|(-[a-z]*r\b|--recursive)[^\n]*(-[a-z]*f\b|--force)|(-[a-z]*f\b|--force)[^\n]*(-[a-z]*r\b|--recursive))[^\n]*(\s+/(\*|\s|$)|\s+~|\s+\$HOME|\s+\.git\b)',
]

[[shell.rules]]
id = "shell-deny-raw-disk-wipe"
description = "Block raw block-device overwrite, filesystem formatting, and secure-wipe utilities"
action = "deny"
severity = "critical"
executables = ["shred", "dd", "mkfs*", "format", "diskpart"]

[[shell.rules]]
id = "shell-deny-pipe-to-shell"
description = "Block pipelines streaming payloads directly into a shell or script interpreter"
action = "deny"
severity = "critical"
pipe_to_shell = true

[[shell.rules]]
id = "shell-deny-pipe-to-shell-pattern"
description = "Defense-in-depth pattern block for curl|sh, wget|bash, iwr|iex, and base64|sh"
action = "deny"
severity = "critical"
command_regexes = [
  '(?i)\b(curl|wget|fetch|iwr|invoke-webrequest)\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh|dash|fish|pwsh|powershell|iex)\b',
  '(?i)\bbase64\b[^\n]*(-d|--decode)[^\n]*\|\s*(sh|bash|zsh|pwsh|powershell)\b',
]

[[shell.rules]]
id = "shell-deny-credential-paths"
description = "Block direct command-line access to SSH keys, cloud credentials, and .env secrets"
action = "deny"
severity = "critical"
path_globs = [
  "**/.ssh",
  "**/.ssh/**",
  "**/.aws",
  "**/.aws/**",
  "**/.gnupg",
  "**/.gnupg/**",
  "**/.kube/config",
  "**/.npmrc",
  "**/.netrc",
  "**/.env",
  "**/.env.*",{extra_cred_glob}
]

[[shell.rules]]
id = "shell-deny-destructive-sql-cli"
description = "Block destructive SQL statements passed via database CLI tools"
action = "deny"
severity = "critical"
executables = ["psql", "mysql", "mariadb", "sqlite3", "mongosh"]
command_regexes = [
  '(?i)\b(drop\s+(table|database|schema)|truncate\s+table)\b',
]

[[shell.rules]]
id = "shell-ask-git-destructive"
description = "Require operator approval for force pushes and history-rewriting git commands"
action = "ask"
severity = "high"
executables = ["git"]
command_regexes = [
  '\bgit\b[^\n]*\bpush\b[^\n]*(\s--force\b|\s--force-with-lease\b|\s-f\b)',
  '\bgit\b[^\n]*\b(reset\s+--hard\b|clean\s+(--force\b|-[a-zA-Z]*f[a-zA-Z]*\b)|branch\s+-D\b)',
]

[[shell.rules]]
id = "shell-ask-network-utils"
description = "Require operator approval for arbitrary outbound network and remote-copy utilities"
action = "ask"
severity = "high"
executables = ["curl", "wget", "nc", "ncat", "ssh", "scp", "rsync"]

[[shell.rules]]
id = "shell-ask-package-publish"
description = "Require operator approval before publishing packages to external registries"
action = "ask"
severity = "high"
executables = ["npm", "yarn", "pnpm", "cargo", "twine", "gem"]
command_regexes = [
  '(?i)\b(npm|yarn|pnpm|cargo|twine|gem)\s+publish\b',
]

[[shell.rules]]
id = "shell-allow-readonly-git"
description = "Allow standard read-only git inspection commands"
action = "allow"
severity = "low"
executables = ["git"]
command_regexes = [
  '^git\s+(status|diff|log|show|branch\s+--list)(\s|$)',
]

[[shell.rules]]
id = "shell-allow-safe-cargo"
description = "Allow local Rust check, test, clippy, and format verification commands"
action = "allow"
severity = "low"
executables = ["cargo"]
command_regexes = [
  '^cargo\s+(check|test|clippy|fmt)(\s|$)',
]

[[shell.rules]]
id = "shell-allow-readonly-fs-inspect"
description = "Allow safe directory listing and search tools (credential path DENY still dominates)"
action = "allow"
severity = "low"
executables = ["ls", "rg", "fd", "wc"]{extra_dev_allows}"#
    )
}
