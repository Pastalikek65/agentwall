//! Command-line argument definitions (`clap` derive) for `agentwall`.

use std::path::PathBuf;

use agentwall_redact::InjectionSurface;
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::commands::audit::{AuditExportOptions, AuditStatsOptions, AuditVerifyOptions};
use crate::commands::init::InitOptions;

/// Top-level CLI entrypoint for `agentwall`.
#[derive(Debug, Parser)]
#[command(
    name = "agentwall",
    version,
    about = "Local-first security firewall for AI coding agents and MCP servers",
    long_about = None,
    propagate_version = true
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Verify, export, and summarize tamper-evident hash-chained SQLite audit logs.
    Audit(AuditArgs),
    /// Generate a tailored `agentwall.toml` policy and integration snippet for an AI coding agent.
    Init(InitOptions),
    /// Run the transparent MCP JSON-RPC 2.0 security proxy (Stdio or Streamable HTTP/SSE).
    Mcp(McpArgs),
    /// Validate and inspect declarative `agentwall.toml` policy files.
    Policy(PolicyArgs),
    /// Dry-run zero-ReDoS secret/PII redaction and optional prompt-injection analysis.
    Redact(RedactArgs),
    /// Inspect a shell command via `ShellGuard` and execute it inside the host OS sandbox.
    Run(RunArgs),
}

/// Arguments for `agentwall audit`.
#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Audit action to execute.
    #[command(subcommand)]
    pub command: AuditCommand,
}

/// Subcommands under `agentwall audit`.
#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Verify SHA-256 hash-chain integrity and optional external checkpoint/HMAC anchor.
    Verify(AuditVerifyOptions),
    /// Export filtered audit events to JSON or self-contained escaped HTML.
    Export(AuditExportOptions),
    /// Compute summary counts by decision, severity, action, and top tools/commands.
    Stats(AuditStatsOptions),
}

/// Arguments for `agentwall mcp` (Stdio mode or Streamable HTTP / legacy SSE reverse-proxy mode).
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Path to `agentwall.toml` policy file (defaults to `./agentwall.toml` when present;
    /// fails closed if neither is available).
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Logical MCP server identifier used for policy rules, tool-pin namespaces, and audit logs.
    #[arg(long, value_name = "NAME")]
    pub server: Option<String>,

    /// Optional override path for the `tools/list` SHA-256 schema pin lockfile (`tool-pins.json`).
    #[arg(long, value_name = "PATH")]
    pub pins: Option<PathBuf>,

    /// Run in Streamable HTTP / legacy SSE proxy mode. Optionally accepts `<listen_addr>`
    /// (for example `127.0.0.1:8787` or `127.0.0.1:0`) overriding `[mcp.http].bind_address`.
    #[arg(
        long,
        value_name = "LISTEN_ADDR",
        num_args = 0..=1,
        default_missing_value = ""
    )]
    pub http: Option<String>,

    /// Upstream MCP HTTP/HTTPS server URL (required when `--http` is set).
    #[arg(long, value_name = "URL")]
    pub upstream: Option<String>,

    /// Upstream MCP server command and arguments for Stdio mode (passed after `--`).
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "SERVER_CMD"
    )]
    pub command: Vec<String>,
}

/// Arguments for `agentwall policy`.
#[derive(Debug, Args)]
pub struct PolicyArgs {
    /// Policy action to run.
    #[command(subcommand)]
    pub command: PolicyCommand,
}

/// Subcommands under `agentwall policy`.
#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Parse, strictly validate, and compile an `agentwall.toml` policy file.
    Check(PolicyCheckArgs),
}

/// Arguments for `agentwall policy check <path> [--json]`.
#[derive(Debug, Args)]
pub struct PolicyCheckArgs {
    /// Path to the `agentwall.toml` policy file.
    pub path: PathBuf,
    /// Emit a machine-readable JSON validation report to stdout.
    #[arg(long)]
    pub json: bool,
}

/// CLI selector mapping `snake_case` protocol surface names to [`InjectionSurface`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum SurfaceArg {
    /// MCP `tools/list` tool description or schema metadata.
    #[value(name = "tool_description")]
    ToolDescription,
    /// Inbound `tools/call` output payload (default).
    #[default]
    #[value(name = "tool_output")]
    ToolOutput,
    /// Inbound `resources/read` document content.
    #[value(name = "resource_content")]
    ResourceContent,
    /// Inbound `prompts/get` template message content.
    #[value(name = "prompt_content")]
    PromptContent,
}

impl From<SurfaceArg> for InjectionSurface {
    fn from(value: SurfaceArg) -> Self {
        match value {
            SurfaceArg::ToolDescription => Self::ToolDescription,
            SurfaceArg::ToolOutput => Self::ToolOutput,
            SurfaceArg::ResourceContent => Self::ResourceContent,
            SurfaceArg::PromptContent => Self::PromptContent,
        }
    }
}

/// Arguments for `agentwall redact`.
#[derive(Debug, Args)]
pub struct RedactArgs {
    /// Optional path to an `agentwall.toml` policy providing `[redaction]` and `[injection_guard]`.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Optional UTF-8 input file path (reads from stdin when omitted).
    #[arg(long, value_name = "PATH")]
    pub input: Option<PathBuf>,
    /// Emit a machine-readable JSON report to stdout (never contains raw plaintext secrets).
    #[arg(long)]
    pub json: bool,
    /// Run the linear-time tool-poisoning / indirect prompt-injection heuristic analyzer.
    #[arg(long)]
    pub check_injection: bool,
    /// Protocol surface inspected when `--check-injection` is enabled.
    #[arg(long, value_enum, default_value_t = SurfaceArg::ToolOutput)]
    pub surface: SurfaceArg,
    /// Replace flagged injection directive spans and strip invisible Unicode controls (requires `--check-injection`).
    #[arg(long, requires = "check_injection")]
    pub sanitize: bool,
    /// Exit with status 2 when any secret finding or flagged injection signal is detected.
    #[arg(long)]
    pub fail_on_findings: bool,
}

/// Arguments for `agentwall run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to `agentwall.toml` policy file (defaults to `./agentwall.toml` when present;
    /// fails closed if neither is available in execution mode).
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Print honest host OS sandbox capabilities (`CapabilitySet`) and exit without spawning a command.
    #[arg(long)]
    pub capabilities: bool,

    /// Emit machine-readable JSON output (used with `--capabilities`).
    #[arg(long)]
    pub json: bool,

    /// Override working directory for shell inspection and sandboxed execution.
    #[arg(long, value_name = "DIR")]
    pub cwd: Option<PathBuf>,

    /// Command and arguments to inspect and execute inside the OS sandbox (passed after `--`).
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "CMD"
    )]
    pub command: Vec<String>,
}
