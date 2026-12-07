//! Command-line argument definitions (`clap` derive) for `agentwall`.

use std::path::PathBuf;

use agentwall_redact::InjectionSurface;
use clap::{Args, Parser, Subcommand, ValueEnum};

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

/// Supported Phase 1 subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Validate and inspect declarative `agentwall.toml` policy files.
    Policy(PolicyArgs),
    /// Dry-run zero-ReDoS secret/PII redaction and optional prompt-injection analysis.
    Redact(RedactArgs),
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
