#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! `agentwall` CLI library: subcommand handlers, tamper-evident SQLite WAL audit store,
//! and controlling-TTY `ratatui` interactive approval UI.
//!
//! Diagnostic errors are written exclusively to `stderr` so `stdout` carries only requested
//! command output or live MCP JSON-RPC protocol frames (`INV-10`).

pub mod audit;
pub mod cli;
pub mod commands;
pub mod exit_codes;
pub mod tui;

use std::process::ExitCode;

use clap::Parser as _;

use crate::cli::{AuditCommand, Cli, Commands};
use crate::exit_codes::to_exit_code;

/// Parses process arguments, dispatches the selected subcommand, and returns a deterministic [`ExitCode`].
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match &cli.command {
        Commands::Audit(args) => match &args.command {
            AuditCommand::Verify(opts) => commands::audit::run_verify(opts),
            AuditCommand::Export(opts) => commands::audit::run_export(opts),
            AuditCommand::Stats(opts) => commands::audit::run_stats(opts),
        },
        Commands::Init(opts) => commands::init::run_init(opts),
        Commands::Mcp(args) => to_exit_code(commands::mcp::run(args)),
        Commands::Policy(args) => to_exit_code(commands::policy::run(args)),
        Commands::Redact(args) => to_exit_code(commands::redact::run(args)),
        Commands::Run(args) => to_exit_code(commands::run::run(args)),
    }
}
