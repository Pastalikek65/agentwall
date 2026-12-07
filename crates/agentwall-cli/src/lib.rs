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

use crate::cli::{Cli, Commands};
use crate::exit_codes::to_exit_code;

/// Parses process arguments, dispatches the selected subcommand, and returns a deterministic [`ExitCode`].
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let code = match &cli.command {
        Commands::Mcp(args) => commands::mcp::run(args),
        Commands::Policy(args) => commands::policy::run(args),
        Commands::Redact(args) => commands::redact::run(args),
    };
    to_exit_code(code)
}
