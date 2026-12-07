#![forbid(unsafe_code)]

//! `agentwall` binary entry point.
//!
//! Exposes `agentwall mcp` (Stdio & Streamable HTTP/SSE proxy), `agentwall policy check`,
//! and `agentwall redact`. Diagnostic errors are written exclusively to `stderr` so `stdout`
//! carries only requested output or MCP JSON-RPC protocol frames (`INV-10`).

mod cli;
mod commands;
mod exit_codes;

use std::process::ExitCode;

use clap::Parser as _;

use crate::cli::{Cli, Commands};
use crate::exit_codes::to_exit_code;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match &cli.command {
        Commands::Mcp(args) => commands::mcp::run(args),
        Commands::Policy(args) => commands::policy::run(args),
        Commands::Redact(args) => commands::redact::run(args),
    };
    to_exit_code(code)
}
