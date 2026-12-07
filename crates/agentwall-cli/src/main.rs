#![forbid(unsafe_code)]

//! `agentwall` binary entry point.
//!
//! Phase 1 exposes `agentwall policy check` and `agentwall redact` dry-run verification
//! subcommands. Diagnostic errors are written exclusively to `stderr` so `stdout` carries
//! only requested output or structured JSON reports.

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
        Commands::Policy(args) => commands::policy::run(args),
        Commands::Redact(args) => commands::redact::run(args),
    };
    to_exit_code(code)
}
