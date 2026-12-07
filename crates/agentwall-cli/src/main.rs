#![forbid(unsafe_code)]

//! `agentwall` binary entry point.

use std::process::ExitCode;

fn main() -> ExitCode {
    agentwall_cli::run()
}
