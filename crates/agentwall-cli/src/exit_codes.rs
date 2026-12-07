//! Deterministic process exit codes for the `agentwall` CLI.
//!
//! - `0` ([`EXIT_OK`]): Command completed cleanly (valid policy, or `redact` succeeded
//!   without failing `--fail-on-findings`).
//! - `1` ([`EXIT_RUNTIME_ERROR`]): Runtime I/O error, unreadable path, invalid UTF-8 input,
//!   non-Unicode salt environment variable, or invalid `--config` passed to `redact`.
//! - `2` ([`EXIT_CHECK_FAILED`]): Policy schema/validation/compile failure in `policy check`,
//!   secret/injection findings detected when `redact --fail-on-findings` is set, or
//!   fail-closed `InputTooLarge` limit breach in `redact` (`INV-01` / `INV-03`).

use std::process::ExitCode;

/// Command succeeded with zero blocking errors or findings.
pub const EXIT_OK: u8 = 0;

/// Runtime, I/O, encoding, or configuration-loading failure.
pub const EXIT_RUNTIME_ERROR: u8 = 1;

/// Deterministic verification failure: invalid policy (`policy check`), findings under
/// `redact --fail-on-findings`, or fail-closed `InputTooLarge` refusal in `redact`.
pub const EXIT_CHECK_FAILED: u8 = 2;

/// Converts a raw deterministic status byte into [`ExitCode`].
pub fn to_exit_code(code: u8) -> ExitCode {
    ExitCode::from(code)
}
