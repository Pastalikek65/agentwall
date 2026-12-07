//! Error types for `agentwall-sandbox` (`INV-01`, `INV-11`).

use agentwall_core::CapabilitySet;
use thiserror::Error;

/// Errors produced during shell command analysis, environment scrubbing, or OS sandbox execution.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// Host backend cannot satisfy `[sandbox].require_kernel_isolation = true` (`INV-11`).
    #[error(
        "kernel filesystem isolation is required by policy, but host backend `{backend}` reports `{fs_level:?}` ({reason})",
        fs_level = host_capabilities.filesystem_isolation
    )]
    KernelIsolationRequired {
        /// Canonical name of the selected host backend.
        backend: String,
        /// Honest capability disclosure reported by the host backend.
        host_capabilities: CapabilitySet,
        /// Human-readable explanation of why kernel isolation cannot be satisfied.
        reason: String,
    },

    /// Requested OS sandbox backend is unavailable or misconfigured on the current host.
    #[error("sandbox backend unavailable: {0}")]
    BackendUnavailable(String),

    /// macOS Seatbelt backend requires `[sandbox.macos].acknowledge_apple_deprecation = true`.
    #[error(
        "macOS Seatbelt (`sandbox-exec`) backend requires `[sandbox.macos].acknowledge_apple_deprecation = true`"
    )]
    AppleDeprecationNotAcknowledged,

    /// Invalid or structurally unsafe [`crate::SandboxSpec`] input.
    #[error("invalid sandbox specification: {0}")]
    InvalidSpec(String),

    /// Shell command exceeded configured `[shell].max_command_bytes` fail-closed bound.
    #[error("shell command length {actual_bytes} bytes exceeds maximum {max_bytes} bytes")]
    CommandTooLong {
        /// Actual byte length of the inspected command line.
        actual_bytes: usize,
        /// Maximum allowed byte length from policy.
        max_bytes: usize,
    },

    /// Environment scrubbing configuration failed validation (e.g., malformed denylist glob).
    #[error("environment scrubbing error: {0}")]
    EnvScrub(String),

    /// Failed to spawn or configure the sandboxed child process.
    #[error("failed to spawn sandboxed process: {0}")]
    SpawnFailed(String),

    /// Failed while waiting for, monitoring, or terminating the sandboxed child process.
    #[error("failed waiting on sandboxed process: {0}")]
    WaitFailed(String),

    /// Underlying OS I/O error.
    #[error("sandbox I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Policy parsing, compilation, or evaluation error.
    #[error("policy error: {0}")]
    Policy(#[from] agentwall_policy::PolicyError),

    /// Core domain or serialization error.
    #[error("core error: {0}")]
    Core(#[from] agentwall_core::CoreError),
}
