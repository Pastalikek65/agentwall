//! Platform-specific OS sandbox backends (`linux` bwrap/Landlock, `macos` Seatbelt,
//! `windows` Job Objects) and host backend selection (`ADR-0003`, `INV-11`, `INV-12`).
//!
//! All non-FFI logic (`NoopBackend`, `select_host_backend`, `host_capabilities`, argument/profile
//! builders, and capability constructors) is compiled under `#[forbid(unsafe_code)]`. Raw OS FFI
//! calls are strictly confined to OS-gated `platform::*::ffi` submodules under
//! `#![deny(unsafe_op_in_unsafe_fn)]` with documented `// SAFETY:` proofs.

pub mod linux;
pub mod macos;
pub mod windows;

#[forbid(unsafe_code)]
mod process_wait {
    use std::process::{Child, ExitStatus};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::error::SandboxError;

    /// Converts an [`ExitStatus`] into a POSIX-style integer exit code (`128 + signal` on Unix
    /// signal termination).
    pub(crate) fn exit_status_to_code(status: ExitStatus) -> i32 {
        if let Some(code) = status.code() {
            return code;
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            status.signal().map_or(1, |sig| 128 + sig)
        }
        #[cfg(not(unix))]
        {
            1
        }
    }

    /// Waits for `child` to finish, invoking `on_timeout` and reaping the child if
    /// `timeout_secs` elapses first.
    ///
    /// Returns `(exit_code, timed_out)` with `exit_code = 124` on timeout.
    pub(crate) fn wait_child_with_timeout(
        child: &mut Child,
        timeout_secs: Option<u64>,
        on_timeout: impl FnOnce(&mut Child),
    ) -> Result<(i32, bool), SandboxError> {
        let Some(secs) = timeout_secs else {
            let status = child.wait().map_err(|err| {
                SandboxError::WaitFailed(format!("failed waiting on sandboxed child: {err}"))
            })?;
            return Ok((exit_status_to_code(status), false));
        };

        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok((exit_status_to_code(status), false)),
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        on_timeout(child);
                        let _ = child.wait();
                        return Ok((124, true));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    thread::sleep(Duration::from_millis(10).min(remaining));
                }
                Err(err) => {
                    return Err(SandboxError::WaitFailed(format!(
                        "failed polling sandboxed child status: {err}"
                    )));
                }
            }
        }
    }
}

#[forbid(unsafe_code)]
mod noop {
    use std::process::Command;

    use agentwall_core::{CapabilitySet, EnforcementLevel};

    use crate::backend::{SandboxBackend, SandboxRunResult, SandboxSpec};
    use crate::env::scrub_current_process_env;
    use crate::error::SandboxError;

    /// Honest no-op OS sandbox backend used when `[sandbox].enabled = false` or the host OS
    /// backend is explicitly set to `"none"`.
    ///
    /// Still enforces `require_kernel_isolation` fail-closed (`INV-11`), scrubs child environment
    /// variables via [`scrub_current_process_env`], and enforces `wall_timeout_secs`.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct NoopBackend;

    impl NoopBackend {
        /// Returns the honest [`CapabilitySet`] reported by [`NoopBackend`].
        pub fn capability_set() -> CapabilitySet {
            CapabilitySet {
                filesystem_isolation: EnforcementLevel::Unsupported,
                network_isolation: EnforcementLevel::Unsupported,
                process_containment: EnforcementLevel::Unsupported,
                env_scrubbing: EnforcementLevel::BestEffortWrapper,
                notes: vec![
                    "OS sandbox is disabled (`enabled = false` or backend = `none`); no kernel filesystem, network, or process-tree isolation is enforced. Child environment scrubbing still runs before exec.".to_owned(),
                ],
            }
        }
    }

    impl SandboxBackend for NoopBackend {
        fn name(&self) -> &'static str {
            "noop"
        }

        fn capabilities(&self) -> CapabilitySet {
            Self::capability_set()
        }

        fn run(&self, spec: &SandboxSpec) -> Result<SandboxRunResult, SandboxError> {
            self.enforce_policy_requirements(spec)?;
            let scrubbed_env = scrub_current_process_env(&spec.env_scrub)?;

            let mut cmd = Command::new(&spec.program);
            cmd.args(&spec.args)
                .current_dir(&spec.cwd)
                .env_clear()
                .envs(&scrubbed_env);

            let mut child = cmd.spawn().map_err(|err| {
                SandboxError::SpawnFailed(format!(
                    "failed to spawn `{}` in noop backend: {err}",
                    spec.program
                ))
            })?;

            let (exit_code, timed_out) = super::process_wait::wait_child_with_timeout(
                &mut child,
                spec.wall_timeout_secs,
                |proc_child| {
                    let _ = proc_child.kill();
                },
            )?;

            Ok(SandboxRunResult {
                exit_code,
                timed_out,
                capabilities: self.capabilities(),
                warnings: vec![
                    "OS sandbox is disabled (`noop` backend): no kernel filesystem, network, or process containment was applied."
                        .to_owned(),
                ],
            })
        }
    }
}

#[forbid(unsafe_code)]
mod select {
    use agentwall_core::CapabilitySet;
    use agentwall_policy::SandboxConfig;

    use crate::backend::SandboxBackend;
    use crate::error::SandboxError;

    use super::noop::NoopBackend;

    /// Selects and initializes the appropriate host [`SandboxBackend`] for `config`.
    ///
    /// - When `config.enabled` is `false`, returns [`NoopBackend`] (which still fails closed
    ///   inside `run`/`enforce_policy_requirements` if `require_kernel_isolation = true`).
    /// - On Linux, probes `[sandbox.linux].backend` (`auto`, `bwrap`, `landlock`, or
    ///   `bwrap_and_landlock`) and fails closed if no requested backend is usable.
    /// - On macOS, enforces `[sandbox.macos].acknowledge_apple_deprecation` and self-probes
    ///   `sandbox-exec` (or returns [`NoopBackend`] when `[sandbox.macos].backend = "none"`).
    /// - On Windows, returns [`super::windows::WindowsJobBackend`] (or [`NoopBackend`] when
    ///   `[sandbox.windows].backend = "none"`).
    pub fn select_host_backend(
        config: &SandboxConfig,
    ) -> Result<Box<dyn SandboxBackend>, SandboxError> {
        if !config.enabled {
            return Ok(Box::new(NoopBackend));
        }

        #[cfg(target_os = "linux")]
        {
            let backend = super::linux::LinuxBackend::select(&config.linux)?;
            Ok(Box::new(backend))
        }

        #[cfg(target_os = "macos")]
        {
            use agentwall_policy::MacOsSandboxBackend;
            match config.macos.backend {
                MacOsSandboxBackend::None => Ok(Box::new(NoopBackend)),
                MacOsSandboxBackend::Seatbelt => {
                    let backend = super::macos::MacOsSeatbeltBackend::new(&config.macos)?;
                    super::macos::MacOsSeatbeltBackend::probe_sandbox_exec(
                        backend.sandbox_exec_path(),
                    )?;
                    Ok(Box::new(backend))
                }
            }
        }

        #[cfg(windows)]
        {
            use agentwall_policy::WindowsSandboxBackend;
            match config.windows.backend {
                WindowsSandboxBackend::None => Ok(Box::new(NoopBackend)),
                WindowsSandboxBackend::JobObject => Ok(Box::new(
                    super::windows::WindowsJobBackend::new(config.windows.clone()),
                )),
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            Ok(Box::new(NoopBackend))
        }
    }

    /// Returns the honest [`CapabilitySet`] reported by the host backend selected for `config`.
    pub fn host_capabilities(config: &SandboxConfig) -> Result<CapabilitySet, SandboxError> {
        let backend = select_host_backend(config)?;
        Ok(backend.capabilities())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use process_wait::wait_child_with_timeout;

pub use linux::{
    LandlockRulePlan, LinuxBackend, LinuxBwrapBackend, LinuxLandlockBackend, build_bwrap_args,
    build_landlock_rule_plan, bwrap_capabilities, landlock_capabilities,
};
pub use macos::{
    MacOsSeatbeltBackend, escape_sbpl_string, generate_seatbelt_profile, seatbelt_capabilities,
};
pub use noop::NoopBackend;
pub use select::{host_capabilities, select_host_backend};
pub use windows::{
    WINDOWS_NO_KERNEL_FS_ISOLATION_WARNING, WindowsJobBackend, build_windows_command_line,
    build_windows_env_block, quote_windows_arg, windows_job_capabilities,
};
