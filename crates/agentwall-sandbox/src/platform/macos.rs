//! macOS Seatbelt (`sandbox-exec`) OS sandbox backend (`ADR-0003`, `INV-11`, `INV-12`).
//!
//! All SBPL string escaping, profile generation, capability reporting, and deprecation
//! acknowledgement checks live inside a `#[forbid(unsafe_code)]` module. Process-group
//! containment (`setpgid` / `killpg`) is strictly isolated inside
//! `#[cfg(target_os = "macos")] mod ffi` under `#![deny(unsafe_op_in_unsafe_fn)]`.

#[cfg(target_os = "macos")]
mod ffi {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::thread;
    use std::time::Duration;

    /// Configures `cmd` so the forked child creates and leads its own POSIX process group
    /// (`setpgid(0, 0)`) prior to `execve()`.
    pub(super) fn install_process_group_pre_exec(cmd: &mut Command) {
        // SAFETY: The `pre_exec` closure runs after `fork()` and before `execve()` in a
        // potentially multi-threaded host process. It invokes only `libc::setpgid(0, 0)`,
        // which is explicitly POSIX async-signal-safe, with zero heap allocations or locks.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    /// Terminates every process in the child's process group (`SIGTERM`, short grace period,
    /// then `SIGKILL`) so detached descendants cannot outlive timeout or exit.
    pub(super) fn kill_process_group(child_pid: u32) {
        let Ok(pgid) = libc::pid_t::try_from(child_pid) else {
            return;
        };
        if pgid <= 0 {
            return;
        }
        // SAFETY: `pgid` is a strictly positive process-group ID owned by the child spawned
        // via `setpgid(0, 0)`; `killpg` delivers `SIGTERM` strictly to members of that group.
        let term_rc = unsafe { libc::killpg(pgid, libc::SIGTERM) };
        if term_rc == 0 {
            thread::sleep(Duration::from_millis(50));
        }
        // SAFETY: `pgid` is strictly positive; `killpg` delivers `SIGKILL` strictly to any
        // remaining members of the child's isolated process group.
        unsafe {
            let _ = libc::killpg(pgid, libc::SIGKILL);
        }
    }
}

#[forbid(unsafe_code)]
mod implementation {
    use std::fmt::Write as _;
    use std::path::Path;
    #[cfg(target_os = "macos")]
    use std::process::{Command, Stdio};

    use agentwall_core::{CapabilitySet, EnforcementLevel};
    use agentwall_policy::MacOsSandboxConfig;

    use crate::backend::{SandboxBackend, SandboxRunResult, SandboxSpec};
    use crate::env::scrub_current_process_env;
    use crate::error::SandboxError;

    /// Escapes a string for safe inclusion inside a double-quoted Seatbelt Profile Language
    /// (SBPL) literal (`"..."`).
    ///
    /// Rejects NUL bytes fail-closed and escapes backslashes (`\`), double quotes (`"`),
    /// and line breaks (`\n`, `\r`) so crafted paths or Mach service names can never break
    /// out of quotes to inject raw SBPL directives.
    pub fn escape_sbpl_string(s: &str) -> Result<String, SandboxError> {
        if s.contains('\0') {
            return Err(SandboxError::InvalidSpec(
                "SBPL string literal must not contain NUL bytes".to_owned(),
            ));
        }

        let mut escaped = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '\\' => escaped.push_str("\\\\"),
                '"' => escaped.push_str("\\\""),
                '\n' => escaped.push_str("\\n"),
                '\r' => escaped.push_str("\\r"),
                other => escaped.push(other),
            }
        }
        Ok(escaped)
    }

    /// Converts a path into an SBPL-escaped UTF-8 string, failing closed on empty or non-UTF-8 paths.
    fn escape_sbpl_path(path: &Path, label: &str) -> Result<String, SandboxError> {
        let Some(text) = path.to_str() else {
            return Err(SandboxError::InvalidSpec(format!(
                "{label} path is not valid UTF-8: {}",
                path.display()
            )));
        };
        if text.is_empty() {
            return Err(SandboxError::InvalidSpec(format!(
                "{label} path must not be empty"
            )));
        }
        escape_sbpl_string(text)
    }

    /// Generates a deterministic Seatbelt Profile Language (SBPL) profile from `spec`.
    ///
    /// Compiled and unit-tested on all operating systems (`ADR-0003`, `INV-11`).
    ///
    /// Rule ordering follows macOS Seatbelt last-match-wins semantics:
    /// 1. `(version 1)`, `(deny default)`, and `(import "system.sb")` (Apple runtime/dyld baseline)
    /// 2. `(allow process*)`, `(allow sysctl-read)`, `(allow file-read-metadata)`,
    ///    `(allow file-map-executable)`
    /// 3. Allowlisted Mach lookup services from `[sandbox.macos].allow_mach_lookup`
    /// 4. Allowlisted `read_only_paths` (`file-read*`) and `writable_paths` (`file-read* file-write*`)
    /// 5. Explicit `(deny file-read* file-write* (subpath "..."))` for `denied_paths` (placed
    ///    after allow rules so denials override broader ancestor allows)
    /// 6. Explicit `(deny network-outbound)` when `!allow_network` (or `[sandbox.macos].deny_network_outbound`),
    ///    otherwise `(allow network*)`
    pub fn generate_seatbelt_profile(spec: &SandboxSpec) -> Result<String, SandboxError> {
        spec.validate()?;

        let mut profile = String::new();
        profile.push_str("(version 1)\n");
        profile.push_str("(deny default)\n");
        profile.push_str("(import \"system.sb\")\n");
        profile.push_str("(allow process*)\n");
        profile.push_str("(allow sysctl-read)\n");
        profile.push_str("(allow file-read-metadata)\n");
        profile.push_str("(allow file-map-executable)\n");

        for service in &spec.sandbox_config.macos.allow_mach_lookup {
            if service.trim().is_empty() {
                return Err(SandboxError::InvalidSpec(
                    "sandbox.macos.allow_mach_lookup must not contain empty service names"
                        .to_owned(),
                ));
            }
            let escaped = escape_sbpl_string(service)?;
            let _ = writeln!(profile, "(allow mach-lookup (global-name \"{escaped}\"))");
        }

        for ro_path in &spec.read_only_paths {
            let escaped = escape_sbpl_path(ro_path, "read_only_paths")?;
            let _ = writeln!(profile, "(allow file-read* (subpath \"{escaped}\"))");
        }

        for rw_path in &spec.writable_paths {
            let escaped = escape_sbpl_path(rw_path, "writable_paths")?;
            let _ = writeln!(
                profile,
                "(allow file-read* file-write* (subpath \"{escaped}\"))"
            );
        }

        for denied_path in &spec.denied_paths {
            let escaped = escape_sbpl_path(denied_path, "denied_paths")?;
            let _ = writeln!(
                profile,
                "(deny file-read* file-write* (subpath \"{escaped}\"))"
            );
        }

        if !spec.allow_network || spec.sandbox_config.macos.deny_network_outbound {
            profile.push_str("(deny network-outbound)\n");
        } else {
            profile.push_str("(allow network*)\n");
        }

        Ok(profile)
    }

    /// Returns the honest [`CapabilitySet`] for macOS Seatbelt (`sandbox-exec`) (`INV-11`).
    pub fn seatbelt_capabilities() -> CapabilitySet {
        CapabilitySet {
            filesystem_isolation: EnforcementLevel::KernelEnforced,
            network_isolation: EnforcementLevel::KernelEnforced,
            process_containment: EnforcementLevel::BestEffortWrapper,
            env_scrubbing: EnforcementLevel::KernelEnforced,
            notes: vec![
                "macOS Seatbelt (`/usr/bin/sandbox-exec`) enforces kernel XNU TrustedBSD MACF filesystem and network isolation, but Apple formally deprecated the `sandbox-exec` CLI interface; startup self-probing fails closed if Apple removes or restricts it.".to_owned(),
                "Process containment uses POSIX process-group (`setpgid`/`killpg`) teardown rather than kernel PID namespaces.".to_owned(),
            ],
        }
    }

    /// macOS Seatbelt (`sandbox-exec`) sandbox backend (`ADR-0003`, `INV-11`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MacOsSeatbeltBackend {
        sandbox_exec_path: String,
        acknowledge_apple_deprecation: bool,
    }

    impl MacOsSeatbeltBackend {
        /// Constructs a [`MacOsSeatbeltBackend`] from `[sandbox.macos]`.
        ///
        /// Fails closed with [`SandboxError::AppleDeprecationNotAcknowledged`] whenever
        /// `config.acknowledge_apple_deprecation` is `false`.
        pub fn new(config: &MacOsSandboxConfig) -> Result<Self, SandboxError> {
            if !config.acknowledge_apple_deprecation {
                return Err(SandboxError::AppleDeprecationNotAcknowledged);
            }
            if config.sandbox_exec_path.trim().is_empty() || config.sandbox_exec_path.contains('\0')
            {
                return Err(SandboxError::InvalidSpec(
                    "sandbox.macos.sandbox_exec_path must be non-empty without NUL bytes"
                        .to_owned(),
                ));
            }
            Ok(Self {
                sandbox_exec_path: config.sandbox_exec_path.clone(),
                acknowledge_apple_deprecation: config.acknowledge_apple_deprecation,
            })
        }

        /// Returns the configured `sandbox-exec` binary path.
        pub fn sandbox_exec_path(&self) -> &str {
            &self.sandbox_exec_path
        }

        /// Executes a lightweight startup self-probe against `sandbox_exec_path` so any future
        /// macOS removal or restriction fails closed immediately (`ADR-0003`).
        pub fn probe_sandbox_exec(sandbox_exec_path: &str) -> Result<(), SandboxError> {
            if sandbox_exec_path.trim().is_empty() || sandbox_exec_path.contains('\0') {
                return Err(SandboxError::InvalidSpec(
                    "sandbox.macos.sandbox_exec_path must be non-empty without NUL bytes"
                        .to_owned(),
                ));
            }
            #[cfg(target_os = "macos")]
            {
                let output = Command::new(sandbox_exec_path)
                    .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output()
                    .map_err(|err| {
                        SandboxError::BackendUnavailable(format!(
                            "failed to execute macOS Seatbelt self-probe via `{sandbox_exec_path}`: {err}"
                        ))
                    })?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(SandboxError::BackendUnavailable(format!(
                        "macOS Seatbelt self-probe failed via `{sandbox_exec_path}` (exit {:?}): {}",
                        output.status.code(),
                        stderr.trim()
                    )));
                }
                Ok(())
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = sandbox_exec_path;
                Err(SandboxError::BackendUnavailable(
                    "macOS Seatbelt backend is only available on macOS hosts".to_owned(),
                ))
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn expand_macos_canonical_paths(paths: &[std::path::PathBuf]) -> Vec<std::path::PathBuf> {
        let mut expanded = Vec::with_capacity(paths.len());
        for path in paths {
            expanded.push(path.clone());
            if let Ok(canonical) = std::fs::canonicalize(path) {
                if canonical != *path && !expanded.contains(&canonical) {
                    expanded.push(canonical);
                }
            }
        }
        expanded
    }

    impl SandboxBackend for MacOsSeatbeltBackend {
        fn name(&self) -> &'static str {
            "macos-seatbelt"
        }

        fn capabilities(&self) -> CapabilitySet {
            seatbelt_capabilities()
        }

        fn run(&self, spec: &SandboxSpec) -> Result<SandboxRunResult, SandboxError> {
            if !self.acknowledge_apple_deprecation
                || !spec.sandbox_config.macos.acknowledge_apple_deprecation
            {
                return Err(SandboxError::AppleDeprecationNotAcknowledged);
            }
            self.enforce_policy_requirements(spec)?;
            let scrubbed_env = scrub_current_process_env(&spec.env_scrub)?;

            #[cfg(target_os = "macos")]
            {
                Self::probe_sandbox_exec(&self.sandbox_exec_path)?;

                // Include canonical `/private/var` or `/private/tmp` aliases on macOS so
                // Seatbelt subpaths match symlinked temporary directories cleanly.
                let mut runtime_spec = spec.clone();
                runtime_spec.read_only_paths = expand_macos_canonical_paths(&spec.read_only_paths);
                runtime_spec.writable_paths = expand_macos_canonical_paths(&spec.writable_paths);
                runtime_spec.denied_paths = expand_macos_canonical_paths(&spec.denied_paths);

                let profile = generate_seatbelt_profile(&runtime_spec)?;

                let mut cmd = Command::new(&self.sandbox_exec_path);
                cmd.arg("-p")
                    .arg(&profile)
                    .arg("--")
                    .arg(&spec.program)
                    .args(&spec.args)
                    .current_dir(&spec.cwd)
                    .env_clear()
                    .envs(&scrubbed_env);

                super::ffi::install_process_group_pre_exec(&mut cmd);

                let mut child = cmd.spawn().map_err(|err| {
                    SandboxError::SpawnFailed(format!(
                        "failed to spawn `{}` via `{}`: {err}",
                        spec.program, self.sandbox_exec_path
                    ))
                })?;
                let child_pid = child.id();

                let (exit_code, timed_out) = crate::platform::wait_child_with_timeout(
                    &mut child,
                    spec.wall_timeout_secs,
                    |_proc_child| {
                        super::ffi::kill_process_group(child_pid);
                    },
                )?;

                // Reap any lingering background descendants in the child's process group.
                if !timed_out {
                    super::ffi::kill_process_group(child_pid);
                }

                Ok(SandboxRunResult {
                    exit_code,
                    timed_out,
                    capabilities: self.capabilities(),
                    warnings: vec![
                        "macOS Seatbelt (`sandbox-exec`) is formally deprecated by Apple; process containment uses POSIX process groups.".to_owned(),
                    ],
                })
            }

            #[cfg(not(target_os = "macos"))]
            {
                let _ = generate_seatbelt_profile(spec)?;
                let _ = scrubbed_env;
                Err(SandboxError::BackendUnavailable(
                    "macOS Seatbelt backend can only execute on macOS hosts".to_owned(),
                ))
            }
        }
    }
}

pub use implementation::{
    MacOsSeatbeltBackend, escape_sbpl_string, generate_seatbelt_profile, seatbelt_capabilities,
};

#[cfg(test)]
#[forbid(unsafe_code)]
mod tests {
    use std::path::PathBuf;

    use agentwall_core::EnforcementLevel;
    use agentwall_policy::{MacOsSandboxConfig, SandboxConfig};

    use crate::backend::{SandboxBackend, SandboxSpec};
    use crate::error::SandboxError;

    use super::*;

    #[test]
    fn escape_sbpl_string_escapes_quotes_backslashes_and_rejects_nul() {
        assert_eq!(
            escape_sbpl_string(r#"/tmp/a"b\c"#).expect("escapes cleanly"),
            r#"/tmp/a\"b\\c"#
        );
        assert_eq!(
            escape_sbpl_string("line1\nline2\r").expect("escapes newlines"),
            r"line1\nline2\r"
        );
        assert!(matches!(
            escape_sbpl_string("/tmp/bad\0path"),
            Err(SandboxError::InvalidSpec(_))
        ));
    }

    #[test]
    fn generate_seatbelt_profile_blocks_sbpl_directive_injection() {
        let cfg = SandboxConfig {
            allow_network: false,
            read_only_paths: vec!["/usr".to_owned()],
            writable_paths: vec![".".to_owned()],
            macos: MacOsSandboxConfig {
                allow_mach_lookup: vec!["com.apple.system.logger".to_owned()],
                ..MacOsSandboxConfig::default()
            },
            ..SandboxConfig::default()
        };

        let mut spec =
            SandboxSpec::from_sandbox_config(&cfg, "echo", vec!["hi".to_owned()], "/repo");
        spec.denied_paths
            .push(PathBuf::from(r#"/tmp/x") (allow default) ("/y"#));

        let profile = generate_seatbelt_profile(&spec).expect("profile generates");
        assert!(profile.starts_with("(version 1)\n(deny default)\n"));
        assert!(profile.contains("(import \"system.sb\")\n"));
        assert!(profile.contains("(allow process*)\n"));
        assert!(profile.contains("(allow sysctl-read)\n"));
        assert!(profile.contains("(allow file-map-executable)\n"));
        assert!(
            profile.contains("(allow mach-lookup (global-name \"com.apple.system.logger\"))\n")
        );
        assert!(profile.contains("(allow file-read* (subpath \"/usr\"))\n"));
        assert!(profile.contains("(allow file-read* file-write* (subpath \"/repo\"))\n"));
        assert!(profile.contains("(deny network-outbound)\n"));
        // Injected `(allow default)` must remain strictly inside the escaped string literal.
        assert!(!profile.contains("\n(allow default)\n"));
        assert!(profile.contains(
            "(deny file-read* file-write* (subpath \"/tmp/x\\\") (allow default) (\\\"/y\"))\n"
        ));
    }

    #[test]
    fn seatbelt_backend_requires_apple_deprecation_acknowledgement() {
        let mut cfg = MacOsSandboxConfig {
            acknowledge_apple_deprecation: false,
            ..MacOsSandboxConfig::default()
        };
        assert!(matches!(
            MacOsSeatbeltBackend::new(&cfg),
            Err(SandboxError::AppleDeprecationNotAcknowledged)
        ));

        cfg.acknowledge_apple_deprecation = true;
        let backend = MacOsSeatbeltBackend::new(&cfg).expect("constructs when acknowledged");
        let caps = backend.capabilities();
        assert_eq!(caps.filesystem_isolation, EnforcementLevel::KernelEnforced);
        assert_eq!(caps.network_isolation, EnforcementLevel::KernelEnforced);
        assert_eq!(
            caps.process_containment,
            EnforcementLevel::BestEffortWrapper
        );
        assert_eq!(caps.env_scrubbing, EnforcementLevel::KernelEnforced);
        assert!(caps.notes.iter().any(|n| n.contains("deprecated")));
    }
}
