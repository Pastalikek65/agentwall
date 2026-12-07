//! Cross-platform OS sandbox backend contract (`ADR-0003`, `INV-11`).
//!
//! Defines [`SandboxSpec`], [`SandboxRunResult`], [`SandboxBackend`], and deterministic
//! cross-platform path variable expansion (`~`, `$PWD`, `${PWD}`).

use std::path::{Path, PathBuf};

use agentwall_core::CapabilitySet;
use agentwall_policy::{PolicyConfig, SandboxConfig};
use serde::{Deserialize, Serialize};

use crate::env::EnvScrubConfig;
use crate::error::SandboxError;

/// Complete, platform-agnostic execution specification passed to a [`SandboxBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSpec {
    /// Executable name or path to invoke directly (never via an implicit shell).
    pub program: String,
    /// Positional arguments passed to `program`.
    pub args: Vec<String>,
    /// Working directory for child process execution.
    pub cwd: PathBuf,
    /// Whether outbound network access is permitted inside the sandbox.
    pub allow_network: bool,
    /// Fail closed when the host backend cannot enforce kernel MAC filesystem isolation (`INV-11`).
    pub require_kernel_isolation: bool,
    /// Host paths mounted or allowed read-only (with `~` and `$PWD`/`${PWD}` expanded).
    pub read_only_paths: Vec<PathBuf>,
    /// Host paths mounted or allowed writable (with `~` and `$PWD`/`${PWD}` expanded).
    pub writable_paths: Vec<PathBuf>,
    /// Host paths explicitly masked or denied (with `~` and `$PWD`/`${PWD}` expanded).
    pub denied_paths: Vec<PathBuf>,
    /// Child process environment scrubbing configuration (`INV-11`).
    pub env_scrub: EnvScrubConfig,
    /// Optional maximum concurrent child process limit.
    pub max_processes: Option<u32>,
    /// Optional maximum memory limit in MiB.
    pub max_memory_mb: Option<u64>,
    /// Optional maximum wall-clock runtime in seconds before termination.
    pub wall_timeout_secs: Option<u64>,
    /// Full `[sandbox]` policy block including platform-specific subsections.
    pub sandbox_config: SandboxConfig,
}

impl SandboxSpec {
    /// Builds a [`SandboxSpec`] from a loaded [`PolicyConfig`] and invocation parameters.
    pub fn from_policy(
        policy: &PolicyConfig,
        program: impl Into<String>,
        args: Vec<String>,
        cwd: impl Into<PathBuf>,
    ) -> Self {
        Self::from_sandbox_config(&policy.sandbox, program, args, cwd)
    }

    /// Builds a [`SandboxSpec`] directly from a [`SandboxConfig`] and invocation parameters.
    pub fn from_sandbox_config(
        sandbox: &SandboxConfig,
        program: impl Into<String>,
        args: Vec<String>,
        cwd: impl Into<PathBuf>,
    ) -> Self {
        let cwd = cwd.into();
        Self {
            program: program.into(),
            args,
            read_only_paths: sandbox
                .read_only_paths
                .iter()
                .map(|raw| expand_path_vars(raw, &cwd))
                .collect(),
            writable_paths: sandbox
                .writable_paths
                .iter()
                .map(|raw| expand_path_vars(raw, &cwd))
                .collect(),
            denied_paths: sandbox
                .denied_paths
                .iter()
                .map(|raw| expand_path_vars(raw, &cwd))
                .collect(),
            cwd,
            allow_network: sandbox.allow_network,
            require_kernel_isolation: sandbox.require_kernel_isolation,
            env_scrub: EnvScrubConfig::from_sandbox_config(sandbox),
            max_processes: (sandbox.max_processes > 0).then_some(sandbox.max_processes),
            max_memory_mb: (sandbox.max_memory_mb > 0).then_some(sandbox.max_memory_mb),
            wall_timeout_secs: (sandbox.timeout_seconds > 0).then_some(sandbox.timeout_seconds),
            sandbox_config: sandbox.clone(),
        }
    }

    /// Performs structural safety checks on this specification prior to backend dispatch.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.program.trim().is_empty() {
            return Err(SandboxError::InvalidSpec(
                "program must not be empty".to_owned(),
            ));
        }
        if self.program.contains('\0') {
            return Err(SandboxError::InvalidSpec(
                "program must not contain NUL bytes".to_owned(),
            ));
        }
        if self.args.iter().any(|arg| arg.contains('\0')) {
            return Err(SandboxError::InvalidSpec(
                "command arguments must not contain NUL bytes".to_owned(),
            ));
        }
        if self.cwd.as_os_str().is_empty() {
            return Err(SandboxError::InvalidSpec(
                "working directory (`cwd`) must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Structured execution outcome returned by [`SandboxBackend::run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRunResult {
    /// Child process exit status code (or non-zero termination code on signal/timeout).
    pub exit_code: i32,
    /// `true` when execution was terminated because `wall_timeout_secs` expired.
    pub timed_out: bool,
    /// Exact OS sandbox capability disclosure enforced for this run (`INV-11`).
    pub capabilities: CapabilitySet,
    /// Honest non-fatal notices emitted by the backend (e.g., Windows Job Object disclosure).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Honest cross-platform OS sandbox backend contract (`ADR-0003`, `INV-11`).
pub trait SandboxBackend: Send + Sync {
    /// Returns the canonical backend identifier (e.g., `"linux-bwrap"`, `"macos-seatbelt"`,
    /// `"windows-job-object"`).
    fn name(&self) -> &'static str;

    /// Returns the honest, machine-readable isolation capabilities of this backend on the current
    /// host OS.
    fn capabilities(&self) -> CapabilitySet;

    /// Enforces fail-closed policy prerequisites prior to spawning a child process (`INV-11`).
    ///
    /// Validates `spec` structurally and returns [`SandboxError::KernelIsolationRequired`] when
    /// `spec.require_kernel_isolation` is `true` and [`CapabilitySet::has_kernel_filesystem_isolation`]
    /// is `false`.
    fn enforce_policy_requirements(&self, spec: &SandboxSpec) -> Result<(), SandboxError> {
        spec.validate()?;
        let caps = self.capabilities();
        if spec.require_kernel_isolation && !caps.has_kernel_filesystem_isolation() {
            return Err(SandboxError::KernelIsolationRequired {
                backend: self.name().to_owned(),
                host_capabilities: caps,
                reason: "host backend does not provide KernelEnforced filesystem isolation"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Executes `spec` inside this backend's OS containment boundary.
    fn run(&self, spec: &SandboxSpec) -> Result<SandboxRunResult, SandboxError>;
}

/// Resolves the current user's home directory from `HOME` or `USERPROFILE`.
fn resolve_host_home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home));
        }
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        if !profile.is_empty() {
            return Some(PathBuf::from(profile));
        }
    }
    None
}

/// Returns `true` if `raw` represents a rooted or absolute POSIX, Windows drive, or UNC path.
fn is_rooted_or_absolute_str(raw: &str) -> bool {
    if raw.starts_with('/') || raw.starts_with('\\') {
        return true;
    }
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Replaces `${PWD}` and boundary-delimited `$PWD` occurrences with `cwd_str`.
fn replace_pwd_tokens(input: &str, cwd_str: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0;

    while idx < bytes.len() {
        if input[idx..].starts_with("${PWD}") {
            out.push_str(cwd_str);
            idx += "${PWD}".len();
            continue;
        }
        if input[idx..].starts_with("$PWD") {
            let after = idx + "$PWD".len();
            let boundary_ok = match bytes.get(after) {
                None => true,
                Some(&b) => !(b.is_ascii_alphanumeric() || b == b'_'),
            };
            if boundary_ok {
                out.push_str(cwd_str);
                idx = after;
                continue;
            }
        }
        let mut iter = input[idx..].chars();
        if let Some(ch) = iter.next() {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

/// Expands `~`, `$PWD`, and `${PWD}` in a policy path using an explicit optional `home` directory.
///
/// Relative paths (including `"."` and `"./..."`) are anchored against `cwd`. POSIX rooted paths
/// (`"/usr"`) and Windows drive/UNC paths (`"C:\\..."`, `"\\\\server\\share"`) are preserved
/// without mangling across platforms.
pub fn expand_path_vars_with_home(raw: &str, cwd: &Path, home: Option<&Path>) -> PathBuf {
    if raw.is_empty() {
        return PathBuf::new();
    }

    // Handle leading tilde (`~`, `~/...`, `~\...`). Leave `~otheruser/...` untouched.
    if raw == "~" {
        return home.map_or_else(|| PathBuf::from("~"), Path::to_path_buf);
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        let cwd_str = cwd.to_string_lossy();
        let expanded_rest = replace_pwd_tokens(rest, &cwd_str);
        return match home {
            Some(base) => {
                if expanded_rest.is_empty() {
                    base.to_path_buf()
                } else {
                    base.join(expanded_rest)
                }
            }
            None => PathBuf::from(raw),
        };
    }

    let cwd_str = cwd.to_string_lossy();
    let expanded = replace_pwd_tokens(raw, &cwd_str);

    if expanded == "." {
        return cwd.to_path_buf();
    }
    if let Some(rest) = expanded
        .strip_prefix("./")
        .or_else(|| expanded.strip_prefix(".\\"))
    {
        return if rest.is_empty() {
            cwd.to_path_buf()
        } else {
            cwd.join(rest)
        };
    }

    if is_rooted_or_absolute_str(&expanded) || expanded.starts_with('~') {
        PathBuf::from(expanded)
    } else {
        cwd.join(expanded)
    }
}

/// Expands `~`, `$PWD`, and `${PWD}` in a policy path using the host's `HOME` / `USERPROFILE`
/// environment variables and `cwd`.
pub fn expand_path_vars(raw: &str, cwd: &Path) -> PathBuf {
    let home = resolve_host_home_dir();
    expand_path_vars_with_home(raw, cwd, home.as_deref())
}

#[cfg(test)]
mod tests {
    use agentwall_core::EnforcementLevel;
    use agentwall_policy::PolicyLoader;

    use super::*;

    fn minimal_policy() -> PolicyConfig {
        PolicyLoader::from_str(
            r#"
version = 1

[defaults]
mcp_action = "ask"
shell_action = "ask"
"#,
        )
        .expect("minimal policy parses")
    }

    struct MockBackend {
        name: &'static str,
        caps: CapabilitySet,
    }

    impl SandboxBackend for MockBackend {
        fn name(&self) -> &'static str {
            self.name
        }

        fn capabilities(&self) -> CapabilitySet {
            self.caps.clone()
        }

        fn run(&self, spec: &SandboxSpec) -> Result<SandboxRunResult, SandboxError> {
            self.enforce_policy_requirements(spec)?;
            Ok(SandboxRunResult {
                exit_code: 0,
                timed_out: false,
                capabilities: self.caps.clone(),
                warnings: Vec::new(),
            })
        }
    }

    fn kernel_caps() -> CapabilitySet {
        CapabilitySet {
            filesystem_isolation: EnforcementLevel::KernelEnforced,
            network_isolation: EnforcementLevel::KernelEnforced,
            process_containment: EnforcementLevel::KernelEnforced,
            env_scrubbing: EnforcementLevel::KernelEnforced,
            notes: Vec::new(),
        }
    }

    fn windows_like_caps() -> CapabilitySet {
        CapabilitySet {
            filesystem_isolation: EnforcementLevel::Unsupported,
            network_isolation: EnforcementLevel::Unsupported,
            process_containment: EnforcementLevel::KernelEnforced,
            env_scrubbing: EnforcementLevel::BestEffortWrapper,
            notes: vec!["Windows Job Objects lack kernel MAC filesystem isolation".to_owned()],
        }
    }

    #[test]
    fn expand_path_vars_handles_tilde_pwd_relative_and_rooted_paths() {
        let cwd = Path::new("/workspace/project");
        let home = Some(Path::new("/home/alice"));

        assert_eq!(
            expand_path_vars_with_home("~", cwd, home),
            PathBuf::from("/home/alice")
        );
        assert_eq!(
            expand_path_vars_with_home("~/.ssh", cwd, home),
            Path::new("/home/alice").join(".ssh")
        );
        assert_eq!(
            expand_path_vars_with_home("~\\.aws", cwd, home),
            Path::new("/home/alice").join(".aws")
        );
        assert_eq!(
            expand_path_vars_with_home("~bob/.ssh", cwd, home),
            PathBuf::from("~bob/.ssh")
        );
        assert_eq!(
            expand_path_vars_with_home("~/.ssh", cwd, None),
            PathBuf::from("~/.ssh")
        );
        assert_eq!(
            expand_path_vars_with_home("$PWD", cwd, home),
            PathBuf::from("/workspace/project")
        );
        assert_eq!(
            expand_path_vars_with_home("${PWD}/target", cwd, home),
            PathBuf::from("/workspace/project/target")
        );
        assert_eq!(
            expand_path_vars_with_home("$PWD/src", cwd, home),
            PathBuf::from("/workspace/project/src")
        );
        // Must not corrupt `$PWD_EXTRA`.
        assert_eq!(
            expand_path_vars_with_home("$PWD_EXTRA", cwd, home),
            cwd.join("$PWD_EXTRA")
        );
        assert_eq!(
            expand_path_vars_with_home(".", cwd, home),
            PathBuf::from("/workspace/project")
        );
        assert_eq!(
            expand_path_vars_with_home("./out", cwd, home),
            cwd.join("out")
        );
        assert_eq!(
            expand_path_vars_with_home("/usr/bin", cwd, home),
            PathBuf::from("/usr/bin")
        );
        assert_eq!(
            expand_path_vars_with_home("C:\\Windows\\System32", cwd, home),
            PathBuf::from("C:\\Windows\\System32")
        );
    }

    #[test]
    fn from_policy_populates_spec_and_expands_paths() {
        let mut policy = minimal_policy();
        policy.sandbox.require_kernel_isolation = true;
        policy.sandbox.allow_network = false;
        policy.sandbox.read_only_paths = vec!["/usr".to_owned()];
        policy.sandbox.writable_paths = vec![".".to_owned(), "${PWD}/tmp".to_owned()];
        policy.sandbox.denied_paths = vec!["~/.ssh".to_owned()];
        policy.sandbox.env_allowlist = vec!["PATH".to_owned()];
        policy.sandbox.env_denylist_globs = vec!["*_KEY".to_owned()];
        policy.sandbox.max_processes = 32;
        policy.sandbox.max_memory_mb = 512;
        policy.sandbox.timeout_seconds = 90;

        let cwd = PathBuf::from("/repo");
        let spec = SandboxSpec::from_policy(&policy, "git", vec!["status".to_owned()], cwd.clone());

        assert_eq!(spec.program, "git");
        assert_eq!(spec.args, vec!["status"]);
        assert_eq!(spec.cwd, cwd);
        assert!(!spec.allow_network);
        assert!(spec.require_kernel_isolation);
        assert_eq!(spec.read_only_paths, vec![PathBuf::from("/usr")]);
        assert_eq!(
            spec.writable_paths,
            vec![PathBuf::from("/repo"), PathBuf::from("/repo/tmp")]
        );
        assert_eq!(spec.max_processes, Some(32));
        assert_eq!(spec.max_memory_mb, Some(512));
        assert_eq!(spec.wall_timeout_secs, Some(90));
        assert_eq!(spec.env_scrub.allowlist, vec!["PATH"]);
        assert_eq!(spec.env_scrub.denylist_globs, vec!["*_KEY"]);
        assert!(spec.validate().is_ok());
    }

    #[test]
    fn enforce_policy_requirements_fails_closed_without_kernel_fs_isolation() {
        let mut policy = minimal_policy();
        policy.sandbox.require_kernel_isolation = true;
        let spec = SandboxSpec::from_policy(&policy, "echo", vec!["hi".to_owned()], "/repo");

        let windows_mock = MockBackend {
            name: "windows-job-object",
            caps: windows_like_caps(),
        };
        let err = windows_mock
            .enforce_policy_requirements(&spec)
            .expect_err("must fail closed when require_kernel_isolation = true");
        match err {
            SandboxError::KernelIsolationRequired {
                backend,
                host_capabilities,
                ..
            } => {
                assert_eq!(backend, "windows-job-object");
                assert!(!host_capabilities.has_kernel_filesystem_isolation());
            }
            other => panic!("expected KernelIsolationRequired, got {other:?}"),
        }

        // Same spec succeeds on a KernelEnforced backend.
        let linux_mock = MockBackend {
            name: "linux-bwrap",
            caps: kernel_caps(),
        };
        assert!(linux_mock.enforce_policy_requirements(&spec).is_ok());

        // When require_kernel_isolation is false, BestEffortWrapper/Unsupported proceeds honestly.
        let mut relaxed = spec;
        relaxed.require_kernel_isolation = false;
        assert!(windows_mock.enforce_policy_requirements(&relaxed).is_ok());
    }

    #[test]
    fn validate_rejects_empty_program_nul_bytes_and_empty_cwd() {
        let policy = minimal_policy();

        let empty_prog = SandboxSpec::from_policy(&policy, "   ", vec![], "/repo");
        assert!(matches!(
            empty_prog.validate(),
            Err(SandboxError::InvalidSpec(_))
        ));

        let nul_prog = SandboxSpec::from_policy(&policy, "git\0status", vec![], "/repo");
        assert!(matches!(
            nul_prog.validate(),
            Err(SandboxError::InvalidSpec(_))
        ));

        let nul_arg = SandboxSpec::from_policy(
            &policy,
            "git",
            vec!["ok".to_owned(), "bad\0".to_owned()],
            "/repo",
        );
        assert!(matches!(
            nul_arg.validate(),
            Err(SandboxError::InvalidSpec(_))
        ));

        let empty_cwd = SandboxSpec::from_policy(&policy, "git", vec![], "");
        assert!(matches!(
            empty_cwd.validate(),
            Err(SandboxError::InvalidSpec(_))
        ));
    }

    #[test]
    fn reference_policy_builds_valid_spec_and_scrubs_secrets() {
        let policy = PolicyLoader::from_str(include_str!("../../../examples/agentwall.toml"))
            .expect("reference policy parses");
        let spec = SandboxSpec::from_policy(&policy, "cargo", vec!["test".to_owned()], "/repo");
        assert!(spec.validate().is_ok());
        assert!(!spec.allow_network);
        assert_eq!(spec.writable_paths, vec![PathBuf::from("/repo")]);
        assert!(spec.env_scrub.env_clear);

        let scrubbed = crate::env::scrub_environment(
            vec![
                ("PATH".to_owned(), "/usr/bin".to_owned()),
                ("AWS_SECRET_ACCESS_KEY".to_owned(), "synthetic".to_owned()),
                (
                    "AGENTWALL_AUDIT_HMAC_KEY".to_owned(),
                    "synthetic".to_owned(),
                ),
            ],
            &spec.env_scrub,
        )
        .expect("reference env scrub compiles");
        assert_eq!(scrubbed.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert!(!scrubbed.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!scrubbed.contains_key("AGENTWALL_AUDIT_HMAC_KEY"));
    }
}
