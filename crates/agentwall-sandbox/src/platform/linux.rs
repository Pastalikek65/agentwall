//! Linux OS sandbox backends (`bwrap` namespaces and Landlock LSM; `ADR-0003`, `INV-11`, `INV-12`).
//!
//! All pure-Rust argument builders, Landlock rule planning, capability constructors, and
//! backend orchestration reside inside a `#[forbid(unsafe_code)]` module. Raw Linux syscalls
//! (`landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`, `prctl`,
//! `open`/`fcntl`/`close`) are strictly isolated inside `#[cfg(target_os = "linux")] mod ffi`
//! under `#![deny(unsafe_op_in_unsafe_fn)]` with mandatory `// SAFETY:` proofs.

#[cfg(target_os = "linux")]
mod ffi {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;

    use crate::error::SandboxError;

    use super::LandlockRulePlan;

    /// Flag to query the running kernel's highest supported Landlock ABI revision.
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

    /// Rule type constant for `struct landlock_path_beneath_attr`.
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // Landlock filesystem access flags (`<linux/landlock.h>`).
    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
    const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
    const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

    // Landlock ABI v4+ network access flags (`<linux/landlock.h>`).
    const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    /// ABI v1..=3 `struct landlock_ruleset_attr` (8 bytes).
    #[repr(C)]
    struct LandlockRulesetAttrV1 {
        handled_access_fs: u64,
    }

    /// ABI v4+ `struct landlock_ruleset_attr` (16 bytes).
    #[repr(C)]
    struct LandlockRulesetAttrV4 {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    /// Kernel `struct landlock_path_beneath_attr` (`__attribute__((packed))`, 12 bytes).
    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: libc::c_int,
    }

    /// RAII wrapper around an owned POSIX file descriptor (`O_CLOEXEC` enforced).
    pub(super) struct OwnedFd {
        fd: libc::c_int,
    }

    impl OwnedFd {
        /// Wraps an already-open non-negative file descriptor.
        fn new(fd: libc::c_int) -> Result<Self, SandboxError> {
            if fd < 0 {
                return Err(SandboxError::SpawnFailed(format!(
                    "expected valid file descriptor, got {fd}"
                )));
            }
            Ok(Self { fd })
        }

        /// Returns the underlying raw descriptor without transferring ownership.
        const fn as_raw(&self) -> libc::c_int {
            self.fd
        }
    }

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            // SAFETY: `OwnedFd` exclusively owns a valid non-negative file descriptor opened
            // by this module; closing it exactly once on drop releases the kernel FD without
            // risk of double-close.
            unsafe {
                let _ = libc::close(self.fd);
            }
        }
    }

    /// Computes all filesystem access bits supported by `abi_version`.
    const fn handled_fs_rights(abi_version: u32) -> u64 {
        let mut rights = LANDLOCK_ACCESS_FS_EXECUTE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_CHAR
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_SOCK
            | LANDLOCK_ACCESS_FS_MAKE_FIFO
            | LANDLOCK_ACCESS_FS_MAKE_BLOCK
            | LANDLOCK_ACCESS_FS_MAKE_SYM;
        if abi_version >= 2 {
            rights |= LANDLOCK_ACCESS_FS_REFER;
        }
        if abi_version >= 3 {
            rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        if abi_version >= 5 {
            rights |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
        }
        rights
    }

    /// Read-only access mask for a directory or regular file under `abi_version`.
    const fn read_only_rights(is_dir: bool) -> u64 {
        if is_dir {
            LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
        } else {
            LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE
        }
    }

    /// Read-write access mask for a directory or regular file under `abi_version`.
    const fn writable_rights(abi_version: u32, is_dir: bool) -> u64 {
        if is_dir {
            handled_fs_rights(abi_version)
        } else {
            let mut rights = LANDLOCK_ACCESS_FS_EXECUTE
                | LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE;
            if abi_version >= 3 {
                rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
            }
            if abi_version >= 5 {
                rights |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
            }
            rights
        }
    }

    /// Probes the running Linux kernel for the highest supported Landlock ABI revision.
    pub(super) fn probe_landlock_abi() -> Result<u32, SandboxError> {
        // SAFETY: `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` is the
        // documented read-only kernel ABI query syscall; passing a null pointer with size 0
        // and the version flag performs no memory dereference in the kernel.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                libc::c_ulong::from(LANDLOCK_CREATE_RULESET_VERSION),
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::BackendUnavailable(format!(
                "Linux Landlock LSM is unavailable on this kernel: {err}"
            )));
        }
        u32::try_from(ret).map_err(|_| {
            SandboxError::BackendUnavailable(format!(
                "kernel returned out-of-range Landlock ABI version: {ret}"
            ))
        })
    }

    /// Opens `path` with `O_PATH | O_CLOEXEC` in the parent process prior to `fork()`.
    fn open_path_cloexec(path: &Path) -> Result<OwnedFd, SandboxError> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            SandboxError::InvalidSpec(format!(
                "Landlock path contains interior NUL byte: {}",
                path.display()
            ))
        })?;
        // SAFETY: `c_path.as_ptr()` points to a valid NUL-terminated C string that outlives
        // the `libc::open` syscall; `O_PATH | O_CLOEXEC` opens a path reference without
        // dereferencing file contents and ensures automatic close on `execve()`.
        let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::SpawnFailed(format!(
                "failed to open Landlock path `{}` with O_PATH|O_CLOEXEC: {err}",
                path.display()
            )));
        }
        OwnedFd::new(raw_fd)
    }

    /// Ensures `FD_CLOEXEC` is set on `fd` so the descriptor never leaks across `execve()`.
    fn ensure_cloexec(fd: &OwnedFd) -> Result<(), SandboxError> {
        // SAFETY: `fd.as_raw()` is a live descriptor owned by `fd`; `F_SETFD` with `FD_CLOEXEC`
        // modifies only the per-descriptor close-on-exec flag with no pointer arguments.
        let ret = unsafe { libc::fcntl(fd.as_raw(), libc::F_SETFD, libc::FD_CLOEXEC) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::SpawnFailed(format!(
                "failed to set FD_CLOEXEC on Landlock ruleset FD: {err}"
            )));
        }
        Ok(())
    }

    /// Adds a single `LANDLOCK_RULE_PATH_BENEATH` rule for `path` to `ruleset_fd`.
    fn add_path_rule(
        ruleset_fd: &OwnedFd,
        path: &Path,
        writable: bool,
        abi_version: u32,
    ) -> Result<(), SandboxError> {
        let metadata = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(SandboxError::SpawnFailed(format!(
                    "failed to stat Landlock path `{}`: {err}",
                    path.display()
                )));
            }
        };

        let path_fd = open_path_cloexec(path)?;
        let allowed_access = if writable {
            writable_rights(abi_version, metadata.is_dir())
        } else {
            read_only_rights(metadata.is_dir())
        };
        let attr = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd: path_fd.as_raw(),
        };

        // SAFETY: `ruleset_fd` and `path_fd` are valid open descriptors owned by this function,
        // and `&raw const attr` points to a properly initialized packed `LandlockPathBeneathAttr`
        // matching the Linux UAPI ABI for `LANDLOCK_RULE_PATH_BENEATH` for the syscall duration.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                libc::c_long::from(ruleset_fd.as_raw()),
                libc::c_ulong::from(LANDLOCK_RULE_PATH_BENEATH),
                (&raw const attr).cast::<libc::c_void>(),
                0 as libc::c_ulong,
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::SpawnFailed(format!(
                "landlock_add_rule failed for `{}`: {err}",
                path.display()
            )));
        }
        // `path_fd` drops here in the parent before `fork()`.
        Ok(())
    }

    /// Builds a complete `O_CLOEXEC` Landlock ruleset FD in the parent process *before* `fork()`.
    ///
    /// All path opens (`O_PATH | O_CLOEXEC`), `stat` checks, and `landlock_add_rule` calls occur
    /// strictly in the parent process so the child's `pre_exec` hook stays 100% async-signal-safe
    /// (`ADR-0003`).
    pub(super) fn build_ruleset_fd(plan: &LandlockRulePlan) -> Result<OwnedFd, SandboxError> {
        let handled_fs = handled_fs_rights(plan.abi_version);
        let raw_fd = if plan.abi_version >= 4 && plan.deny_tcp_network {
            let attr = LandlockRulesetAttrV4 {
                handled_access_fs: handled_fs,
                handled_access_net: LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
            };
            // SAFETY: `&raw const attr` points to an initialized 16-byte ABI v4+
            // `landlock_ruleset_attr` whose exact byte size is passed to `landlock_create_ruleset`.
            unsafe {
                libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    (&raw const attr).cast::<libc::c_void>(),
                    std::mem::size_of::<LandlockRulesetAttrV4>(),
                    0 as libc::c_ulong,
                )
            }
        } else {
            let attr = LandlockRulesetAttrV1 {
                handled_access_fs: handled_fs,
            };
            // SAFETY: `&raw const attr` points to an initialized 8-byte ABI v1+
            // `landlock_ruleset_attr` whose exact byte size is passed to `landlock_create_ruleset`.
            unsafe {
                libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    (&raw const attr).cast::<libc::c_void>(),
                    std::mem::size_of::<LandlockRulesetAttrV1>(),
                    0 as libc::c_ulong,
                )
            }
        };

        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::SpawnFailed(format!(
                "landlock_create_ruleset failed (ABI v{}): {err}",
                plan.abi_version
            )));
        }

        let ruleset_fd = libc::c_int::try_from(raw_fd)
            .map_err(|_| {
                SandboxError::SpawnFailed(format!(
                    "landlock_create_ruleset returned out-of-range FD: {raw_fd}"
                ))
            })
            .and_then(OwnedFd::new)?;
        ensure_cloexec(&ruleset_fd)?;

        for ro_path in &plan.read_only_paths {
            add_path_rule(&ruleset_fd, ro_path, false, plan.abi_version)?;
        }
        for rw_path in &plan.writable_paths {
            add_path_rule(&ruleset_fd, rw_path, true, plan.abi_version)?;
        }

        Ok(ruleset_fd)
    }

    /// Registers an async-signal-safe `pre_exec` hook on `cmd` that enforces `PR_SET_PDEATHSIG`,
    /// `PR_SET_NO_NEW_PRIVS`, and `landlock_restrict_self(ruleset_fd, 0)` after `fork()`.
    ///
    /// The caller MUST keep `ruleset_fd` alive until after `cmd.spawn()` returns; the child
    /// inherits the descriptor across `fork()`, restricts itself, and the kernel closes it
    /// automatically on `execve()` because `FD_CLOEXEC` is set (`ADR-0003`).
    pub(super) fn install_landlock_pre_exec(
        cmd: &mut Command,
        ruleset_fd: &OwnedFd,
        die_with_parent: bool,
    ) {
        let raw_ruleset_fd = ruleset_fd.as_raw();
        // SAFETY: The `pre_exec` closure runs in the forked child before `execve()` in a
        // potentially multi-threaded host process. It performs ZERO heap allocations, ZERO
        // Rust locks, and ZERO formatting—invoking strictly async-signal-safe raw Linux
        // syscalls (`prctl` and `SYS_landlock_restrict_self`). `raw_ruleset_fd` remains open
        // in the parent across `spawn()`, is inherited by the child across `fork()`, and is
        // marked `FD_CLOEXEC` so it closes automatically on `execve()`.
        unsafe {
            cmd.pre_exec(move || {
                if die_with_parent {
                    // Best-effort direct-child termination if parent dies unexpectedly.
                    let _ = libc::prctl(
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGKILL as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    );
                }
                if libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::syscall(
                    libc::SYS_landlock_restrict_self,
                    libc::c_long::from(raw_ruleset_fd),
                    0 as libc::c_ulong,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

#[forbid(unsafe_code)]
mod implementation {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    #[cfg(target_os = "linux")]
    use std::process::{Command, Stdio};

    use agentwall_core::{CapabilitySet, EnforcementLevel};
    use agentwall_policy::{LinuxSandboxBackend, LinuxSandboxConfig};

    use crate::backend::{SandboxBackend, SandboxRunResult, SandboxSpec};
    use crate::env::scrub_current_process_env;
    use crate::error::SandboxError;

    /// Pure-Rust representation of a Landlock LSM policy plan derived from a [`SandboxSpec`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LandlockRulePlan {
        /// Target Linux Landlock ABI revision (`>= 1`).
        pub abi_version: u32,
        /// Paths granted read-only Landlock rules.
        pub read_only_paths: Vec<PathBuf>,
        /// Paths granted read-write Landlock rules.
        pub writable_paths: Vec<PathBuf>,
        /// Paths excluded from Landlock allow rules (recorded for audit transparency because
        /// Landlock is strictly additive allowlist-based and cannot carve deny holes under an
        /// allowed ancestor).
        pub denied_paths: Vec<PathBuf>,
        /// Whether TCP bind/connect denial via Landlock ABI v4+ network rules is active.
        pub deny_tcp_network: bool,
        /// Honest non-fatal advisories computed while preparing the Landlock plan.
        pub warnings: Vec<String>,
    }

    /// Validates that `path` is non-empty valid UTF-8 with no interior NUL bytes.
    fn path_to_clean_utf8(path: &Path, label: &str) -> Result<String, SandboxError> {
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
        if text.contains('\0') {
            return Err(SandboxError::InvalidSpec(format!(
                "{label} path must not contain NUL bytes"
            )));
        }
        Ok(text.to_owned())
    }

    /// Builds deterministic Bubblewrap (`bwrap`) CLI arguments from `spec` and `scrubbed_env`.
    ///
    /// Compiled and unit-tested on all operating systems (`ADR-0003`, `INV-11`). Mount order:
    /// 1. `--dev /dev` and `--proc /proc`
    /// 2. `--ro-bind <p> <p>` for each path in `spec.read_only_paths`
    /// 3. `--bind <p> <p>` for each path in `spec.writable_paths`
    /// 4. `--tmpfs <p>` for each path in `spec.denied_paths` (placed last to mask subtrees)
    /// 5. Namespace flags (`--unshare-net`, `--unshare-pid`, `--unshare-ipc`, `--die-with-parent`)
    /// 6. `--clearenv` + deterministic `--setenv K V` entries
    /// 7. `--chdir <cwd>` followed by `-- <program> <args...>`
    pub fn build_bwrap_args(
        spec: &SandboxSpec,
        scrubbed_env: &BTreeMap<String, String>,
    ) -> Result<Vec<String>, SandboxError> {
        spec.validate()?;

        let mut args = vec![
            "--dev".to_owned(),
            "/dev".to_owned(),
            "--proc".to_owned(),
            "/proc".to_owned(),
        ];

        for ro_path in &spec.read_only_paths {
            let p = path_to_clean_utf8(ro_path, "read_only_paths")?;
            args.push("--ro-bind".to_owned());
            args.push(p.clone());
            args.push(p);
        }

        for rw_path in &spec.writable_paths {
            let p = path_to_clean_utf8(rw_path, "writable_paths")?;
            args.push("--bind".to_owned());
            args.push(p.clone());
            args.push(p);
        }

        for denied_path in &spec.denied_paths {
            let p = path_to_clean_utf8(denied_path, "denied_paths")?;
            args.push("--tmpfs".to_owned());
            args.push(p);
        }

        if !spec.allow_network || spec.sandbox_config.linux.unshare_net {
            args.push("--unshare-net".to_owned());
        }
        if spec.sandbox_config.linux.unshare_pid {
            args.push("--unshare-pid".to_owned());
        }
        if spec.sandbox_config.linux.unshare_ipc {
            args.push("--unshare-ipc".to_owned());
        }
        if spec.sandbox_config.linux.die_with_parent {
            args.push("--die-with-parent".to_owned());
        }

        args.push("--clearenv".to_owned());
        for (key, value) in scrubbed_env {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(SandboxError::EnvScrub(format!(
                    "invalid scrubbed environment variable name: `{key}`"
                )));
            }
            if value.contains('\0') {
                return Err(SandboxError::EnvScrub(format!(
                    "environment variable `{key}` contains a NUL byte"
                )));
            }
            args.push("--setenv".to_owned());
            args.push(key.clone());
            args.push(value.clone());
        }

        let cwd_str = path_to_clean_utf8(&spec.cwd, "cwd")?;
        args.push("--chdir".to_owned());
        args.push(cwd_str);
        args.push("--".to_owned());
        args.push(spec.program.clone());
        args.extend(spec.args.iter().cloned());

        Ok(args)
    }

    /// Builds a pure-Rust [`LandlockRulePlan`] from `spec` and a detected/target Landlock ABI
    /// revision (`>= 1`).
    pub fn build_landlock_rule_plan(
        spec: &SandboxSpec,
        abi_version: u32,
    ) -> Result<LandlockRulePlan, SandboxError> {
        spec.validate()?;
        if abi_version == 0 {
            return Err(SandboxError::BackendUnavailable(
                "Landlock ABI version must be >= 1".to_owned(),
            ));
        }

        let mut warnings = Vec::new();
        let deny_network_requested = !spec.allow_network || spec.sandbox_config.linux.unshare_net;
        let deny_tcp_network = deny_network_requested && abi_version >= 4;

        if deny_network_requested && abi_version < 4 {
            warnings.push(format!(
                "Landlock ABI v{abi_version} (kernel < 6.7) does not support network isolation; outbound network is NOT kernel-restricted"
            ));
        } else if deny_tcp_network {
            warnings.push(format!(
                "Landlock ABI v{abi_version} restricts TCP bind/connect only; UDP traffic is not restricted by Landlock"
            ));
        }

        let mut read_only_paths = Vec::new();
        for path in &spec.read_only_paths {
            let _ = path_to_clean_utf8(path, "read_only_paths")?;
            if spec.denied_paths.iter().any(|denied| denied == path) {
                continue;
            }
            read_only_paths.push(path.clone());
        }

        let mut writable_paths = Vec::new();
        for path in &spec.writable_paths {
            let _ = path_to_clean_utf8(path, "writable_paths")?;
            if spec.denied_paths.iter().any(|denied| denied == path) {
                continue;
            }
            writable_paths.push(path.clone());
        }

        for denied in &spec.denied_paths {
            let _ = path_to_clean_utf8(denied, "denied_paths")?;
            let shadowed_by_allowed = read_only_paths
                .iter()
                .chain(writable_paths.iter())
                .any(|allowed| denied.starts_with(allowed) && denied != allowed);
            if shadowed_by_allowed {
                warnings.push(format!(
                    "Landlock is purely allowlist-based and cannot carve a deny rule for `{}` under an allowed ancestor; use `bwrap` for subtree tmpfs masking",
                    denied.display()
                ));
            }
        }

        Ok(LandlockRulePlan {
            abi_version,
            read_only_paths,
            writable_paths,
            denied_paths: spec.denied_paths.clone(),
            deny_tcp_network,
            warnings,
        })
    }

    /// Returns the honest [`CapabilitySet`] for Linux Bubblewrap (`bwrap`) namespaces (`INV-11`).
    pub fn bwrap_capabilities() -> CapabilitySet {
        CapabilitySet {
            filesystem_isolation: EnforcementLevel::KernelEnforced,
            network_isolation: EnforcementLevel::KernelEnforced,
            process_containment: EnforcementLevel::KernelEnforced,
            env_scrubbing: EnforcementLevel::KernelEnforced,
            notes: vec![
                "Linux Bubblewrap (`bwrap`) enforces mount (--ro-bind/--bind/--tmpfs), network (--unshare-net), IPC (--unshare-ipc), and PID (--unshare-pid --die-with-parent) namespaces with --clearenv.".to_owned(),
            ],
        }
    }

    /// Returns the honest [`CapabilitySet`] for native Linux Landlock LSM at `abi_version` (`INV-11`).
    pub fn landlock_capabilities(abi_version: u32) -> CapabilitySet {
        let (network_isolation, net_note) = if abi_version >= 4 {
            (
                EnforcementLevel::KernelEnforced,
                format!(
                    "Linux Landlock ABI v{abi_version} enforces TCP bind/connect network isolation only (UDP is not restricted)."
                ),
            )
        } else {
            (
                EnforcementLevel::Unsupported,
                format!(
                    "Linux Landlock ABI v{abi_version} (kernel < 6.7) does not support network isolation."
                ),
            )
        };

        CapabilitySet {
            filesystem_isolation: EnforcementLevel::KernelEnforced,
            network_isolation,
            process_containment: EnforcementLevel::BestEffortWrapper,
            env_scrubbing: EnforcementLevel::KernelEnforced,
            notes: vec![
                format!(
                    "Linux Landlock LSM (ABI v{abi_version}) enforces kernel filesystem allowlist confinement with PR_SET_NO_NEW_PRIVS."
                ),
                net_note,
                "Process containment uses PR_SET_PDEATHSIG for direct children rather than a full PID namespace.".to_owned(),
            ],
        }
    }

    /// Linux Bubblewrap (`bwrap`) namespace sandbox backend (`ADR-0003`, `INV-11`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LinuxBwrapBackend {
        bwrap_path: String,
    }

    impl LinuxBwrapBackend {
        /// Creates a [`LinuxBwrapBackend`] targeting `bwrap_path` (e.g., `"bwrap"` or `"/usr/bin/bwrap"`).
        pub fn new(bwrap_path: impl Into<String>) -> Self {
            Self {
                bwrap_path: bwrap_path.into(),
            }
        }

        /// Creates a [`LinuxBwrapBackend`] from `[sandbox.linux]` configuration.
        pub fn from_config(config: &LinuxSandboxConfig) -> Self {
            Self::new(config.bwrap_path.clone())
        }

        /// Returns the configured `bwrap` executable path.
        pub fn bwrap_path(&self) -> &str {
            &self.bwrap_path
        }

        /// Probes whether `bwrap_path` exists and can create unprivileged user/mount/PID/net namespaces.
        pub fn probe_bwrap(bwrap_path: &str) -> Result<(), SandboxError> {
            if bwrap_path.trim().is_empty() || bwrap_path.contains('\0') {
                return Err(SandboxError::InvalidSpec(
                    "sandbox.linux.bwrap_path must be non-empty without NUL bytes".to_owned(),
                ));
            }
            #[cfg(target_os = "linux")]
            {
                let output = Command::new(bwrap_path)
                    .args([
                        "--ro-bind",
                        "/",
                        "/",
                        "--unshare-pid",
                        "--unshare-ipc",
                        "--unshare-net",
                        "--die-with-parent",
                        "--",
                        "true",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output()
                    .map_err(|err| {
                        SandboxError::BackendUnavailable(format!(
                            "failed to invoke `{bwrap_path}` during capability probe: {err}"
                        ))
                    })?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(SandboxError::BackendUnavailable(format!(
                        "`{bwrap_path}` unprivileged namespace probe failed (exit {:?}): {}",
                        output.status.code(),
                        stderr.trim()
                    )));
                }
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = bwrap_path;
                Err(SandboxError::BackendUnavailable(
                    "Linux `bwrap` backend is only available on Linux hosts".to_owned(),
                ))
            }
        }
    }

    impl SandboxBackend for LinuxBwrapBackend {
        fn name(&self) -> &'static str {
            "linux-bwrap"
        }

        fn capabilities(&self) -> CapabilitySet {
            bwrap_capabilities()
        }

        fn run(&self, spec: &SandboxSpec) -> Result<SandboxRunResult, SandboxError> {
            self.enforce_policy_requirements(spec)?;
            let scrubbed_env = scrub_current_process_env(&spec.env_scrub)?;

            #[cfg(target_os = "linux")]
            {
                let mut warnings = Vec::new();
                let mut runtime_spec = spec.clone();
                runtime_spec.read_only_paths = spec
                    .read_only_paths
                    .iter()
                    .filter(|p| {
                        let exists = p.exists();
                        if !exists {
                            warnings.push(format!(
                                "skipped non-existent host read_only_path `{}`",
                                p.display()
                            ));
                        }
                        exists
                    })
                    .cloned()
                    .collect();

                let bwrap_args = build_bwrap_args(&runtime_spec, &scrubbed_env)?;
                let mut cmd = Command::new(&self.bwrap_path);
                cmd.args(&bwrap_args);
                // Keep only PATH in `bwrap`'s own launch environment so `bwrap` resolves if
                // configured by name; `--clearenv` inside `bwrap_args` wipes the child env.
                cmd.env_clear();
                if let Some(path_val) = std::env::var_os("PATH") {
                    cmd.env("PATH", path_val);
                }

                let mut child = cmd.spawn().map_err(|err| {
                    SandboxError::SpawnFailed(format!(
                        "failed to spawn `{}`: {err}",
                        self.bwrap_path
                    ))
                })?;

                let (exit_code, timed_out) = crate::platform::wait_child_with_timeout(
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
                    warnings,
                })
            }

            #[cfg(not(target_os = "linux"))]
            {
                let _ = build_bwrap_args(spec, &scrubbed_env)?;
                Err(SandboxError::BackendUnavailable(
                    "Linux `bwrap` backend can only execute on Linux hosts".to_owned(),
                ))
            }
        }
    }

    /// Native Linux Landlock LSM sandbox backend (`ADR-0003`, `INV-11`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LinuxLandlockBackend {
        abi_version: u32,
    }

    impl LinuxLandlockBackend {
        /// Constructs a [`LinuxLandlockBackend`] pinned to a known `abi_version` (`>= 1`).
        pub const fn new(abi_version: u32) -> Self {
            Self { abi_version }
        }

        /// Returns the Landlock ABI revision configured for this backend.
        pub const fn abi_version(&self) -> u32 {
            self.abi_version
        }

        /// Probes the running Linux kernel for Landlock support and returns the highest ABI version.
        pub fn probe_abi() -> Result<u32, SandboxError> {
            #[cfg(target_os = "linux")]
            {
                super::ffi::probe_landlock_abi()
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err(SandboxError::BackendUnavailable(
                    "Linux Landlock LSM is only available on Linux hosts".to_owned(),
                ))
            }
        }

        /// Probes Landlock on the current host and requires `detected_abi >= min_abi`.
        pub fn probe(min_abi: u32) -> Result<Self, SandboxError> {
            let detected = Self::probe_abi()?;
            let required = min_abi.max(1);
            if detected < required {
                return Err(SandboxError::BackendUnavailable(format!(
                    "host Landlock ABI v{detected} is below required minimum v{required}"
                )));
            }
            Ok(Self::new(detected))
        }
    }

    impl SandboxBackend for LinuxLandlockBackend {
        fn name(&self) -> &'static str {
            "linux-landlock"
        }

        fn capabilities(&self) -> CapabilitySet {
            landlock_capabilities(self.abi_version)
        }

        fn run(&self, spec: &SandboxSpec) -> Result<SandboxRunResult, SandboxError> {
            self.enforce_policy_requirements(spec)?;
            let plan = build_landlock_rule_plan(spec, self.abi_version)?;
            let scrubbed_env = scrub_current_process_env(&spec.env_scrub)?;

            #[cfg(target_os = "linux")]
            {
                // Build complete `O_CLOEXEC` ruleset FD in parent *before* `fork()`.
                let ruleset_fd = super::ffi::build_ruleset_fd(&plan)?;

                let mut cmd = Command::new(&spec.program);
                cmd.args(&spec.args)
                    .current_dir(&spec.cwd)
                    .env_clear()
                    .envs(&scrubbed_env);

                super::ffi::install_landlock_pre_exec(
                    &mut cmd,
                    &ruleset_fd,
                    spec.sandbox_config.linux.die_with_parent,
                );

                let mut child = cmd.spawn().map_err(|err| {
                    SandboxError::SpawnFailed(format!(
                        "failed to spawn `{}` under Linux Landlock: {err}",
                        spec.program
                    ))
                })?;
                // Close parent copy of ruleset FD immediately after `spawn()` completes.
                drop(ruleset_fd);

                let (exit_code, timed_out) = crate::platform::wait_child_with_timeout(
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
                    warnings: plan.warnings,
                })
            }

            #[cfg(not(target_os = "linux"))]
            {
                let _ = (plan, scrubbed_env);
                Err(SandboxError::BackendUnavailable(
                    "Linux Landlock backend can only execute on Linux hosts".to_owned(),
                ))
            }
        }
    }

    /// Composite Linux sandbox backend respecting `[sandbox.linux].backend`
    /// (`Auto`, `Bwrap`, `Landlock`, or `BwrapAndLandlock`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum LinuxBackend {
        /// Bubblewrap (`bwrap`) namespaces only.
        Bwrap(LinuxBwrapBackend),
        /// Native Linux Landlock LSM only.
        Landlock(LinuxLandlockBackend),
        /// Layered Bubblewrap namespaces combined with Linux Landlock LSM.
        BwrapAndLandlock {
            /// Bubblewrap backend instance.
            bwrap: LinuxBwrapBackend,
            /// Landlock backend instance.
            landlock: LinuxLandlockBackend,
        },
    }

    impl LinuxBackend {
        /// Selects and probes the active Linux backend according to `[sandbox.linux]`.
        pub fn select(config: &LinuxSandboxConfig) -> Result<Self, SandboxError> {
            match config.backend {
                LinuxSandboxBackend::Auto => {
                    match LinuxBwrapBackend::probe_bwrap(&config.bwrap_path) {
                        Ok(()) => Ok(Self::Bwrap(LinuxBwrapBackend::from_config(config))),
                        Err(bwrap_err) => {
                            match LinuxLandlockBackend::probe(config.landlock_abi_min) {
                                Ok(landlock) => Ok(Self::Landlock(landlock)),
                                Err(landlock_err) => {
                                    Err(SandboxError::BackendUnavailable(format!(
                                        "no usable Linux sandbox backend found (bwrap: {bwrap_err}; landlock: {landlock_err})"
                                    )))
                                }
                            }
                        }
                    }
                }
                LinuxSandboxBackend::Bwrap => {
                    LinuxBwrapBackend::probe_bwrap(&config.bwrap_path)?;
                    Ok(Self::Bwrap(LinuxBwrapBackend::from_config(config)))
                }
                LinuxSandboxBackend::Landlock => {
                    let landlock = LinuxLandlockBackend::probe(config.landlock_abi_min)?;
                    Ok(Self::Landlock(landlock))
                }
                LinuxSandboxBackend::BwrapAndLandlock => {
                    LinuxBwrapBackend::probe_bwrap(&config.bwrap_path)?;
                    let landlock = LinuxLandlockBackend::probe(config.landlock_abi_min)?;
                    Ok(Self::BwrapAndLandlock {
                        bwrap: LinuxBwrapBackend::from_config(config),
                        landlock,
                    })
                }
            }
        }
    }

    impl SandboxBackend for LinuxBackend {
        fn name(&self) -> &'static str {
            match self {
                Self::Bwrap(bwrap) => bwrap.name(),
                Self::Landlock(landlock) => landlock.name(),
                Self::BwrapAndLandlock { .. } => "linux-bwrap-and-landlock",
            }
        }

        fn capabilities(&self) -> CapabilitySet {
            match self {
                Self::Bwrap(bwrap) => bwrap.capabilities(),
                Self::Landlock(landlock) => landlock.capabilities(),
                Self::BwrapAndLandlock { landlock, .. } => CapabilitySet {
                    filesystem_isolation: EnforcementLevel::KernelEnforced,
                    network_isolation: EnforcementLevel::KernelEnforced,
                    process_containment: EnforcementLevel::KernelEnforced,
                    env_scrubbing: EnforcementLevel::KernelEnforced,
                    notes: vec![format!(
                        "Layered Linux Bubblewrap namespaces + Landlock LSM ABI v{} enforcement.",
                        landlock.abi_version()
                    )],
                },
            }
        }

        fn run(&self, spec: &SandboxSpec) -> Result<SandboxRunResult, SandboxError> {
            match self {
                Self::Bwrap(bwrap) => bwrap.run(spec),
                Self::Landlock(landlock) => landlock.run(spec),
                Self::BwrapAndLandlock { bwrap, landlock } => {
                    self.enforce_policy_requirements(spec)?;
                    let plan = build_landlock_rule_plan(spec, landlock.abi_version())?;
                    let scrubbed_env = scrub_current_process_env(&spec.env_scrub)?;

                    #[cfg(target_os = "linux")]
                    {
                        let mut plan = plan;
                        // Allow `bwrap` itself read-only access to standard system directories
                        // needed before namespace pivot while keeping Landlock active across exec.
                        for sys_dir in ["/proc", "/dev", "/usr", "/bin", "/lib", "/lib64", "/etc"] {
                            let path = PathBuf::from(sys_dir);
                            if path.exists() && !plan.read_only_paths.contains(&path) {
                                plan.read_only_paths.push(path);
                            }
                        }
                        let ruleset_fd = super::ffi::build_ruleset_fd(&plan)?;

                        let mut runtime_spec = spec.clone();
                        runtime_spec.read_only_paths = spec
                            .read_only_paths
                            .iter()
                            .filter(|p| p.exists())
                            .cloned()
                            .collect();
                        let bwrap_args = build_bwrap_args(&runtime_spec, &scrubbed_env)?;

                        let mut cmd = Command::new(bwrap.bwrap_path());
                        cmd.args(&bwrap_args);
                        cmd.env_clear();
                        if let Some(path_val) = std::env::var_os("PATH") {
                            cmd.env("PATH", path_val);
                        }
                        super::ffi::install_landlock_pre_exec(
                            &mut cmd,
                            &ruleset_fd,
                            spec.sandbox_config.linux.die_with_parent,
                        );

                        let mut child = cmd.spawn().map_err(|err| {
                            SandboxError::SpawnFailed(format!(
                                "failed to spawn `{}` with layered Landlock: {err}",
                                bwrap.bwrap_path()
                            ))
                        })?;
                        drop(ruleset_fd);

                        let (exit_code, timed_out) = crate::platform::wait_child_with_timeout(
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
                            warnings: plan.warnings,
                        })
                    }

                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = (bwrap, plan, scrubbed_env);
                        Err(SandboxError::BackendUnavailable(
                            "Linux `bwrap_and_landlock` backend can only execute on Linux hosts"
                                .to_owned(),
                        ))
                    }
                }
            }
        }
    }
}

pub use implementation::{
    LandlockRulePlan, LinuxBackend, LinuxBwrapBackend, LinuxLandlockBackend, build_bwrap_args,
    build_landlock_rule_plan, bwrap_capabilities, landlock_capabilities,
};

#[cfg(test)]
#[forbid(unsafe_code)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use agentwall_core::EnforcementLevel;
    use agentwall_policy::SandboxConfig;

    use crate::backend::{SandboxBackend, SandboxSpec};
    use crate::error::SandboxError;

    use super::*;

    fn sample_spec() -> SandboxSpec {
        let cfg = SandboxConfig {
            allow_network: false,
            read_only_paths: vec!["/usr".to_owned(), "/bin".to_owned()],
            writable_paths: vec![".".to_owned()],
            denied_paths: vec!["/home/dev/.ssh".to_owned()],
            ..SandboxConfig::default()
        };
        SandboxSpec::from_sandbox_config(
            &cfg,
            "git",
            vec!["status".to_owned(), "--short".to_owned()],
            "/workspace/repo",
        )
    }

    #[test]
    fn build_bwrap_args_emits_mounts_namespaces_env_and_argv() {
        let spec = sample_spec();
        let mut env = BTreeMap::new();
        env.insert("HOME".to_owned(), "/home/dev".to_owned());
        env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());

        let args = build_bwrap_args(&spec, &env).expect("bwrap args build");

        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/usr", "/usr"]));
        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/bin", "/bin"]));
        assert!(
            args.windows(3)
                .any(|w| w == ["--bind", "/workspace/repo", "/workspace/repo"])
        );
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/home/dev/.ssh"]));
        assert!(args.contains(&"--unshare-net".to_owned()));
        assert!(args.contains(&"--unshare-pid".to_owned()));
        assert!(args.contains(&"--unshare-ipc".to_owned()));
        assert!(args.contains(&"--die-with-parent".to_owned()));
        assert!(args.contains(&"--clearenv".to_owned()));
        assert!(
            args.windows(3)
                .any(|w| w == ["--setenv", "HOME", "/home/dev"])
        );
        assert!(
            args.windows(3)
                .any(|w| w == ["--setenv", "PATH", "/usr/bin:/bin"])
        );
        assert!(args.windows(2).any(|w| w == ["--chdir", "/workspace/repo"]));
        assert!(args.ends_with(&[
            "--".to_owned(),
            "git".to_owned(),
            "status".to_owned(),
            "--short".to_owned()
        ]));
    }

    #[test]
    fn build_bwrap_args_omits_unshare_net_only_when_network_explicitly_allowed() {
        let mut spec = sample_spec();
        spec.allow_network = true;
        spec.sandbox_config.linux.unshare_net = false;
        let args = build_bwrap_args(&spec, &BTreeMap::new()).expect("bwrap args build");
        assert!(!args.contains(&"--unshare-net".to_owned()));
    }

    #[test]
    fn build_bwrap_args_rejects_nul_or_invalid_env_keys() {
        let spec = sample_spec();
        let mut bad_env = BTreeMap::new();
        bad_env.insert("BAD=KEY".to_owned(), "val".to_owned());
        assert!(matches!(
            build_bwrap_args(&spec, &bad_env),
            Err(SandboxError::EnvScrub(_))
        ));

        let mut bad_spec = spec;
        bad_spec.denied_paths.push(PathBuf::from("/tmp/bad\0path"));
        assert!(matches!(
            build_bwrap_args(&bad_spec, &BTreeMap::new()),
            Err(SandboxError::InvalidSpec(_))
        ));
    }

    #[test]
    fn landlock_capabilities_reflect_abi_network_boundary_honestly() {
        let abi1 = LinuxLandlockBackend::new(1).capabilities();
        assert_eq!(abi1.filesystem_isolation, EnforcementLevel::KernelEnforced);
        assert_eq!(abi1.network_isolation, EnforcementLevel::Unsupported);
        assert_eq!(
            abi1.process_containment,
            EnforcementLevel::BestEffortWrapper
        );
        assert_eq!(abi1.env_scrubbing, EnforcementLevel::KernelEnforced);

        let abi4 = LinuxLandlockBackend::new(4).capabilities();
        assert_eq!(abi4.filesystem_isolation, EnforcementLevel::KernelEnforced);
        assert_eq!(abi4.network_isolation, EnforcementLevel::KernelEnforced);
        assert_eq!(
            abi4.process_containment,
            EnforcementLevel::BestEffortWrapper
        );
        assert_eq!(abi4.env_scrubbing, EnforcementLevel::KernelEnforced);
        assert!(abi4.notes.iter().any(|note| note.contains("TCP")));
    }

    #[test]
    fn landlock_rule_plan_warns_on_low_abi_and_nested_denied_path() {
        let mut spec = sample_spec();
        spec.denied_paths
            .push(PathBuf::from("/workspace/repo/.env"));
        let plan = build_landlock_rule_plan(&spec, 2).expect("plan builds");
        assert!(!plan.deny_tcp_network);
        assert!(plan.warnings.iter().any(|w| w.contains("kernel < 6.7")));
        assert!(plan.warnings.iter().any(|w| w.contains("allowlist-based")));
    }
}
