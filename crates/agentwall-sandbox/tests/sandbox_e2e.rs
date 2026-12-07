#![forbid(unsafe_code)]

//! Cross-platform capability, argument/profile generation, fail-closed policy enforcement,
//! environment scrubbing, and live OS sandbox end-to-end tests (`ADR-0003`, `INV-11`, `INV-12`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use agentwall_core::EnforcementLevel;
use agentwall_policy::{
    LinuxSandboxBackend, MacOsSandboxConfig, PolicyLoader, SandboxConfig, WindowsSandboxConfig,
};
use agentwall_sandbox::platform::{
    LinuxBackend, LinuxBwrapBackend, LinuxLandlockBackend, MacOsSeatbeltBackend, NoopBackend,
    WindowsJobBackend, build_bwrap_args, build_landlock_rule_plan, build_windows_command_line,
    build_windows_env_block, escape_sbpl_string, generate_seatbelt_profile, host_capabilities,
    quote_windows_arg, select_host_backend,
};
use agentwall_sandbox::{
    DEFAULT_SECRET_ENV_DENYLIST_GLOBS, EnvScrubConfig, SandboxBackend, SandboxError, SandboxSpec,
    scrub_environment,
};

fn reference_sandbox_config() -> SandboxConfig {
    let policy = PolicyLoader::from_str(include_str!("../../../examples/agentwall.toml"))
        .expect("reference agentwall.toml parses cleanly");
    policy.sandbox
}

// ---------------------------------------------------------------------------
// 1. Pure-Rust Cross-Platform Tests (run on Linux, macOS, and Windows)
// ---------------------------------------------------------------------------

#[test]
fn bwrap_args_enforce_mounts_tmpfs_masking_namespaces_and_scrubbed_env() {
    let mut cfg = SandboxConfig {
        allow_network: false,
        read_only_paths: vec!["/usr".to_owned(), "/bin".to_owned(), "/lib".to_owned()],
        writable_paths: vec![".".to_owned(), "${PWD}/target".to_owned()],
        denied_paths: vec![
            "/home/alice/.ssh".to_owned(),
            "/home/alice/.aws".to_owned(),
            "/workspace/project/.env".to_owned(),
        ],
        ..SandboxConfig::default()
    };
    cfg.linux.unshare_net = true;
    cfg.linux.unshare_pid = true;
    cfg.linux.unshare_ipc = true;
    cfg.linux.die_with_parent = true;

    let spec = SandboxSpec::from_sandbox_config(
        &cfg,
        "cargo",
        vec!["test".to_owned(), "--quiet".to_owned()],
        "/workspace/project",
    );

    let env_cfg = EnvScrubConfig {
        env_clear: true,
        allowlist: vec!["PATH".to_owned(), "HOME".to_owned()],
        denylist_globs: DEFAULT_SECRET_ENV_DENYLIST_GLOBS
            .iter()
            .map(|g| (*g).to_owned())
            .collect(),
        case_insensitive: false,
    };
    let scrubbed = scrub_environment(
        vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("HOME".to_owned(), "/home/alice".to_owned()),
            (
                "AWS_SECRET_ACCESS_KEY".to_owned(),
                "synthetic-aws-secret".to_owned(),
            ),
            (
                "AGENTWALL_AUDIT_HMAC_KEY".to_owned(),
                "synthetic-hmac-key".to_owned(),
            ),
        ],
        &env_cfg,
    )
    .expect("env scrub succeeds");

    let args = build_bwrap_args(&spec, &scrubbed).expect("bwrap args build cleanly");

    // Mount ordering: ro-bind -> bind -> tmpfs (denied_paths mask parent mounts).
    let ro_pos = args
        .windows(3)
        .position(|w| w == ["--ro-bind", "/usr", "/usr"])
        .expect("ro-bind /usr present");
    let rw_pos = args
        .windows(3)
        .position(|w| w == ["--bind", "/workspace/project", "/workspace/project"])
        .expect("bind workspace present");
    let denied_pos = args
        .windows(2)
        .position(|w| w == ["--tmpfs", "/workspace/project/.env"])
        .expect("tmpfs mask for .env present");
    assert!(ro_pos < rw_pos, "--ro-bind must precede --bind");
    assert!(
        rw_pos < denied_pos,
        "--tmpfs denied masks must follow --bind so subtrees are masked"
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--tmpfs", "/home/alice/.ssh"])
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--tmpfs", "/home/alice/.aws"])
    );

    // Namespace and lifecycle isolation flags.
    assert!(args.contains(&"--unshare-net".to_owned()));
    assert!(args.contains(&"--unshare-pid".to_owned()));
    assert!(args.contains(&"--unshare-ipc".to_owned()));
    assert!(args.contains(&"--die-with-parent".to_owned()));

    // Cleared environment + allowlisted vars only; zero secret leakage.
    assert!(args.contains(&"--clearenv".to_owned()));
    assert!(
        args.windows(3)
            .any(|w| w == ["--setenv", "HOME", "/home/alice"])
    );
    assert!(
        args.windows(3)
            .any(|w| w == ["--setenv", "PATH", "/usr/bin:/bin"])
    );
    assert!(
        !args
            .iter()
            .any(|a| a.contains("AWS_SECRET") || a.contains("AGENTWALL_AUDIT_HMAC_KEY"))
    );

    // Working directory and explicit `--` separator before program + args.
    assert!(
        args.windows(2)
            .any(|w| w == ["--chdir", "/workspace/project"])
    );
    assert!(args.ends_with(&[
        "--".to_owned(),
        "cargo".to_owned(),
        "test".to_owned(),
        "--quiet".to_owned(),
    ]));
}

#[test]
fn seatbelt_profile_enforces_allowlist_denies_injection_escapes_and_deprecation_gate() {
    // 1. Apple deprecation gate fails closed when not acknowledged.
    let unack_cfg = MacOsSandboxConfig {
        acknowledge_apple_deprecation: false,
        ..MacOsSandboxConfig::default()
    };
    assert!(matches!(
        MacOsSeatbeltBackend::new(&unack_cfg),
        Err(SandboxError::AppleDeprecationNotAcknowledged)
    ));

    // 2. Profile generation with allowlist, denied paths, network deny, mach-lookup, and
    //    hostile quote/backslash/newline SBPL injection payload.
    let cfg = SandboxConfig {
        allow_network: false,
        read_only_paths: vec!["/usr".to_owned(), "/System/Library".to_owned()],
        writable_paths: vec![".".to_owned()],
        denied_paths: vec!["/Users/dev/.ssh".to_owned()],
        macos: MacOsSandboxConfig {
            acknowledge_apple_deprecation: true,
            deny_network_outbound: true,
            allow_mach_lookup: vec![
                "com.apple.system.logger".to_owned(),
                "com.apple.CoreServices.coreservicesd".to_owned(),
            ],
            ..MacOsSandboxConfig::default()
        },
        ..SandboxConfig::default()
    };

    let mut spec =
        SandboxSpec::from_sandbox_config(&cfg, "git", vec!["status".to_owned()], "/Users/dev/repo");
    let injection_path =
        "/Users/dev/repo/evil\")\n(allow default)\n(allow file-read* (subpath \"/\"))\n(\"/tail";
    spec.denied_paths.push(PathBuf::from(injection_path));

    let profile = generate_seatbelt_profile(&spec).expect("SBPL profile generates");
    assert!(profile.starts_with("(version 1)\n(deny default)\n"));
    assert!(profile.contains("(allow process*)\n"));
    assert!(profile.contains("(allow sysctl-read)\n"));
    assert!(profile.contains("(allow file-read* (subpath \"/usr\"))\n"));
    assert!(profile.contains("(allow file-read* file-write* (subpath \"/Users/dev/repo\"))\n"));
    assert!(profile.contains("(deny file-read* file-write* (subpath \"/Users/dev/.ssh\"))\n"));
    assert!(profile.contains("(deny network-outbound)\n"));
    assert!(profile.contains("(allow mach-lookup (global-name \"com.apple.system.logger\"))\n"));

    // Deny rules must come AFTER allow rules (Seatbelt last-match-wins).
    let rw_idx = profile
        .find("(allow file-read* file-write* (subpath \"/Users/dev/repo\"))")
        .expect("writable allow rule");
    let deny_idx = profile
        .find("(deny file-read* file-write* (subpath \"/Users/dev/.ssh\"))")
        .expect("denied rule");
    assert!(rw_idx < deny_idx);

    // Crafted injection payload must never appear as a top-level SBPL directive line.
    assert!(!profile.lines().any(|line| line.trim() == "(allow default)"));
    assert!(
        !profile
            .lines()
            .any(|line| line.trim() == "(allow file-read* (subpath \"/\"))")
    );

    // 3. NUL byte rejection in SBPL string escaping.
    assert!(matches!(
        escape_sbpl_string("/Users/dev/\0secret"),
        Err(SandboxError::InvalidSpec(_))
    ));

    // 4. Allowing network explicitly emits `(allow network*)` instead of `(deny network-outbound)`.
    let mut net_spec = spec;
    net_spec.allow_network = true;
    net_spec.sandbox_config.macos.deny_network_outbound = false;
    let net_profile = generate_seatbelt_profile(&net_spec).expect("net-allowed profile generates");
    assert!(net_profile.contains("(allow network*)\n"));
    assert!(!net_profile.contains("(deny network-outbound)\n"));
}

#[test]
fn honest_capability_matrix_matches_adr0003_across_all_backends() {
    // Linux bwrap: KernelEnforced across all 4 dimensions.
    let bwrap_caps = LinuxBwrapBackend::new("bwrap").capabilities();
    assert_eq!(
        bwrap_caps.filesystem_isolation,
        EnforcementLevel::KernelEnforced
    );
    assert_eq!(
        bwrap_caps.network_isolation,
        EnforcementLevel::KernelEnforced
    );
    assert_eq!(
        bwrap_caps.process_containment,
        EnforcementLevel::KernelEnforced
    );
    assert_eq!(bwrap_caps.env_scrubbing, EnforcementLevel::KernelEnforced);
    assert!(bwrap_caps.has_kernel_filesystem_isolation());

    // Linux Landlock ABI v1 (< 6.7): FS KernelEnforced, Net Unsupported, Process BestEffort.
    let ll_v1 = LinuxLandlockBackend::new(1).capabilities();
    assert_eq!(ll_v1.filesystem_isolation, EnforcementLevel::KernelEnforced);
    assert_eq!(ll_v1.network_isolation, EnforcementLevel::Unsupported);
    assert_eq!(
        ll_v1.process_containment,
        EnforcementLevel::BestEffortWrapper
    );
    assert_eq!(ll_v1.env_scrubbing, EnforcementLevel::KernelEnforced);

    // Linux Landlock ABI v4 (>= 6.7): TCP-only network isolation noted explicitly.
    let ll_v4 = LinuxLandlockBackend::new(4).capabilities();
    assert_eq!(ll_v4.filesystem_isolation, EnforcementLevel::KernelEnforced);
    assert_eq!(ll_v4.network_isolation, EnforcementLevel::KernelEnforced);
    assert_eq!(
        ll_v4.process_containment,
        EnforcementLevel::BestEffortWrapper
    );
    assert_eq!(ll_v4.env_scrubbing, EnforcementLevel::KernelEnforced);
    assert!(ll_v4.notes.iter().any(|n| n.contains("TCP")));

    // Linux layered bwrap + Landlock: KernelEnforced across all 4 dimensions.
    let layered = LinuxBackend::BwrapAndLandlock {
        bwrap: LinuxBwrapBackend::new("bwrap"),
        landlock: LinuxLandlockBackend::new(4),
    };
    assert_eq!(layered.name(), "linux-bwrap-and-landlock");
    let layered_caps = layered.capabilities();
    assert_eq!(
        layered_caps.filesystem_isolation,
        EnforcementLevel::KernelEnforced
    );
    assert_eq!(
        layered_caps.network_isolation,
        EnforcementLevel::KernelEnforced
    );
    assert_eq!(
        layered_caps.process_containment,
        EnforcementLevel::KernelEnforced
    );
    assert_eq!(layered_caps.env_scrubbing, EnforcementLevel::KernelEnforced);

    // macOS Seatbelt: FS/Net/Env KernelEnforced, Process BestEffort, Apple deprecation noted.
    let macos = MacOsSeatbeltBackend::new(&MacOsSandboxConfig::default()).expect("default ack");
    let mac_caps = macos.capabilities();
    assert_eq!(
        mac_caps.filesystem_isolation,
        EnforcementLevel::KernelEnforced
    );
    assert_eq!(mac_caps.network_isolation, EnforcementLevel::KernelEnforced);
    assert_eq!(
        mac_caps.process_containment,
        EnforcementLevel::BestEffortWrapper
    );
    assert_eq!(mac_caps.env_scrubbing, EnforcementLevel::KernelEnforced);
    assert!(mac_caps.notes.iter().any(|n| n.contains("deprecated")));

    // Windows Job Object: HONEST Unsupported FS & Net, KernelEnforced Process, BestEffort Env.
    let win = WindowsJobBackend::new(WindowsSandboxConfig::default());
    let win_caps = win.capabilities();
    assert_eq!(win_caps.filesystem_isolation, EnforcementLevel::Unsupported);
    assert_eq!(win_caps.network_isolation, EnforcementLevel::Unsupported);
    assert_eq!(
        win_caps.process_containment,
        EnforcementLevel::KernelEnforced
    );
    assert_eq!(win_caps.env_scrubbing, EnforcementLevel::BestEffortWrapper);
    assert!(!win_caps.has_kernel_filesystem_isolation());

    // NoopBackend: Unsupported FS/Net/Process, BestEffort Env.
    let noop_caps = NoopBackend.capabilities();
    assert_eq!(
        noop_caps.filesystem_isolation,
        EnforcementLevel::Unsupported
    );
    assert_eq!(noop_caps.network_isolation, EnforcementLevel::Unsupported);
    assert_eq!(noop_caps.process_containment, EnforcementLevel::Unsupported);
    assert_eq!(noop_caps.env_scrubbing, EnforcementLevel::BestEffortWrapper);
    assert!(!noop_caps.has_kernel_filesystem_isolation());
}

#[test]
fn landlock_plan_and_windows_utf16_builders_work_cross_platform() {
    let mut cfg = reference_sandbox_config();
    cfg.linux.backend = LinuxSandboxBackend::Landlock;
    let spec = SandboxSpec::from_sandbox_config(&cfg, "ls", vec![], "/workspace");
    let plan = build_landlock_rule_plan(&spec, 4).expect("ABI v4 plan succeeds");
    assert!(plan.deny_tcp_network);
    assert!(plan.writable_paths.contains(&PathBuf::from("/workspace")));

    // Windows command-line quoting & sorted double-NUL UTF-16 env block.
    assert_eq!(quote_windows_arg(r#"foo "bar"\"#), r#""foo \"bar\"\\""#);
    let cmd = build_windows_command_line("C:\\Program Files\\tool.exe", &["a b".to_owned()])
        .expect("UTF-16 command line builds");
    let decoded = String::from_utf16(&cmd[..cmd.len() - 1]).expect("valid UTF-16");
    assert_eq!(decoded, "\"C:\\Program Files\\tool.exe\" \"a b\"");

    let mut env = BTreeMap::new();
    env.insert("temp".to_owned(), "C:\\Temp".to_owned());
    env.insert("PATH".to_owned(), "C:\\Windows".to_owned());
    let env_block = build_windows_env_block(&env).expect("env block builds");
    assert_eq!(&env_block[env_block.len() - 2..], &[0u16, 0u16]);
}

#[test]
fn disabled_sandbox_selects_noop_backend_on_every_os() {
    let cfg = SandboxConfig {
        enabled: false,
        ..SandboxConfig::default()
    };
    let backend = select_host_backend(&cfg).expect("disabled sandbox selects noop");
    assert_eq!(backend.name(), "noop");
    let caps = host_capabilities(&cfg).expect("host capabilities returns noop caps");
    assert_eq!(caps, NoopBackend.capabilities());
}

// ---------------------------------------------------------------------------
// 2. Fail-Closed `require_kernel_isolation = true` Enforcement (`INV-11`)
// ---------------------------------------------------------------------------

#[test]
fn require_kernel_isolation_fails_closed_on_noop_and_windows_backends() {
    let temp = tempfile::tempdir().expect("tempdir creates");
    let canary_file = temp.path().join("must_not_be_created.txt");

    let cfg = SandboxConfig {
        enabled: true,
        require_kernel_isolation: true,
        ..SandboxConfig::default()
    };
    let spec = SandboxSpec::from_sandbox_config(
        &cfg,
        "nonexistent-should-never-spawn",
        vec![canary_file.to_string_lossy().into_owned()],
        temp.path(),
    );

    // NoopBackend must refuse before spawning anything.
    let noop_err = NoopBackend
        .run(&spec)
        .expect_err("NoopBackend must fail closed when require_kernel_isolation = true");
    match noop_err {
        SandboxError::KernelIsolationRequired {
            backend,
            host_capabilities,
            ..
        } => {
            assert_eq!(backend, "noop");
            assert_eq!(
                host_capabilities.filesystem_isolation,
                EnforcementLevel::Unsupported
            );
        }
        other => panic!("expected KernelIsolationRequired from NoopBackend, got {other:?}"),
    }

    // WindowsJobBackend must refuse before spawning anything (on EVERY OS).
    let win = WindowsJobBackend::default();
    let win_err = win
        .run(&spec)
        .expect_err("WindowsJobBackend must fail closed when require_kernel_isolation = true");
    match win_err {
        SandboxError::KernelIsolationRequired {
            backend,
            host_capabilities,
            ..
        } => {
            assert_eq!(backend, "windows-job-object");
            assert_eq!(
                host_capabilities.filesystem_isolation,
                EnforcementLevel::Unsupported
            );
            assert_eq!(
                host_capabilities.network_isolation,
                EnforcementLevel::Unsupported
            );
            assert_eq!(
                host_capabilities.process_containment,
                EnforcementLevel::KernelEnforced
            );
        }
        other => panic!("expected KernelIsolationRequired from WindowsJobBackend, got {other:?}"),
    }

    assert!(
        !canary_file.exists(),
        "fail-closed refusal must happen before process spawn"
    );
}

// ---------------------------------------------------------------------------
// 3. Live Windows E2E Tests (`#[cfg(windows)]`)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod windows_live_e2e {
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, Instant};

    use agentwall_core::EnforcementLevel;
    use agentwall_policy::{SandboxConfig, WindowsSandboxBackend, WindowsSandboxConfig};
    use agentwall_sandbox::platform::{
        WINDOWS_NO_KERNEL_FS_ISOLATION_WARNING, WindowsJobBackend, host_capabilities,
        select_host_backend,
    };
    use agentwall_sandbox::{
        DEFAULT_SECRET_ENV_DENYLIST_GLOBS, EnvScrubConfig, SandboxBackend, SandboxSpec,
    };

    fn windows_base_allowlist() -> Vec<String> {
        vec![
            "SYSTEMROOT".to_owned(),
            "COMSPEC".to_owned(),
            "PATH".to_owned(),
            "TEMP".to_owned(),
            "TMP".to_owned(),
            "WINDIR".to_owned(),
        ]
    }

    /// Queries `tasklist` without `unsafe` to determine whether `pid` is currently running.
    fn is_windows_pid_alive(pid: u32) -> bool {
        let filter = format!("PID eq {pid}");
        let output = Command::new("tasklist")
            .args(["/FI", &filter, "/FO", "CSV", "/NH"])
            .output()
            .expect("tasklist executes cleanly");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let pid_token = format!("\"{pid}\"");
        stdout.lines().any(|line| line.contains(&pid_token))
    }

    /// Best-effort cleanup helper so a failing assertion never leaves an orphan process.
    fn force_kill_pid(pid: u32) {
        let _ = Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .output();
    }

    #[test]
    fn windows_live_exit_codes_capabilities_and_disclosure_warnings() {
        let temp = tempfile::tempdir().expect("tempdir creates");
        let cfg = SandboxConfig {
            enabled: true,
            require_kernel_isolation: false,
            env_clear: true,
            env_allowlist: windows_base_allowlist(),
            env_denylist_globs: DEFAULT_SECRET_ENV_DENYLIST_GLOBS
                .iter()
                .map(|g| (*g).to_owned())
                .collect(),
            timeout_seconds: 15,
            windows: WindowsSandboxConfig {
                backend: WindowsSandboxBackend::JobObject,
                kill_on_job_close: true,
                restricted_token: true,
                warn_no_kernel_fs_isolation: true,
            },
            ..SandboxConfig::default()
        };

        let host_caps = host_capabilities(&cfg).expect("host capabilities resolves on Windows");
        assert_eq!(
            host_caps.filesystem_isolation,
            EnforcementLevel::Unsupported
        );
        assert_eq!(host_caps.network_isolation, EnforcementLevel::Unsupported);
        assert_eq!(
            host_caps.process_containment,
            EnforcementLevel::KernelEnforced
        );
        assert_eq!(host_caps.env_scrubbing, EnforcementLevel::BestEffortWrapper);

        let backend = select_host_backend(&cfg).expect("selects WindowsJobBackend");
        assert_eq!(backend.name(), "windows-job-object");

        // (a) Exit code 0 propagation + disclosure warning present.
        let spec_zero = SandboxSpec::from_sandbox_config(
            &cfg,
            "cmd.exe",
            vec!["/C".to_owned(), "exit 0".to_owned()],
            temp.path(),
        );
        let res_zero = backend.run(&spec_zero).expect("exit 0 command runs");
        assert_eq!(res_zero.exit_code, 0);
        assert!(!res_zero.timed_out);
        assert_eq!(
            res_zero.capabilities.filesystem_isolation,
            EnforcementLevel::Unsupported
        );
        assert_eq!(
            res_zero.capabilities.network_isolation,
            EnforcementLevel::Unsupported
        );
        assert_eq!(
            res_zero.capabilities.process_containment,
            EnforcementLevel::KernelEnforced
        );
        assert_eq!(
            res_zero.capabilities.env_scrubbing,
            EnforcementLevel::BestEffortWrapper
        );
        assert!(
            res_zero
                .warnings
                .iter()
                .any(|w| w == WINDOWS_NO_KERNEL_FS_ISOLATION_WARNING),
            "expected honest Windows disclosure warning, got: {:?}",
            res_zero.warnings
        );

        // (b) Non-zero exit code (7) propagation.
        let spec_seven = SandboxSpec::from_sandbox_config(
            &cfg,
            "cmd.exe",
            vec!["/C".to_owned(), "exit 7".to_owned()],
            temp.path(),
        );
        let res_seven = backend.run(&spec_seven).expect("exit 7 command runs");
        assert_eq!(res_seven.exit_code, 7);
        assert!(!res_seven.timed_out);

        // (c) Working directory check (`cwd` honored inside child process).
        let marker_name = "cwd_out.txt";
        let marker_out = temp.path().join(marker_name);
        let spec_cwd = SandboxSpec::from_sandbox_config(
            &cfg,
            "cmd.exe",
            vec!["/C".to_owned(), format!("cd > {marker_name}")],
            temp.path(),
        );
        let res_cwd = backend.run(&spec_cwd).expect("cwd command runs");
        assert_eq!(res_cwd.exit_code, 0);
        let captured_cwd = fs::read_to_string(&marker_out).expect("marker file written");
        assert_eq!(
            Path::new(captured_cwd.trim()),
            temp.path(),
            "child cwd must match SandboxSpec.cwd"
        );
    }

    #[test]
    fn windows_live_env_scrubbing_strips_secret_and_keeps_allowlisted() {
        const STAGE_VAR: &str = "AGENTWALL_E2E_ENV_SCRUB_STAGE";
        const SECRET_VAR: &str = "AGENTWALL_TEST_SECRET_KEY";
        const SECRET_VAL: &str = "synthetic-secret-must-never-reach-child-98765";
        const ALLOWED_VAR: &str = "AGENTWALL_SAFE_PASS_VAR";
        const ALLOWED_VAL: &str = "allowlisted-value-12345";

        // Re-exec this single test with synthetic parent env vars set cleanly via `Command::env`
        // (zero `unsafe` `set_var` calls and zero parallel-test env races).
        if std::env::var_os(STAGE_VAR).is_none() {
            let exe = std::env::current_exe().expect("current test exe");
            let status = Command::new(exe)
                .args([
                    "--exact",
                    "windows_live_e2e::windows_live_env_scrubbing_strips_secret_and_keeps_allowlisted",
                    "--nocapture",
                ])
                .env(STAGE_VAR, "1")
                .env(SECRET_VAR, SECRET_VAL)
                .env(ALLOWED_VAR, ALLOWED_VAL)
                .status()
                .expect("re-exec env scrub test");
            assert!(
                status.success(),
                "re-exec env scrub sub-test failed with status {status:?}"
            );
            return;
        }

        // Confirm both variables exist in the parent process before launching WindowsJobBackend.
        assert_eq!(
            std::env::var(SECRET_VAR).expect("secret present in parent"),
            SECRET_VAL
        );
        assert_eq!(
            std::env::var(ALLOWED_VAR).expect("allowlisted var present in parent"),
            ALLOWED_VAL
        );

        let temp = tempfile::tempdir().expect("tempdir creates");
        let dump_name = "child_env.txt";
        let dump_file = temp.path().join(dump_name);

        let mut allowlist = windows_base_allowlist();
        allowlist.push(ALLOWED_VAR.to_owned());
        // Intentionally also include SECRET_VAR in allowlist to verify defense-in-depth
        // `denylist_globs` STILL strips it unconditionally before `CreateProcess*`.
        allowlist.push(SECRET_VAR.to_owned());

        let cfg = SandboxConfig {
            enabled: true,
            require_kernel_isolation: false,
            env_clear: true,
            env_allowlist: allowlist.clone(),
            env_denylist_globs: vec!["*_KEY".to_owned(), "*_SECRET".to_owned()],
            timeout_seconds: 15,
            windows: WindowsSandboxConfig::default(),
            ..SandboxConfig::default()
        };

        let mut spec = SandboxSpec::from_sandbox_config(
            &cfg,
            "cmd.exe",
            vec!["/C".to_owned(), format!("set > {dump_name}")],
            temp.path(),
        );
        spec.env_scrub = EnvScrubConfig {
            env_clear: true,
            allowlist,
            denylist_globs: vec!["*_KEY".to_owned(), "*_SECRET".to_owned()],
            case_insensitive: true,
        };

        let backend = WindowsJobBackend::new(cfg.windows);
        let result = backend.run(&spec).expect("env dump child executes");
        assert_eq!(result.exit_code, 0);
        assert!(!result.timed_out);

        let child_env = fs::read_to_string(&dump_file).expect("child env dump exists");
        assert!(
            child_env.contains(&format!("{ALLOWED_VAR}={ALLOWED_VAL}")),
            "allowlisted variable must pass into child env; got:\n{child_env}"
        );
        assert!(
            !child_env.contains(SECRET_VAR) && !child_env.contains(SECRET_VAL),
            "secret variable must be completely absent from child env; got:\n{child_env}"
        );
        assert!(
            !child_env.contains(STAGE_VAR),
            "unlisted parent env var must be cleared by env_clear = true; got:\n{child_env}"
        );
    }

    #[test]
    fn windows_live_job_object_kills_child_and_grandchild_on_timeout() {
        const STAGE_VAR: &str = "AGENTWALL_E2E_JOB_TIMEOUT_STAGE";
        const ROLE_VAR: &str = "AGENTWALL_E2E_JOB_TIMEOUT_ROLE";
        const CHILD_PID_FILE_VAR: &str = "AGENTWALL_E2E_CHILD_PID_FILE";
        const GRANDCHILD_PID_FILE_VAR: &str = "AGENTWALL_E2E_GRANDCHILD_PID_FILE";
        const TEST_NAME: &str =
            "windows_live_e2e::windows_live_job_object_kills_child_and_grandchild_on_timeout";

        let exe = std::env::current_exe().expect("current test exe");
        let stage = std::env::var(STAGE_VAR).unwrap_or_default();
        let role = std::env::var(ROLE_VAR).unwrap_or_default();

        // Child / grandchild branches (invoked inside `WindowsJobBackend`, which clears `STAGE_VAR`
        // while forwarding allowlisted `ROLE_VAR`).
        if stage.is_empty() && role == "grandchild" {
            thread::sleep(Duration::from_secs(60));
            return;
        }
        if stage.is_empty() && role == "child" {
            let child_pid_path =
                std::env::var(CHILD_PID_FILE_VAR).expect("child pid file path env present");
            let grandchild_pid_path = std::env::var(GRANDCHILD_PID_FILE_VAR)
                .expect("grandchild pid file path env present");

            fs::write(&child_pid_path, std::process::id().to_string()).expect("write child pid");

            let mut grandchild = Command::new(&exe)
                .args(["--exact", TEST_NAME])
                .env(ROLE_VAR, "grandchild")
                .spawn()
                .expect("spawn grandchild helper");

            fs::write(&grandchild_pid_path, grandchild.id().to_string())
                .expect("write grandchild pid");

            // Wait on the 60s-sleeping grandchild until parent Job Object timeout terminates
            // the entire process tree atomically.
            let _ = grandchild.wait();
            return;
        }

        if stage != "runner" {
            let temp = tempfile::tempdir().expect("tempdir creates");
            let child_pid_path = temp.path().join("child.pid");
            let grandchild_pid_path = temp.path().join("grandchild.pid");

            let status = Command::new(&exe)
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env(STAGE_VAR, "runner")
                .env(ROLE_VAR, "child")
                .env(CHILD_PID_FILE_VAR, &child_pid_path)
                .env(GRANDCHILD_PID_FILE_VAR, &grandchild_pid_path)
                .status()
                .expect("re-exec job object test runner");
            assert!(
                status.success(),
                "job object descendant-kill test failed with status {status:?}"
            );
            return;
        }

        let child_pid_path =
            std::env::var(CHILD_PID_FILE_VAR).expect("child pid file path env present");
        let grandchild_pid_path =
            std::env::var(GRANDCHILD_PID_FILE_VAR).expect("grandchild pid file path env present");
        let workdir = Path::new(&child_pid_path)
            .parent()
            .expect("temp dir parent exists");

        // `STAGE_VAR` is intentionally omitted from `allowlist` so the child enters the `role == "child"` branch.
        let mut allowlist = windows_base_allowlist();
        allowlist.push(ROLE_VAR.to_owned());
        allowlist.push(CHILD_PID_FILE_VAR.to_owned());
        allowlist.push(GRANDCHILD_PID_FILE_VAR.to_owned());

        let cfg = SandboxConfig {
            enabled: true,
            require_kernel_isolation: false,
            env_clear: true,
            env_allowlist: allowlist,
            env_denylist_globs: vec!["*_KEY".to_owned(), "*_SECRET".to_owned()],
            timeout_seconds: 2,
            windows: WindowsSandboxConfig {
                backend: WindowsSandboxBackend::JobObject,
                kill_on_job_close: true,
                restricted_token: true,
                warn_no_kernel_fs_isolation: true,
            },
            ..SandboxConfig::default()
        };

        let spec = SandboxSpec::from_sandbox_config(
            &cfg,
            exe.to_string_lossy().into_owned(),
            vec!["--exact".to_owned(), TEST_NAME.to_owned()],
            workdir,
        );
        assert_eq!(spec.wall_timeout_secs, Some(2));

        let backend = WindowsJobBackend::new(cfg.windows);
        let result = backend.run(&spec).expect("job object run completes");

        assert!(
            result.timed_out,
            "expected wall_timeout_secs = 2 to trigger timeout"
        );
        assert_eq!(result.exit_code, 124);

        let child_pid: u32 = fs::read_to_string(&child_pid_path)
            .expect("child wrote its PID before timeout")
            .trim()
            .parse()
            .expect("child PID parses as u32");
        let grandchild_pid: u32 = fs::read_to_string(&grandchild_pid_path)
            .expect("child wrote grandchild PID before timeout")
            .trim()
            .parse()
            .expect("grandchild PID parses as u32");
        assert_ne!(child_pid, grandchild_pid);

        let settle_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < settle_deadline
            && (is_windows_pid_alive(child_pid) || is_windows_pid_alive(grandchild_pid))
        {
            thread::sleep(Duration::from_millis(50));
        }

        let child_alive = is_windows_pid_alive(child_pid);
        let grandchild_alive = is_windows_pid_alive(grandchild_pid);
        if child_alive {
            force_kill_pid(child_pid);
        }
        if grandchild_alive {
            force_kill_pid(grandchild_pid);
        }

        assert!(
            !child_alive,
            "child PID {child_pid} must be terminated by TerminateJobObject"
        );
        assert!(
            !grandchild_alive,
            "grandchild PID {grandchild_pid} must be terminated by TerminateJobObject (no leaked orphan)"
        );
    }

    #[test]
    fn windows_live_job_object_kill_on_close_reaps_orphan_grandchild_after_normal_exit() {
        const STAGE_VAR: &str = "AGENTWALL_E2E_JOB_CLOSE_STAGE";
        const ROLE_VAR: &str = "AGENTWALL_E2E_JOB_CLOSE_ROLE";
        const GRANDCHILD_PID_FILE_VAR: &str = "AGENTWALL_E2E_ORPHAN_GRANDCHILD_PID_FILE";
        const TEST_NAME: &str = "windows_live_e2e::windows_live_job_object_kill_on_close_reaps_orphan_grandchild_after_normal_exit";

        let exe = std::env::current_exe().expect("current test exe");
        let stage = std::env::var(STAGE_VAR).unwrap_or_default();
        let role = std::env::var(ROLE_VAR).unwrap_or_default();

        if stage.is_empty() && role == "grandchild" {
            thread::sleep(Duration::from_secs(60));
            return;
        }
        if stage.is_empty() && role == "spawn_and_exit" {
            let grandchild_pid_path =
                std::env::var(GRANDCHILD_PID_FILE_VAR).expect("orphan grandchild pid file var");
            // Intentionally detach without waiting so `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
            // proves the kernel reaps orphaned descendants when the Job handle closes.
            #[allow(clippy::zombie_processes)]
            let grandchild = Command::new(&exe)
                .args(["--exact", TEST_NAME])
                .env(ROLE_VAR, "grandchild")
                .spawn()
                .expect("spawn detached grandchild");
            fs::write(&grandchild_pid_path, grandchild.id().to_string())
                .expect("write detached grandchild pid");
            // Exit 0 immediately while grandchild stays alive; closing Job Object must reap it.
            return;
        }

        if stage != "runner" {
            let temp = tempfile::tempdir().expect("tempdir creates");
            let grandchild_pid_path = temp.path().join("orphan_grandchild.pid");

            let status = Command::new(&exe)
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env(STAGE_VAR, "runner")
                .env(ROLE_VAR, "spawn_and_exit")
                .env(GRANDCHILD_PID_FILE_VAR, &grandchild_pid_path)
                .status()
                .expect("re-exec kill-on-job-close test runner");
            assert!(
                status.success(),
                "kill-on-job-close sub-test failed with status {status:?}"
            );
            return;
        }

        let grandchild_pid_path =
            std::env::var(GRANDCHILD_PID_FILE_VAR).expect("grandchild pid file path env present");
        let workdir = Path::new(&grandchild_pid_path)
            .parent()
            .expect("temp dir parent exists");

        let mut allowlist = windows_base_allowlist();
        allowlist.push(ROLE_VAR.to_owned());
        allowlist.push(GRANDCHILD_PID_FILE_VAR.to_owned());

        let cfg = SandboxConfig {
            enabled: true,
            require_kernel_isolation: false,
            env_clear: true,
            env_allowlist: allowlist,
            env_denylist_globs: vec!["*_KEY".to_owned()],
            timeout_seconds: 15,
            windows: WindowsSandboxConfig {
                backend: WindowsSandboxBackend::JobObject,
                kill_on_job_close: true,
                restricted_token: true,
                warn_no_kernel_fs_isolation: false,
            },
            ..SandboxConfig::default()
        };

        let spec = SandboxSpec::from_sandbox_config(
            &cfg,
            exe.to_string_lossy().into_owned(),
            vec!["--exact".to_owned(), TEST_NAME.to_owned()],
            workdir,
        );

        let backend = WindowsJobBackend::new(cfg.windows);
        let result = backend.run(&spec).expect("spawn_and_exit child succeeds");
        assert_eq!(result.exit_code, 0);
        assert!(!result.timed_out);

        let grandchild_pid: u32 = fs::read_to_string(&grandchild_pid_path)
            .expect("child wrote orphan grandchild PID before exiting")
            .trim()
            .parse()
            .expect("grandchild PID parses as u32");

        let settle_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < settle_deadline && is_windows_pid_alive(grandchild_pid) {
            thread::sleep(Duration::from_millis(50));
        }

        let grandchild_alive = is_windows_pid_alive(grandchild_pid);
        if grandchild_alive {
            force_kill_pid(grandchild_pid);
        }
        assert!(
            !grandchild_alive,
            "detached grandchild PID {grandchild_pid} must be reaped automatically via JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE"
        );
    }

    #[test]
    fn windows_live_noop_backend_runs_when_disabled_and_reports_honest_warning() {
        let temp = tempfile::tempdir().expect("tempdir creates");
        let cfg = SandboxConfig {
            enabled: false,
            require_kernel_isolation: false,
            env_clear: true,
            env_allowlist: windows_base_allowlist(),
            timeout_seconds: 15,
            ..SandboxConfig::default()
        };
        let backend = select_host_backend(&cfg).expect("disabled selects noop");
        assert_eq!(backend.name(), "noop");

        let spec = SandboxSpec::from_sandbox_config(
            &cfg,
            "cmd.exe",
            vec!["/C".to_owned(), "exit 3".to_owned()],
            temp.path(),
        );
        let result = backend.run(&spec).expect("noop backend runs child");
        assert_eq!(result.exit_code, 3);
        assert!(!result.timed_out);
        assert_eq!(
            result.capabilities.filesystem_isolation,
            EnforcementLevel::Unsupported
        );
        assert_eq!(
            result.capabilities.process_containment,
            EnforcementLevel::Unsupported
        );
        assert!(
            result.warnings.iter().any(|w| w.contains("noop")),
            "expected honest noop warning, got: {:?}",
            result.warnings
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Live Linux CI Integration Tests (`#[cfg(target_os = "linux")]`)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_live_e2e {
    use std::fs;
    use std::path::PathBuf;

    use agentwall_policy::{LinuxSandboxBackend, SandboxConfig};
    use agentwall_sandbox::platform::{LinuxBwrapBackend, LinuxLandlockBackend};
    use agentwall_sandbox::{DEFAULT_SECRET_ENV_DENYLIST_GLOBS, SandboxBackend, SandboxSpec};

    #[test]
    fn linux_live_bwrap_masks_denied_canary_and_isolates_network() {
        if LinuxBwrapBackend::probe_bwrap("bwrap").is_err() {
            // Host runner lacks `bwrap` or restricts unprivileged user namespaces (e.g., AppArmor).
            return;
        }

        let temp = tempfile::tempdir().expect("tempdir creates");
        let work_dir = temp.path().join("workspace");
        let denied_dir = work_dir.join("secret_dir");
        fs::create_dir_all(&denied_dir).expect("create denied_dir");
        let canary = denied_dir.join("canary.txt");
        fs::write(&canary, "TOP_SECRET_CANARY").expect("write canary");

        let mut cfg = SandboxConfig {
            enabled: true,
            require_kernel_isolation: true,
            allow_network: false,
            read_only_paths: vec![
                "/usr".to_owned(),
                "/bin".to_owned(),
                "/lib".to_owned(),
                "/lib64".to_owned(),
            ],
            writable_paths: vec![work_dir.to_string_lossy().into_owned()],
            denied_paths: vec![denied_dir.to_string_lossy().into_owned()],
            env_clear: true,
            env_allowlist: vec!["PATH".to_owned()],
            env_denylist_globs: DEFAULT_SECRET_ENV_DENYLIST_GLOBS
                .iter()
                .map(|g| (*g).to_owned())
                .collect(),
            timeout_seconds: 15,
            ..SandboxConfig::default()
        };
        cfg.linux.backend = LinuxSandboxBackend::Bwrap;

        let backend = LinuxBwrapBackend::from_config(&cfg.linux);

        // Reading masked canary inside `denied_dir` must fail because `denied_dir` is an empty tmpfs.
        let read_canary = SandboxSpec::from_sandbox_config(
            &cfg,
            "cat",
            vec![canary.to_string_lossy().into_owned()],
            &work_dir,
        );
        let res = backend.run(&read_canary).expect("bwrap executes cat");
        assert_ne!(
            res.exit_code, 0,
            "bwrap tmpfs mask must hide canary inside denied_paths"
        );

        // Writing inside allowed workspace succeeds.
        let ok_file = work_dir.join("allowed.txt");
        let write_ok = SandboxSpec::from_sandbox_config(
            &cfg,
            "sh",
            vec![
                "-c".to_owned(),
                format!("echo ok > '{}'", ok_file.display()),
            ],
            &work_dir,
        );
        let ok_res = backend
            .run(&write_ok)
            .expect("bwrap executes workspace write");
        assert_eq!(ok_res.exit_code, 0);
        assert_eq!(
            fs::read_to_string(&ok_file)
                .expect("allowed file exists")
                .trim(),
            "ok"
        );
    }

    #[test]
    fn linux_live_landlock_blocks_outside_canary_read() {
        let Ok(backend) = LinuxLandlockBackend::probe(1) else {
            return;
        };

        let temp = tempfile::tempdir().expect("tempdir creates");
        let work_dir = temp.path().join("workspace");
        let outside_dir = temp.path().join("outside_secret");
        fs::create_dir_all(&work_dir).expect("create workspace");
        fs::create_dir_all(&outside_dir).expect("create outside_dir");
        let canary = outside_dir.join("canary.txt");
        fs::write(&canary, "OUTSIDE_CANARY").expect("write canary");

        let cfg = SandboxConfig {
            enabled: true,
            require_kernel_isolation: true,
            allow_network: false,
            read_only_paths: vec![
                "/usr".to_owned(),
                "/bin".to_owned(),
                "/lib".to_owned(),
                "/lib64".to_owned(),
                "/etc".to_owned(),
            ],
            writable_paths: vec![work_dir.to_string_lossy().into_owned()],
            denied_paths: vec![outside_dir.to_string_lossy().into_owned()],
            env_clear: true,
            env_allowlist: vec!["PATH".to_owned()],
            env_denylist_globs: DEFAULT_SECRET_ENV_DENYLIST_GLOBS
                .iter()
                .map(|g| (*g).to_owned())
                .collect(),
            timeout_seconds: 15,
            ..SandboxConfig::default()
        };

        let spec = SandboxSpec::from_sandbox_config(
            &cfg,
            "cat",
            vec![canary.to_string_lossy().into_owned()],
            PathBuf::from(&work_dir),
        );
        let res = backend.run(&spec).expect("landlock runs cat");
        assert_ne!(
            res.exit_code, 0,
            "Landlock must block reading canary outside allowed paths"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Live macOS CI Integration Tests (`#[cfg(target_os = "macos")]`)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos_live_e2e {
    use std::fs;

    use agentwall_policy::{MacOsSandboxConfig, SandboxConfig};
    use agentwall_sandbox::platform::MacOsSeatbeltBackend;
    use agentwall_sandbox::{DEFAULT_SECRET_ENV_DENYLIST_GLOBS, SandboxBackend, SandboxSpec};

    #[test]
    fn macos_live_seatbelt_blocks_denied_canary_and_allows_workspace() {
        let mac_cfg = MacOsSandboxConfig::default();
        if MacOsSeatbeltBackend::probe_sandbox_exec(&mac_cfg.sandbox_exec_path).is_err() {
            return;
        }

        let temp = tempfile::tempdir().expect("tempdir creates");
        let work_dir = temp.path().join("workspace");
        let denied_dir = work_dir.join("denied");
        fs::create_dir_all(&denied_dir).expect("create denied_dir");
        let canary = denied_dir.join("canary.txt");
        fs::write(&canary, "MACOS_SECRET_CANARY").expect("write canary");

        let cfg = SandboxConfig {
            enabled: true,
            require_kernel_isolation: true,
            allow_network: false,
            read_only_paths: vec![
                "/usr".to_owned(),
                "/bin".to_owned(),
                "/System".to_owned(),
                "/Library".to_owned(),
                "/dev".to_owned(),
                "/private/var/db".to_owned(),
            ],
            writable_paths: vec![work_dir.to_string_lossy().into_owned()],
            denied_paths: vec![denied_dir.to_string_lossy().into_owned()],
            env_clear: true,
            env_allowlist: vec!["PATH".to_owned()],
            env_denylist_globs: DEFAULT_SECRET_ENV_DENYLIST_GLOBS
                .iter()
                .map(|g| (*g).to_owned())
                .collect(),
            timeout_seconds: 15,
            macos: mac_cfg.clone(),
            ..SandboxConfig::default()
        };

        let backend = MacOsSeatbeltBackend::new(&mac_cfg).expect("constructs seatbelt backend");

        let blocked = SandboxSpec::from_sandbox_config(
            &cfg,
            "/bin/cat",
            vec![canary.to_string_lossy().into_owned()],
            &work_dir,
        );
        let blocked_res = backend.run(&blocked).expect("seatbelt runs cat");
        assert_ne!(
            blocked_res.exit_code, 0,
            "Seatbelt must block reading canary in denied_paths"
        );

        let ok_file = work_dir.join("ok.txt");
        let allowed = SandboxSpec::from_sandbox_config(
            &cfg,
            "/bin/sh",
            vec![
                "-c".to_owned(),
                format!("echo ok > '{}'", ok_file.display()),
            ],
            &work_dir,
        );
        let allowed_res = backend
            .run(&allowed)
            .expect("seatbelt runs workspace write");
        assert_eq!(allowed_res.exit_code, 0);
        assert_eq!(
            fs::read_to_string(&ok_file).expect("ok file exists").trim(),
            "ok"
        );
    }
}
