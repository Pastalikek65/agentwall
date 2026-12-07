//! Windows Job Object process-tree containment backend (`ADR-0003`, `INV-11`, `INV-12`).
//!
//! # Honest Capability Boundary (`INV-11`)
//!
//! Win32 Job Objects provide **kernel-enforced process-tree containment**
//! (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, active process count limits, and job memory limits),
//! paired with environment scrubbing and best-effort `CreateRestrictedToken` privilege stripping.
//! They do **NOT** provide kernel Mandatory Access Control (MAC) filesystem or network isolation:
//! `WindowsJobBackend::capabilities()` unconditionally reports
//! `filesystem_isolation = EnforcementLevel::Unsupported` and
//! `network_isolation = EnforcementLevel::Unsupported`.
//!
//! All pure-Rust UTF-16 command-line quoting, UTF-16 environment block encoding, capability
//! construction, and backend dispatch reside inside a `#[forbid(unsafe_code)]` module. Raw Win32
//! FFI calls are strictly confined inside `#[cfg(windows)] mod ffi` under
//! `#![deny(unsafe_op_in_unsafe_fn)]` with mandatory `// SAFETY:` proofs.

#[cfg(windows)]
mod ffi {
    use std::ffi::c_void;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, TRUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_QUERY,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
        GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcessToken, PROCESS_INFORMATION,
        ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
    };

    use crate::error::SandboxError;

    /// Parameters passed from safe Rust into the Win32 Job Object launcher.
    pub(super) struct JobSpawnParams<'a> {
        /// NUL-terminated UTF-16 command line (`program` + quoted `args`).
        pub cmd_line: &'a [u16],
        /// Double-NUL-terminated sorted UTF-16 environment block.
        pub env_block: &'a [u16],
        /// NUL-terminated UTF-16 working directory path.
        pub cwd_wide: &'a [u16],
        /// Enable `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
        pub kill_on_job_close: bool,
        /// Attempt `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` + `CreateProcessAsUserW`.
        pub restricted_token: bool,
        /// Optional `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` cap.
        pub max_processes: Option<u32>,
        /// Optional `JOB_OBJECT_LIMIT_JOB_MEMORY` cap in MiB.
        pub max_memory_mb: Option<u64>,
        /// Optional wall-clock wait timeout in seconds.
        pub wall_timeout_secs: Option<u64>,
    }

    /// Outcome returned by [`run_in_job_object`].
    pub(super) struct JobRunOutcome {
        pub exit_code: i32,
        pub timed_out: bool,
        pub warnings: Vec<String>,
    }

    /// RAII wrapper around an owned Win32 kernel `HANDLE` (`CloseHandle` on `Drop`).
    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        /// Wraps a newly acquired Win32 handle if it is neither null nor `INVALID_HANDLE_VALUE`.
        fn from_raw(handle: HANDLE) -> Option<Self> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(handle))
            }
        }

        /// Returns the raw `HANDLE` without transferring ownership.
        const fn as_raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: `OwnedHandle` exclusively owns a valid non-null, non-`INVALID_HANDLE_VALUE`
            // Win32 kernel handle obtained from a Win32 handle-creating API (never a pseudo-handle
            // like `GetCurrentProcess()`). Closing it once in `Drop` prevents leaks and double-close.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// Validates UTF-16 buffer termination invariants locally before any Win32 pointer dereference.
    fn validate_wide_buffers(params: &JobSpawnParams<'_>) -> Result<(), SandboxError> {
        if params.cmd_line.last() != Some(&0) || params.cmd_line.len() < 2 {
            return Err(SandboxError::InvalidSpec(
                "Win32 command line buffer must be non-empty and NUL-terminated".to_owned(),
            ));
        }
        let env_len = params.env_block.len();
        if env_len < 2 || params.env_block[env_len - 1] != 0 || params.env_block[env_len - 2] != 0 {
            return Err(SandboxError::InvalidSpec(
                "Win32 Unicode environment block must be double-NUL-terminated".to_owned(),
            ));
        }
        if params.cwd_wide.last() != Some(&0) || params.cwd_wide.len() < 2 {
            return Err(SandboxError::InvalidSpec(
                "Win32 working directory buffer must be non-empty and NUL-terminated".to_owned(),
            ));
        }
        Ok(())
    }

    /// Reads the calling thread's Win32 last-error code.
    fn last_win32_error() -> u32 {
        // SAFETY: `GetLastError` reads only the calling thread's Win32 TEB last-error slot and
        // has no preconditions or pointer arguments.
        unsafe { GetLastError() }
    }

    /// Formats a Win32 error code into a human-readable diagnostic.
    fn format_win32_error(code: u32) -> String {
        let os_err = io::Error::from_raw_os_error(i32::from_ne_bytes(code.to_ne_bytes()));
        format!("Win32 error {code} ({os_err})")
    }

    /// Creates and configures a Win32 Job Object with requested process-tree and memory limits.
    fn create_configured_job(params: &JobSpawnParams<'_>) -> Result<OwnedHandle, SandboxError> {
        // SAFETY: Passing null security attributes and null name creates an anonymous Job Object
        // owned by the current process with default security descriptor.
        let raw_job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        let job = OwnedHandle::from_raw(raw_job).ok_or_else(|| {
            SandboxError::SpawnFailed(format!(
                "CreateJobObjectW failed: {}",
                format_win32_error(last_win32_error())
            ))
        })?;

        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C POD struct (`#[repr(C)]`)
        // whose fields are all integers and fixed-size arrays; all-zero bytes are a valid state.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        let mut flags: u32 = 0;

        if params.kill_on_job_close {
            flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }
        if let Some(max_procs) = params.max_processes {
            if max_procs > 0 {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = max_procs;
            }
        }
        if let Some(max_mem_mb) = params.max_memory_mb {
            if max_mem_mb > 0 {
                let bytes = max_mem_mb
                    .checked_mul(1024 * 1024)
                    .and_then(|val| usize::try_from(val).ok())
                    .ok_or_else(|| {
                        SandboxError::InvalidSpec(format!(
                            "max_memory_mb ({max_mem_mb}) overflows platform address space"
                        ))
                    })?;
                flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                info.JobMemoryLimit = bytes;
            }
        }

        if flags != 0 {
            info.BasicLimitInformation.LimitFlags = flags;
            let info_len = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                .map_err(|_| {
                    SandboxError::SpawnFailed(
                        "JOBOBJECT_EXTENDED_LIMIT_INFORMATION size exceeds u32".to_owned(),
                    )
                })?;
            // SAFETY: `job.as_raw()` is a live Job Object handle; `&raw const info` points to a
            // valid, initialized `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` of exact length `info_len`.
            let ok = unsafe {
                SetInformationJobObject(
                    job.as_raw(),
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast::<c_void>(),
                    info_len,
                )
            };
            if ok == 0 {
                return Err(SandboxError::SpawnFailed(format!(
                    "SetInformationJobObject failed: {}",
                    format_win32_error(last_win32_error())
                )));
            }
        }

        Ok(job)
    }

    /// Attempts to build a `DISABLE_MAX_PRIVILEGE` restricted primary token from the current
    /// process token.
    fn try_create_restricted_token() -> Result<OwnedHandle, u32> {
        let mut raw_process_token: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle (which must
        // not be closed); `&raw mut raw_process_token` is a valid out-pointer receiving a newly
        // opened primary token handle on success.
        let open_ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
                &raw mut raw_process_token,
            )
        };
        if open_ok == 0 {
            return Err(last_win32_error());
        }
        let Some(process_token) = OwnedHandle::from_raw(raw_process_token) else {
            return Err(last_win32_error());
        };

        let mut raw_restricted: HANDLE = ptr::null_mut();
        // SAFETY: `process_token.as_raw()` is a live token opened with `TOKEN_DUPLICATE`; all
        // optional SID/privilege array counts are 0 with corresponding null pointers;
        // `&raw mut raw_restricted` receives the new restricted primary token on success.
        let restrict_ok = unsafe {
            CreateRestrictedToken(
                process_token.as_raw(),
                DISABLE_MAX_PRIVILEGE,
                0,
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                &raw mut raw_restricted,
            )
        };
        if restrict_ok == 0 {
            return Err(last_win32_error());
        }
        OwnedHandle::from_raw(raw_restricted).ok_or_else(last_win32_error)
    }

    /// Spawns a `CREATE_SUSPENDED` child process (optionally with a restricted primary token),
    /// assigns it to the configured Job Object *before* calling `ResumeThread`, waits with
    /// optional wall-clock timeout, and reaps the entire job tree on timeout or drop.
    pub(super) fn run_in_job_object(
        params: &JobSpawnParams<'_>,
    ) -> Result<JobRunOutcome, SandboxError> {
        validate_wide_buffers(params)?;
        let job = create_configured_job(params)?;

        // SAFETY: `STARTUPINFOW` and `PROCESS_INFORMATION` are plain `#[repr(C)]` Win32 POD
        // structs where all-zero initialization is explicitly required by MSDN before setting `cb`.
        let mut startup_info: STARTUPINFOW = unsafe { zeroed() };
        startup_info.cb = u32::try_from(size_of::<STARTUPINFOW>())
            .map_err(|_| SandboxError::SpawnFailed("STARTUPINFOW size exceeds u32".to_owned()))?;
        // SAFETY: `PROCESS_INFORMATION` is a plain `#[repr(C)]` out-struct of handles and IDs.
        let mut proc_info: PROCESS_INFORMATION = unsafe { zeroed() };

        let creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
        let mut warnings = Vec::new();
        let mut spawned = false;

        if params.restricted_token {
            match try_create_restricted_token() {
                Ok(restricted_token) => {
                    // `CreateProcessAsUserW` may mutate `lpCommandLine` in place, so pass a fresh
                    // owned NUL-terminated UTF-16 buffer.
                    let mut cmd_buf = params.cmd_line.to_vec();
                    // SAFETY:
                    // - `restricted_token.as_raw()` is a valid primary token owned by `restricted_token`.
                    // - `cmd_buf` is a live, mutable, NUL-terminated UTF-16 buffer (`validate_wide_buffers`).
                    // - `params.env_block` is a live double-NUL-terminated UTF-16 environment block.
                    // - `params.cwd_wide` is a live NUL-terminated UTF-16 directory string.
                    // - `startup_info.cb` is set to `size_of::<STARTUPINFOW>()`.
                    // - `proc_info` is a valid mutable out-struct receiving process/thread handles.
                    let ok = unsafe {
                        CreateProcessAsUserW(
                            restricted_token.as_raw(),
                            ptr::null(),
                            cmd_buf.as_mut_ptr(),
                            ptr::null(),
                            ptr::null(),
                            TRUE,
                            creation_flags,
                            params.env_block.as_ptr().cast::<c_void>(),
                            params.cwd_wide.as_ptr(),
                            &raw const startup_info,
                            &raw mut proc_info,
                        )
                    };
                    if ok != 0 {
                        spawned = true;
                    } else {
                        let err_code = last_win32_error();
                        if err_code == ERROR_PRIVILEGE_NOT_HELD || err_code == ERROR_ACCESS_DENIED {
                            warnings.push(format!(
                                "CreateProcessAsUserW with CreateRestrictedToken unavailable under current user privileges ({}); fell back to CreateProcessW inside the Job Object",
                                format_win32_error(err_code)
                            ));
                        } else {
                            return Err(SandboxError::SpawnFailed(format!(
                                "CreateProcessAsUserW failed: {}",
                                format_win32_error(err_code)
                            )));
                        }
                    }
                }
                Err(err_code) => {
                    if err_code == ERROR_PRIVILEGE_NOT_HELD || err_code == ERROR_ACCESS_DENIED {
                        warnings.push(format!(
                            "CreateRestrictedToken unavailable under current user privileges ({}); fell back to CreateProcessW inside the Job Object",
                            format_win32_error(err_code)
                        ));
                    } else {
                        return Err(SandboxError::SpawnFailed(format!(
                            "CreateRestrictedToken setup failed: {}",
                            format_win32_error(err_code)
                        )));
                    }
                }
            }
        }

        if !spawned {
            // `CreateProcessW` requires a mutable NUL-terminated UTF-16 `lpCommandLine` buffer.
            let mut cmd_buf = params.cmd_line.to_vec();
            // SAFETY:
            // - `cmd_buf` is a live, mutable, NUL-terminated UTF-16 buffer (`validate_wide_buffers`).
            // - `params.env_block` is a live double-NUL-terminated UTF-16 environment block.
            // - `params.cwd_wide` is a live NUL-terminated UTF-16 directory string.
            // - `startup_info.cb` is initialized to `size_of::<STARTUPINFOW>()`.
            // - `proc_info` is a valid mutable out-struct receiving process/thread handles.
            let ok = unsafe {
                CreateProcessW(
                    ptr::null(),
                    cmd_buf.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    TRUE,
                    creation_flags,
                    params.env_block.as_ptr().cast::<c_void>(),
                    params.cwd_wide.as_ptr(),
                    &raw const startup_info,
                    &raw mut proc_info,
                )
            };
            if ok == 0 {
                return Err(SandboxError::SpawnFailed(format!(
                    "CreateProcessW failed: {}",
                    format_win32_error(last_win32_error())
                )));
            }
        }

        // Wrap both returned handles in RAII guards immediately so zero handles leak on any error.
        let proc_handle = OwnedHandle::from_raw(proc_info.hProcess).ok_or_else(|| {
            SandboxError::SpawnFailed("CreateProcess returned invalid process handle".to_owned())
        })?;
        let thread_handle = OwnedHandle::from_raw(proc_info.hThread).ok_or_else(|| {
            // SAFETY: `proc_handle` is a valid live handle to the newly created suspended child.
            unsafe {
                let _ = TerminateProcess(proc_handle.as_raw(), 1);
            }
            SandboxError::SpawnFailed("CreateProcess returned invalid thread handle".to_owned())
        })?;

        // CRITICAL INVARIANT (`ADR-0003`): Assign the `CREATE_SUSPENDED` child to the Job Object
        // BEFORE calling `ResumeThread` so the child has zero race window to spawn untracked
        // grandchildren outside the job tree.
        // SAFETY: Both `job.as_raw()` and `proc_handle.as_raw()` are valid, live Win32 handles
        // owned by their respective `OwnedHandle` guards.
        let assign_ok = unsafe { AssignProcessToJobObject(job.as_raw(), proc_handle.as_raw()) };
        if assign_ok == 0 {
            let err_code = last_win32_error();
            // SAFETY: `proc_handle.as_raw()` is a live process handle for the suspended child;
            // terminating it guarantees no suspended orphan remains on fail-closed return.
            unsafe {
                let _ = TerminateProcess(proc_handle.as_raw(), 1);
            }
            return Err(SandboxError::SpawnFailed(format!(
                "AssignProcessToJobObject failed: {}",
                format_win32_error(err_code)
            )));
        }

        // SAFETY: `thread_handle.as_raw()` is the primary thread handle of the suspended child
        // already bound to `job`; resuming it begins execution strictly inside the Job Object.
        let resume_rc = unsafe { ResumeThread(thread_handle.as_raw()) };
        if resume_rc == u32::MAX {
            let err_code = last_win32_error();
            // SAFETY: `job.as_raw()` and `proc_handle.as_raw()` are live handles; terminating both
            // guarantees no suspended orphan remains if resuming the primary thread fails.
            unsafe {
                let _ = TerminateJobObject(job.as_raw(), 1);
                let _ = TerminateProcess(proc_handle.as_raw(), 1);
            }
            return Err(SandboxError::SpawnFailed(format!(
                "ResumeThread failed: {}",
                format_win32_error(err_code)
            )));
        }
        drop(thread_handle);

        let timeout_ms: u32 = match params.wall_timeout_secs {
            None => INFINITE,
            Some(secs) => {
                let millis = secs.saturating_mul(1000);
                // Clamp below `INFINITE` (`u32::MAX`) so a finite timeout never turns infinite.
                u32::try_from(millis)
                    .unwrap_or(u32::MAX - 1)
                    .min(u32::MAX - 1)
            }
        };

        // SAFETY: `proc_handle.as_raw()` is a live process handle owned by `proc_handle` with
        // `SYNCHRONIZE` access granted by `CreateProcess*`.
        let wait_rc = unsafe { WaitForSingleObject(proc_handle.as_raw(), timeout_ms) };
        match wait_rc {
            WAIT_OBJECT_0 => {
                let mut exit_code: u32 = 0;
                // SAFETY: `proc_handle.as_raw()` is a valid process handle and `&raw mut exit_code`
                // points to a valid `u32` out-parameter.
                let code_ok =
                    unsafe { GetExitCodeProcess(proc_handle.as_raw(), &raw mut exit_code) };
                if code_ok == 0 {
                    return Err(SandboxError::WaitFailed(format!(
                        "GetExitCodeProcess failed: {}",
                        format_win32_error(last_win32_error())
                    )));
                }
                // `job` drops when this function returns; when `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
                // is active, the kernel atomically terminates any remaining descendants.
                Ok(JobRunOutcome {
                    exit_code: i32::from_ne_bytes(exit_code.to_ne_bytes()),
                    timed_out: false,
                    warnings,
                })
            }
            WAIT_TIMEOUT => {
                // SAFETY: `job.as_raw()` is a live Job Object handle; `TerminateJobObject`
                // atomically terminates the child and EVERY descendant process in the job tree.
                let term_ok = unsafe { TerminateJobObject(job.as_raw(), 124) };
                if term_ok == 0 {
                    // SAFETY: `proc_handle.as_raw()` is a live process handle; best-effort fallback
                    // kill if `TerminateJobObject` failed.
                    unsafe {
                        let _ = TerminateProcess(proc_handle.as_raw(), 124);
                    }
                }
                // Wait briefly for kernel process teardown to finish before returning to caller.
                // SAFETY: `proc_handle.as_raw()` is a live process handle owned by `proc_handle`.
                unsafe {
                    let _ = WaitForSingleObject(proc_handle.as_raw(), 5_000);
                }
                Ok(JobRunOutcome {
                    exit_code: 124,
                    timed_out: true,
                    warnings,
                })
            }
            _ => {
                let err_code = last_win32_error();
                // SAFETY: `job.as_raw()` is a live Job Object handle; terminating it guarantees
                // child processes do not leak on wait failure.
                unsafe {
                    let _ = TerminateJobObject(job.as_raw(), 1);
                }
                Err(SandboxError::WaitFailed(format!(
                    "WaitForSingleObject failed (result {wait_rc}): {}",
                    format_win32_error(err_code)
                )))
            }
        }
    }
}

#[forbid(unsafe_code)]
mod implementation {
    use std::collections::BTreeMap;

    use agentwall_core::{CapabilitySet, EnforcementLevel};
    use agentwall_policy::WindowsSandboxConfig;

    use crate::backend::{SandboxBackend, SandboxRunResult, SandboxSpec};
    use crate::env::scrub_current_process_env;
    use crate::error::SandboxError;

    /// Honest warning emitted when `[sandbox.windows].warn_no_kernel_fs_isolation = true`.
    pub const WINDOWS_NO_KERNEL_FS_ISOLATION_WARNING: &str = "Windows Job Object backend enforces process-tree containment only (`filesystem_isolation = Unsupported`, `network_isolation = Unsupported`); child processes can still access user-readable files (e.g. ~/.ssh, .env) and open network sockets.";

    /// Quotes a single command-line argument according to Win32 `CommandLineToArgvW` / MSVC CRT
    /// parsing rules.
    ///
    /// Compiled and unit-tested on all operating systems.
    pub fn quote_windows_arg(arg: &str) -> String {
        if arg.is_empty() {
            return "\"\"".to_owned();
        }
        let needs_quotes = arg
            .chars()
            .any(|ch| matches!(ch, ' ' | '\t' | '"' | '\n' | '\r' | '\x0b'));
        if !needs_quotes {
            return arg.to_owned();
        }

        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes: usize = 0;

        for ch in arg.chars() {
            match ch {
                '\\' => {
                    backslashes += 1;
                }
                '"' => {
                    // Double preceding backslashes and add one backslash to escape `"`.
                    for _ in 0..=(backslashes * 2) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                other => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    out.push(other);
                    backslashes = 0;
                }
            }
        }

        // Double trailing backslashes so they do not escape the closing `"`.
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    }

    /// Builds a NUL-terminated UTF-16 Win32 command line from `program` and `args`.
    ///
    /// Rejects empty `program` or interior NUL characters fail-closed. Compiled and unit-tested on
    /// all operating systems.
    pub fn build_windows_command_line(
        program: &str,
        args: &[String],
    ) -> Result<Vec<u16>, SandboxError> {
        if program.trim().is_empty() {
            return Err(SandboxError::InvalidSpec(
                "Windows command program must not be empty".to_owned(),
            ));
        }
        if program.contains('\0') {
            return Err(SandboxError::InvalidSpec(
                "Windows command program must not contain NUL bytes".to_owned(),
            ));
        }

        let mut line = quote_windows_arg(program);
        for arg in args {
            if arg.contains('\0') {
                return Err(SandboxError::InvalidSpec(
                    "Windows command argument must not contain NUL bytes".to_owned(),
                ));
            }
            line.push(' ');
            line.push_str(&quote_windows_arg(arg));
        }

        let mut wide: Vec<u16> = line.encode_utf16().collect();
        wide.push(0);
        Ok(wide)
    }

    /// Builds a Win32 `CREATE_UNICODE_ENVIRONMENT` block (case-insensitively sorted,
    /// `KEY=VALUE\0` entries, terminated by a final extra `0u16` double-NUL).
    ///
    /// Rejects empty variable names, names containing `=` or `\0`, and values containing `\0`.
    /// Compiled and unit-tested on all operating systems.
    pub fn build_windows_env_block(
        scrubbed_env: &BTreeMap<String, String>,
    ) -> Result<Vec<u16>, SandboxError> {
        let mut entries: Vec<(&str, &str)> = Vec::with_capacity(scrubbed_env.len());
        for (key, value) in scrubbed_env {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(SandboxError::EnvScrub(format!(
                    "invalid Windows environment variable name: `{key}`"
                )));
            }
            if value.contains('\0') {
                return Err(SandboxError::EnvScrub(format!(
                    "Windows environment variable `{key}` contains a NUL byte"
                )));
            }
            entries.push((key.as_str(), value.as_str()));
        }

        // Win32 requires Unicode environment blocks to be sorted case-insensitively by name.
        entries.sort_by(|(a_key, _), (b_key, _)| {
            a_key
                .to_uppercase()
                .cmp(&b_key.to_uppercase())
                .then_with(|| a_key.cmp(b_key))
        });

        let mut block = Vec::new();
        if entries.is_empty() {
            // An empty Unicode environment block is two NUL UTF-16 code units.
            block.push(0);
            block.push(0);
            return Ok(block);
        }

        for (key, value) in entries {
            block.extend(key.encode_utf16());
            block.push(u16::from(b'='));
            block.extend(value.encode_utf16());
            block.push(0);
        }
        block.push(0);
        Ok(block)
    }

    /// Returns the honest [`CapabilitySet`] for [`WindowsJobBackend`] (`INV-11`).
    ///
    /// Explicitly reports `filesystem_isolation = Unsupported` and
    /// `network_isolation = Unsupported` — never claiming kernel MAC isolation on Windows.
    pub fn windows_job_capabilities(config: &WindowsSandboxConfig) -> CapabilitySet {
        let mut notes = vec![
            "Win32 Job Object enforces kernel process-tree containment (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, active-process cap, and memory cap) assigned to a `CREATE_SUSPENDED` child before `ResumeThread`.".to_owned(),
            "HONEST DISCLOSURE: Windows Job Objects do NOT provide kernel MAC filesystem isolation or kernel network isolation. Child processes may still read user-accessible files (such as ~/.ssh or .env) and open network sockets; use WSL2/Linux or set `require_kernel_isolation = true` to fail closed.".to_owned(),
            "Environment scrubbing is classified as `BestEffortWrapper` because without kernel MAC filesystem isolation a child can still read credential files directly from disk.".to_owned(),
        ];
        if !config.kill_on_job_close {
            notes.push(
                "`[sandbox.windows].kill_on_job_close` is disabled; descendant teardown on job close is not enforced."
                    .to_owned(),
            );
        }
        if config.restricted_token {
            notes.push(
                "Attempts `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` privilege stripping when permitted by current token privileges."
                    .to_owned(),
            );
        }

        CapabilitySet {
            filesystem_isolation: EnforcementLevel::Unsupported,
            network_isolation: EnforcementLevel::Unsupported,
            process_containment: EnforcementLevel::KernelEnforced,
            env_scrubbing: EnforcementLevel::BestEffortWrapper,
            notes,
        }
    }

    /// Windows Job Object process-tree containment backend (`ADR-0003`, `INV-11`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WindowsJobBackend {
        config: WindowsSandboxConfig,
    }

    impl WindowsJobBackend {
        /// Creates a [`WindowsJobBackend`] from `[sandbox.windows]` configuration.
        pub const fn new(config: WindowsSandboxConfig) -> Self {
            Self { config }
        }

        /// Returns the active `[sandbox.windows]` configuration.
        pub const fn config(&self) -> &WindowsSandboxConfig {
            &self.config
        }
    }

    impl Default for WindowsJobBackend {
        fn default() -> Self {
            Self::new(WindowsSandboxConfig::default())
        }
    }

    #[cfg(windows)]
    fn encode_cwd_wide(cwd: &std::path::Path) -> Result<Vec<u16>, SandboxError> {
        use std::os::windows::ffi::OsStrExt;

        let mut wide: Vec<u16> = cwd.as_os_str().encode_wide().collect();
        if wide.is_empty() {
            return Err(SandboxError::InvalidSpec(
                "working directory (`cwd`) must not be empty".to_owned(),
            ));
        }
        if wide.contains(&0) {
            return Err(SandboxError::InvalidSpec(
                "working directory (`cwd`) must not contain NUL bytes".to_owned(),
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    impl SandboxBackend for WindowsJobBackend {
        fn name(&self) -> &'static str {
            "windows-job-object"
        }

        fn capabilities(&self) -> CapabilitySet {
            windows_job_capabilities(&self.config)
        }

        fn run(&self, spec: &SandboxSpec) -> Result<SandboxRunResult, SandboxError> {
            // Fails closed with `KernelIsolationRequired` when `spec.require_kernel_isolation = true`.
            self.enforce_policy_requirements(spec)?;

            let scrubbed_env = scrub_current_process_env(&spec.env_scrub)?;
            let cmd_line = build_windows_command_line(&spec.program, &spec.args)?;
            let env_block = build_windows_env_block(&scrubbed_env)?;

            #[cfg(windows)]
            {
                let cwd_wide = encode_cwd_wide(&spec.cwd)?;
                let params = super::ffi::JobSpawnParams {
                    cmd_line: &cmd_line,
                    env_block: &env_block,
                    cwd_wide: &cwd_wide,
                    kill_on_job_close: self.config.kill_on_job_close,
                    restricted_token: self.config.restricted_token,
                    max_processes: spec.max_processes,
                    max_memory_mb: spec.max_memory_mb,
                    wall_timeout_secs: spec.wall_timeout_secs,
                };

                let mut outcome = super::ffi::run_in_job_object(&params)?;
                if self.config.warn_no_kernel_fs_isolation
                    || spec.sandbox_config.windows.warn_no_kernel_fs_isolation
                {
                    outcome
                        .warnings
                        .push(WINDOWS_NO_KERNEL_FS_ISOLATION_WARNING.to_owned());
                }

                Ok(SandboxRunResult {
                    exit_code: outcome.exit_code,
                    timed_out: outcome.timed_out,
                    capabilities: self.capabilities(),
                    warnings: outcome.warnings,
                })
            }

            #[cfg(not(windows))]
            {
                let _ = (cmd_line, env_block);
                Err(SandboxError::BackendUnavailable(
                    "Windows Job Object backend can only execute on Windows hosts".to_owned(),
                ))
            }
        }
    }
}

pub use implementation::{
    WINDOWS_NO_KERNEL_FS_ISOLATION_WARNING, WindowsJobBackend, build_windows_command_line,
    build_windows_env_block, quote_windows_arg, windows_job_capabilities,
};

#[cfg(test)]
#[forbid(unsafe_code)]
mod tests {
    use std::collections::BTreeMap;

    use agentwall_core::EnforcementLevel;
    use agentwall_policy::WindowsSandboxConfig;

    use crate::backend::SandboxBackend;
    use crate::error::SandboxError;

    use super::*;

    #[test]
    fn quote_windows_arg_matches_command_line_to_argv_rules() {
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(
            quote_windows_arg(r"C:\Windows\cmd.exe"),
            r"C:\Windows\cmd.exe"
        );
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\App\"),
            r#""C:\Program Files\App\\""#
        );
        assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_windows_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote_windows_arg(r"a\\b c"), r#""a\\b c""#);
    }

    #[test]
    fn build_windows_command_line_is_nul_terminated_utf16() {
        let wide = build_windows_command_line(
            "cmd.exe",
            &["/C".to_owned(), "echo hello world".to_owned()],
        )
        .expect("builds UTF-16 command line");
        assert_eq!(wide.last(), Some(&0));
        let decoded = String::from_utf16(&wide[..wide.len() - 1]).expect("valid UTF-16");
        assert_eq!(decoded, "cmd.exe /C \"echo hello world\"");

        assert!(matches!(
            build_windows_command_line("cmd\0.exe", &[]),
            Err(SandboxError::InvalidSpec(_))
        ));
    }

    #[test]
    fn build_windows_env_block_is_case_insensitively_sorted_and_double_nul_terminated() {
        let empty = build_windows_env_block(&BTreeMap::new()).expect("empty env block");
        assert_eq!(empty, vec![0u16, 0u16]);

        let mut env = BTreeMap::new();
        env.insert("zeta".to_owned(), "3".to_owned());
        env.insert("Alpha".to_owned(), "1".to_owned());
        env.insert("BETA".to_owned(), "2".to_owned());

        let block = build_windows_env_block(&env).expect("env block builds");
        assert!(block.len() >= 2);
        assert_eq!(block[block.len() - 1], 0);
        assert_eq!(block[block.len() - 2], 0);

        let parts: Vec<String> = block[..block.len() - 2]
            .split(|&u| u == 0)
            .map(|slice| String::from_utf16(slice).expect("valid UTF-16"))
            .collect();
        assert_eq!(parts, vec!["Alpha=1", "BETA=2", "zeta=3"]);

        let mut bad = BTreeMap::new();
        bad.insert("BAD=NAME".to_owned(), "v".to_owned());
        assert!(matches!(
            build_windows_env_block(&bad),
            Err(SandboxError::EnvScrub(_))
        ));
    }

    #[test]
    fn windows_job_backend_reports_honest_unsupported_fs_and_net_capabilities() {
        let backend = WindowsJobBackend::new(WindowsSandboxConfig::default());
        let caps = backend.capabilities();
        assert_eq!(backend.name(), "windows-job-object");
        assert_eq!(caps.filesystem_isolation, EnforcementLevel::Unsupported);
        assert_eq!(caps.network_isolation, EnforcementLevel::Unsupported);
        assert_eq!(caps.process_containment, EnforcementLevel::KernelEnforced);
        assert_eq!(caps.env_scrubbing, EnforcementLevel::BestEffortWrapper);
        assert!(!caps.has_kernel_filesystem_isolation());
        assert!(caps.notes.iter().any(|n| n.contains("do NOT provide")));
    }
}
