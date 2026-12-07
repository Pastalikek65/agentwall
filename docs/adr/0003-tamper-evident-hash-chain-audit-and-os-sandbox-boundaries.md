# ADR 0003: Tamper-Evident Hash-Chained SQLite Audit Log and Honest Cross-Platform OS Sandbox Boundaries

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** `agentwall` Architecture & Security Team
- **Owning Crate(s):** `agentwall-core`, `agentwall-cli` (audit store & verification), `agentwall-sandbox` (command guard & OS sandbox backends)
- **Related Documents:** [ARCHITECTURE.md](../ARCHITECTURE.md), [THREAT_MODEL.md](../../THREAT_MODEL.md), [agentwall.toml](../../examples/agentwall.toml), [ADR 0001](./0001-linear-time-redaction-and-zero-redos.md), [ADR 0002](./0002-transparent-mcp-framing-and-tty-approval.md)

---

## Context

Beyond inline policy evaluation and redaction, `agentwall` provides two foundational local-security mechanisms:

1. **Cryptographically Verifiable Audit Forensics (`agentwall-core` + `agentwall-cli`):** Operators running semi-autonomous AI coding agents need an authoritative, queryable record of every intercepted MCP call, shell command, policy trace, approval outcome, and redaction event (`agentwall audit verify|export|stats`). That record must resist post-hoc local tampering, must never degrade the `<1 ms` p99 async proxy hot path via blocking disk fsyncs, and must *never* persist raw secrets into disk storage.
2. **OS-Level Execution Containment (`agentwall-sandbox`):** Pre-execution shell AST/command inspection (`agentwall run -- <cmd>`) blocks obvious destructive commands (`rm -rf`, `curl | sh`, `git push --force`), but syntactic filtering alone cannot stop a permitted runtime (`python`, `node`, `cargo test`) from reading `~/.ssh` or exfiltrating data over the network once spawned. OS-level sandboxing supplies defense-in-depth containment—yet Linux, macOS, and Windows provide fundamentally asymmetric kernel isolation primitives. Claiming uniform "full sandboxing" across all three operating systems would be dangerous security theater.

This ADR establishes the exact cryptographic audit architecture and the honest, machine-readable cross-platform OS sandbox contract.

---

## Decision Drivers

1. **Non-Blocking Async Hot Path:** SQLite write transactions and fsyncs must never run on Tokio runtime worker threads.
2. **Local-First Zero-Dependency Storage:** Single portable static binary with bundled SQLite—no external database server or host `libsqlite3` ABI mismatches.
3. **Deterministic Cross-Platform Cryptographic Verification:** Canonical JSON serialization and fixed-width domain-separated SHA-256 chaining must produce identical digests across Linux, macOS, and Windows.
4. **Redaction-Before-Persistence Invariant:** Secrets must be redacted *before* entering audit events, hashing, or SQLite files (`.db`, `.db-wal`).
5. **Honest Security Boundaries:** Explicitly model both the cryptographic blind spot of local hash chains (tail truncation) and the true OS isolation capabilities of Linux, macOS, and Windows via machine-readable capability introspection and fail-closed policy enforcement.
6. **Strict `unsafe` Containment:** Maintain `#![forbid(unsafe_code)]` across 5 of 6 crates, confining audited OS FFI `unsafe` code strictly to platform modules inside `agentwall-sandbox`.

---

## Considered Options

### Part A: Audit Store & Tamper Evidence

- **Option A1: Plain Append-Only JSONL File**
  - *Pros:* Trivially readable with standard Unix tools.
  - *Cons:* Easily edited or deleted silently without detection, vulnerable to torn writes on crash, and slow to aggregate/filter for `agentwall audit stats` and `export`.
- **Option A2: External Database or `sqlx` Async Driver**
  - *Pros:* Familiar async Rust APIs.
  - *Cons:* An external server breaks local-first simplicity; `sqlx` for SQLite still dispatches blocking FFI calls onto background threads while adding heavy compile-time/runtime machinery compared to a focused single-writer actor over `rusqlite`.
- **Option A3 (Chosen): Bundled `rusqlite` SQLite in `WAL` Mode on a Dedicated Writer Thread + Deterministic Canonical JSON + Domain-Separated SHA-256 Hash Chain + External Checkpoint / Optional HMAC Anchor**
  - *Pros:* ACID durability, concurrent read queries (`audit verify|export|stats`) during live sessions via WAL, zero Tokio thread blocking, deterministic tamper detection, and explicit mitigation for tail truncation.
  - *Cons:* Tail truncation cannot be prevented solely inside a writable local SQLite file without an external checkpoint or external HMAC key; asynchronous queuing requires explicit drain-on-shutdown and clear backpressure semantics.

### Part B: Cross-Platform OS Sandboxing

- **Option B1: Require Docker / OCI Containers or MicroVMs Everywhere**
  - *Pros:* Strong uniform Linux-kernel isolation across host OSes.
  - *Cons:* Prohibitive cold-start latency for sub-second `agentwall run` commands, requires a privileged daemon (Docker Desktop / OrbStack), and breaks native local SDKs/toolchains.
- **Option B2: Uniform "Sandbox Enabled" Flag Silently Downgrading on Windows / Old Linux**
  - *Pros:* Simplifies marketing copy.
  - *Cons:* Catastrophic security theater—misleads operators into believing untrusted commands cannot read `~/.ssh` or `.env` on Windows.
- **Option B3 (Chosen): Trait-Based `SandboxBackend` Returning a Machine-Readable `CapabilitySet` and `EnforcementLevel`, With Native Linux (`bwrap` / Landlock), macOS (`sandbox-exec` Seatbelt), and Honest Windows (Job Objects + Restricted Process / Env Scrubbing)**
  - *Pros:* Fast native execution, zero false promises, machine-verifiable capabilities recorded in every audit event, and fail-closed refusal when a host cannot satisfy policy requirements.
  - *Cons:* Windows operators requiring kernel-enforced filesystem or network isolation must run workloads inside WSL2/Linux or a VM/container, which `agentwall` surfaces explicitly.

---

## Decision

### Part A: Tamper-Evident Hash-Chained SQLite Audit Log (`agentwall-core` + `agentwall-cli`)

#### 1. Bundled SQLite in WAL Mode on a Dedicated Writer Thread

- `agentwall-cli` links `rusqlite` with `features = ["bundled"]` (statically compiled SQLite).
- Database initialization (`[audit].db_path`, default `~/.local/share/agentwall/audit.db`) enforces:
  - `PRAGMA journal_mode = WAL;` (enables concurrent readers for `audit verify|export|stats` without stalling active writes),
  - `PRAGMA synchronous = FULL;` (crash-safe durability by default),
  - `PRAGMA busy_timeout = 5000;`,
  - `PRAGMA foreign_keys = ON;`,
  - Owner-only filesystem permissions (`0600` on Unix; current-user ACL on Windows).
- **Dedicated Writer Thread (Never Blocking Tokio):**
  - The async proxy and CLI submit pre-redacted `AuditEvent` values (bounded by `[audit].max_payload_bytes`, default `65536`, with `[audit].store_raw_payload_preview = false` by default) across a bounded `mpsc` channel (default capacity `1024`) to a dedicated OS thread (`std::thread::spawn`, name `"agentwall-audit-writer"`) that exclusively owns the write `rusqlite::Connection`.
  - Single-writer ownership guarantees strictly serialized, gap-free monotonic `seq` assignment (`1, 2, 3, ...`) with zero lock contention across async tasks.
  - **Durability & Backpressure Semantics:** Graceful shutdown closes the sender and joins the writer thread (up to a bounded flush timeout) to drain all pending entries and emit a final checkpoint before exit. When the bounded channel saturates, backpressure blocks enqueue rather than silently dropping audit evidence; if SQLite returns an unrecoverable write error, enforcement fails closed per `[defaults].on_policy_error = "deny"` (`INV-01`).

#### 2. Strict Redaction-Before-Audit Invariant (`INV-08`)

- Controlled by `[audit].redact_before_write = true` (mandatory security invariant `INV-08`), `agentwall-core` separates raw event inputs from persistable audit payloads via a dedicated constructor boundary requiring every untrusted string field (arguments, command lines, tool outputs, error messages, injection excerpts) to be sanitized by `agentwall-redact` ([ADR 0001](./0001-linear-time-redaction-and-zero-redos.md)) *before* constructing `AuditEvent`, computing `payload_hash`, or crossing the writer channel.
- Consequently, the SQLite database file (`audit.db`), its `-wal` journal, and external checkpoint files never store plaintext secrets, and `agentwall audit verify` validates integrity purely over the redacted canonical payload.

#### 3. Canonical Serialization & Hash-Chain Specification (`agentwall-core`, `INV-09`)

- **Canonical Payload JSON (`agentwall_core::canonical_json`):** Serialized using an RFC 8785 (JCS)-inspired deterministic JSON encoder in `agentwall-core`:
  - Strict UTF-8, compact encoding (no insignificant whitespace),
  - Object keys recursively sorted lexicographically by Unicode code point (UTF-16/ASCII order for ASCII `snake_case` schema keys),
  - Rejection of non-finite floats; core audit fields use deterministic integers and UTC RFC 3339 timestamps.
- **Deterministic Genesis Hash (`agentwall_core::hash_chain::GENESIS_HASH`):**
  ```text
  GENESIS_HASH = [0u8; 32]   // 64-character lowercase hex "0000...0000"
  ```
  Row `seq = 1` anchors its `prev_hash` to `GENESIS_HASH` (fixed compile-time 32-byte zero constant; domain separation is carried explicitly in every `entry_hash` via `DOMAIN_PREFIX`).
- **Entry Hash Formula:**
  ```text
  payload_hash = SHA256(canonical_payload_json_bytes)

  entry_hash = SHA256(
      b"agentwall:audit:v1\0"      // 19-byte DOMAIN_PREFIX (with NUL terminator)
      || seq.to_be_bytes()         // 8-byte unsigned big-endian u64 (strictly monotonic: 1, 2, ...)
      || prev_hash_bytes           // 32 raw bytes (GENESIS_HASH for seq == 1)
      || payload_hash_bytes        // 32 raw bytes
  )
  ```
  Every input component has a fixed length (or fixed-size pre-hash), preventing length-extension or concatenation boundary ambiguities. The SQLite schema enforces `seq INTEGER PRIMARY KEY CHECK (seq >= 1)` and stores `payload_json`, `payload_hash`, `prev_hash`, and `entry_hash` in a single atomic transaction per entry (when `[audit].hash_chain = true`).

#### 4. Threat Analysis: What Hash-Chaining Detects, Tail-Truncation Blind Spot, and Mitigations

| Tampering Action | Detected by Unanchored `audit verify`? | Detection Mechanism |
|---|---|---|
| Modify any field in row `k` | **Yes** | `payload_hash` and `entry_hash` mismatch at `seq = k` (and cascades to `k+1`). |
| Delete any non-tail row `k < N` | **Yes** | `seq` continuity gap (`k-1` -> `k+1`) and `prev_hash` mismatch at `k+1`. |
| Insert fabricated row anywhere | **Yes** | `seq` discontinuity and `prev_hash` mismatch on successor. |
| Reorder any two rows | **Yes** | `seq` / `prev_hash` chain breaks immediately. |
| **Tail truncation** (delete rows `k..=N`) | **No (Known Blind Spot)** | Prefix `1..k-1` remains internally self-consistent. |
| **Full rewrite from genesis** | **No (Known Blind Spot)** | Local attacker with write access can delete DB and compute a fresh valid chain. |

**Mitigations for Tail Truncation & Full Rewrite:**

1. **External Checkpoint Anchoring (`agentwall audit verify --checkpoint <path>`):** Configured via `[audit].checkpoint_path` and `[audit].checkpoint_interval_events` (default `100`), `agentwall` writes a compact checkpoint JSON file (`{seq, entry_hash, timestamp_utc, schema_version}`) periodically and on clean shutdown, intended to be stored outside the agent's writable boundary (e.g., read-only path, separate user/root-owned location, signed git tag, or append-only remote storage). Running `agentwall audit verify --checkpoint <path>` verifies both full chain integrity AND that row `checkpoint.seq` exists in SQLite with the exact `checkpoint.entry_hash`—immediately exposing tail truncation below the checkpoint or full database replacement.
2. **Optional External HMAC Authentication (`HMAC-SHA256`):** Operators may configure `[audit].hmac_key_env` (default `"AGENTWALL_AUDIT_HMAC_KEY"`, scrubbed from child processes via `[sandbox].env_denylist_globs` and never stored in `agentwall.toml` or `audit.db`) to sign external checkpoints with `HMAC-SHA256`. Without possessing the out-of-band key, a local unprivileged attacker cannot forge a replacement chain and matching checkpoint from genesis.
3. **Explicit Non-Goal:** An attacker with full host root/Administrator privileges who compromises both the SQLite file and the external checkpoint/HMAC key can rewrite history undetected.

---

### Part B: Cross-Platform OS Sandbox Strategy (`agentwall-sandbox`)

#### 1. Trait-Based `SandboxBackend` & Machine-Readable `CapabilitySet`

`agentwall-sandbox` separates its **pre-execution shell/command AST guard** (`[shell]` & `[[shell.rules]]`, cross-platform syntactic filtering) from its **OS execution sandbox** (`[sandbox]`). Every OS sandbox implementation implements `SandboxBackend`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnforcementLevel {
    /// Enforced by an OS kernel security boundary (namespace, LSM, MACF, Job Object)
    /// that an unprivileged child process cannot bypass from userspace.
    KernelEnforced,
    /// Enforced by pre-execution setup, wrapper conventions, or partial OS limits
    /// that reduce risk without a non-bypassable kernel MAC guarantee.
    BestEffortWrapper,
    /// Not supported by this backend / operating system.
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    pub filesystem_isolation: EnforcementLevel,
    pub network_isolation: EnforcementLevel,
    pub process_containment: EnforcementLevel,
    pub env_scrubbing: EnforcementLevel,
    pub notes: Vec<String>,
}

pub trait SandboxBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> CapabilitySet;
    fn prepare(&self, spec: &SandboxSpec) -> Result<PreparedSandboxCommand, SandboxError>;
}
```

**Fail-Closed Policy Enforcement & Transparency (`INV-11`, `INV-12`):**

- Policy configuration in `[sandbox]` provides `require_kernel_isolation` (boolean, default `false` for portable developer ergonomics; recommended `true` for high-assurance Linux/macOS setups).
- When `require_kernel_isolation = true`, if the active host backend cannot provide `filesystem_isolation == EnforcementLevel::KernelEnforced` (e.g., native Windows, or a Linux host lacking both usable `bwrap` and Landlock ABI $\ge 1$, or macOS with `acknowledge_apple_deprecation = false` / broken `sandbox-exec`), `agentwall run` **fails closed before spawning the child** and prints the exact host `CapabilitySet` and `notes`.
- Every sandboxed `AuditEvent` records both `sandbox_backend` and the exact `CapabilitySet` enforced for that execution.
- **Workspace `unsafe` Boundary (`INV-12`):** `agentwall-sandbox` is the *only* crate in the 6-crate workspace permitted to use `unsafe`, strictly isolated to platform FFI submodules (`platform::*::ffi`) under `#![deny(unsafe_op_in_unsafe_fn)]` with mandatory `// SAFETY:` proofs. All other five crates enforce `#![forbid(unsafe_code)]`.

#### 2. Honest Cross-Platform Capability Matrix & Backend Breakdown

| Platform / Backend | `filesystem_isolation` | `network_isolation` | `process_containment` | `env_scrubbing` | Honest Notes & Known Limits |
|---|---|---|---|---|---|
| **Linux — `bwrap` (Primary)** | `KernelEnforced` | `KernelEnforced` | `KernelEnforced` | `KernelEnforced`\* | Mount (`--ro-bind` / `--bind` / `--tmpfs`), network (`--unshare-net`), IPC (`--unshare-ipc`), and PID (`--unshare-pid` + `--die-with-parent`) namespaces via unprivileged user namespaces. Requires `bwrap` binary and permitted unprivileged userns (note Ubuntu 24.04+ AppArmor `apparmor_restrict_unprivileged_userns=1` may restrict `bwrap`). |
| **Linux — Landlock LSM (Native Fallback)** | `KernelEnforced` | `KernelEnforced` (ABI v4+ TCP only) / `Unsupported` (<6.7) | `BestEffortWrapper` | `KernelEnforced`\* | Pure kernel syscall (kernel $\ge 5.13$): ruleset FD (`O_CLOEXEC`) built in parent *before* `fork()`, enforcing only async-signal-safe `prctl(PR_SET_NO_NEW_PRIVS)` + `landlock_restrict_self` in `pre_exec`. Works even when `bwrap` or user namespaces are disabled. Landlock ABI v4 ($\ge 6.7$) restricts TCP bind/connect only (UDP is not restricted); `PR_SET_PDEATHSIG` kills direct children but lacks full PID namespace isolation. |
| **macOS — `sandbox-exec` (Seatbelt SBPL)** | `KernelEnforced` | `KernelEnforced` | `BestEffortWrapper` | `KernelEnforced`\* | Generates deterministic Seatbelt Profile Language (`(version 1) (deny default) ...`) profiles enforced by XNU TrustedBSD MACF `Sandbox.kext`. **Deprecation nuance:** Apple formally deprecated `/usr/bin/sandbox-exec`, though it remains functional on current macOS (Sonoma/Sequoia). Gated by `[sandbox.macos].acknowledge_apple_deprecation` and probed at startup; fails closed if Apple removes or restricts it. Process-group (`setpgid` / `killpg`) teardown used instead of PID namespaces. |
| **Windows — Job Objects + Env Scrubbing** | **`Unsupported`** | **`Unsupported`** | `KernelEnforced` | `BestEffortWrapper`\* | Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, plus `max_memory_mb` / `max_processes` limits) assigned to a `CREATE_SUSPENDED` child before `ResumeThread` guarantees kernel-enforced teardown of the entire descendant process tree, paired with optional `CreateRestrictedToken` privilege stripping (`[sandbox.windows].restricted_token`). **Explicitly does NOT provide kernel MAC filesystem isolation or network isolation** (child can still read user-accessible files like `~/.ssh` or `.env` and open sockets; emits warning when `warn_no_kernel_fs_isolation = true`). |

*\*Note on `env_scrubbing`:* Implemented uniformly across all platforms via `[sandbox].env_clear = true` (`Command::env_clear()` plus `--clearenv` in `bwrap`) followed by `[sandbox].env_allowlist` and defense-in-depth `[sandbox].env_denylist_globs`. On Linux and macOS, stripping parent environment variables before `exec` is paired with `KernelEnforced` filesystem isolation so the child cannot recover scrubbed secrets from host files either; on Windows, it is honestly classified as `BestEffortWrapper` because without kernel MAC filesystem isolation a spawned process can still read `.env` or `~/.ssh` directly from disk.

#### 3. Platform-Specific Implementation Details

- **Linux (`[sandbox.linux]`):**
  - Backend selection via `backend` (`"auto" | "bwrap" | "landlock" | "bwrap_and_landlock"`): `"auto"` prefers `bwrap` (when `bwrap_path` exists and an unprivileged userns probe succeeds) with native `landlock` (probing `landlock_abi_min`, default `1`) as fallback/layering; fails closed if `require_kernel_isolation = true` and neither backend is available.
  - `bwrap` mounts `[sandbox].read_only_paths` read-only, binds `[sandbox].writable_paths` read-write, masks `[sandbox].denied_paths` (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`) with empty `tmpfs` overlays, unshares network/PID/IPC (`unshare_net`, `unshare_pid`, `unshare_ipc`), and sets `--die-with-parent` (`die_with_parent = true`).
  - Native Landlock probes the highest supported ABI (v1–v5) and preserves **async-signal-safety** inside a multi-threaded Tokio process: all path file descriptors (`O_PATH | O_CLOEXEC`) and the complete Landlock ruleset FD (`landlock_create_ruleset` + `landlock_add_rule`, including TCP port rules on ABI $\ge 4$, marked `O_CLOEXEC`) are constructed in the parent process *before* `fork()`. Inside `pre_exec`, only strictly async-signal-safe raw syscalls execute—`prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` followed by `landlock_restrict_self(ruleset_fd, 0)` (with zero heap allocations or Rust mutex locks between `fork()` and `execve()`, and `O_CLOEXEC` auto-closing the ruleset FD on `execve`).
  - **Fail-Closed Network Flag Precedence:** Conflicting network settings between `[sandbox].allow_network` and platform overrides (e.g., `[sandbox].allow_network = false` paired with `[sandbox.linux].unshare_net = false`) are rejected fail-closed at config validation time (`agentwall-policy::validate_config`).
- **macOS (`[sandbox.macos]`):**
  - Configured with `backend = "seatbelt" | "none"`, `sandbox_exec_path = "/usr/bin/sandbox-exec"`, `acknowledge_apple_deprecation = true`, `deny_network_outbound = true`, and minimal `allow_mach_lookup` services.
  - Compiles a strict allowlist SBPL profile denying reads/writes outside `read_only_paths` and `writable_paths`, explicitly denying `denied_paths` (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/Library/Keychains`), and denying outbound network when `[sandbox].allow_network = false` (`[sandbox.macos].deny_network_outbound = false` conflicts with `[sandbox].allow_network = false` and is rejected fail-closed at config validation time).
  - Runs a lightweight startup self-probe against `sandbox_exec_path` so any future macOS deprecation/removal is detected immediately and reported fail-closed rather than silently executing unsandboxed.
- **Windows (`[sandbox.windows]`):**
  - Configured with `backend = "job_object" | "none"`, `kill_on_job_close = true`, `restricted_token = true`, and `warn_no_kernel_fs_isolation = true`.
  - Creates a Win32 Job Object (`CreateJobObjectW`), configures `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (plus `[sandbox].max_processes` and `[sandbox].max_memory_mb` limits), spawns the child with `CREATE_SUSPENDED`, calls `AssignProcessToJobObject`, and only then calls `ResumeThread`—eliminating the race where a fast child spawns detached grandchildren before job assignment.
  - Scrubs inherited environment variables via `Command::env_clear()` + `[sandbox].env_allowlist` (`SYSTEMROOT`, `COMSPEC`, `TEMP`, `TMP`, `PATH`, `USERPROFILE`, etc.) and `[sandbox].env_denylist_globs`.
  - Applies `CreateRestrictedToken` privilege stripping when `restricted_token = true` where compatible with developer toolchains, while **never** representing Job Objects or restricted tokens as kernel MAC filesystem isolation like Linux Landlock/`bwrap` or macOS Seatbelt. AppContainer evaluation is deferred to v2+ due to real-world developer toolchain ACL friction (`cargo`, `git`, `node`, `python`).

---

## Consequences

### Positive

- **Fast, Durable, Verifiable Forensics:** Bundled WAL SQLite on a dedicated writer thread delivers zero Tokio stalls, single-binary portability, concurrent read inspection, and cryptographic proof against silent log modification, deletion, insertion, or reordering.
- **Zero Secret Leakage Into Audit Storage:** Redaction-before-persistence guarantees `.db` and `.db-wal` files cannot become secondary credential exfiltration targets.
- **Zero Security Theater:** Machine-readable `CapabilitySet` reporting and honest platform documentation empower operators and CI pipelines to enforce real isolation requirements fail-closed.
- **Minimal `unsafe` Footprint:** Isolating OS FFI strictly inside `agentwall-sandbox` keeps 5 of 6 crates provably free of `unsafe` code.

### Negative & Tradeoffs

- **External Checkpoint Discipline Required Against Tail Truncation:** Operators defending against a local attacker with file-write access to the audit DB must store checkpoint files (or an HMAC key) outside the agent's write scope and pass `--checkpoint` to `agentwall audit verify`.
- **No Native Kernel Filesystem/Network Isolation on Windows in v1:** Windows developers running untrusted code who require `KernelEnforced` filesystem/network isolation must execute inside WSL2/Linux or a container/VM; `agentwall` documents and enforces this transparently rather than faking isolation.
- **macOS Seatbelt Deprecation Risk:** Relying on `/usr/bin/sandbox-exec` exposes macOS users to future Apple OS policy changes; mitigating this requires maintaining the `SandboxBackend` abstraction and startup self-probe.
- **Async Audit Shutdown Ordering:** Because writes flow through a dedicated thread, abrupt `SIGKILL` of `agentwall` itself can lose buffered in-flight events that had not yet been committed to WAL, whereas graceful termination (`SIGINT`/`SIGTERM`/EOF) drains the writer channel and updates `checkpoint_path` before exit.

---

## Verification Criteria

All criteria below are mandatory for `agentwall-core`, `agentwall-cli` (audit), and `agentwall-sandbox`:

1. **Deterministic Hash-Chain Golden Vectors & `proptest`:**
   - Cross-platform golden vector test locking exact `GENESIS_HASH`, RFC 8785-inspired canonical JSON bytes, `payload_hash`, and `entry_hash` across Linux, macOS, and Windows CI runners.
   - `proptest` suite verifying canonical JSON key-ordering invariance (independent of insertion order) and deterministic chain verification over arbitrary event sequences.
2. **Audit Tamper-Detection & Checkpoint Tests:**
   - Automated tests mutating a single byte in `payload_json`, deleting row `k < N`, swapping rows `k` and `k+1`, and inserting a synthetic row—confirming `agentwall audit verify` fails with the exact offending `seq` and failure category.
   - Tail-truncation test deleting the final row `N`: verify unanchored verification passes with an explicit unanchored-tail advisory, and `agentwall audit verify --checkpoint <file>` **fails deterministically**.
3. **Redaction-Before-Audit Raw-Disk Verification:**
   - End-to-end test injecting real-shaped AWS keys, GitHub tokens, JWTs, and Luhn-valid PANs into MCP/shell events, flushing SQLite, and scanning the raw binary bytes of both `.db` and `.db-wal` to assert zero occurrences of raw secret substrings and presence of `[REDACTED:<KIND>:<8-hex-sha256>]`.
4. **Non-Blocking Tokio Executor Test:**
   - Verify that simulated slow disk writes or lock contention on the SQLite writer thread do not stall Tokio timer/proxy tasks on the main runtime, and that graceful shutdown flushes 100% of queued events.
5. **Cross-Platform Sandbox Capability & Enforcement Tests:**
   - Unit tests verifying `CapabilitySet` accuracy and fail-closed refusal when policy requires `KernelEnforced` on a backend reporting `BestEffortWrapper` or `Unsupported`.
   - **Linux CI:** Integration tests for both `bwrap` and Landlock backends verifying blocked read of a canary file outside the workspace and blocked outbound network connect when `allow_network = false`.
   - **macOS CI:** Integration test verifying generated SBPL profile passes `sandbox-exec` validation and blocks canary file read + outbound connect.
   - **Windows CI:** Integration test verifying `CREATE_SUSPENDED` + Job Object `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` terminates both a spawned child and its spawned grandchild upon job handle drop, confirming scrubbed parent env vars are invisible to the child, and asserting `CapabilitySet` reports `filesystem_isolation == Unsupported` and `network_isolation == Unsupported`.
6. **Workspace `unsafe` Audit Gate:**
   - CI check asserting `#![forbid(unsafe_code)]` on `agentwall-core`, `agentwall-policy`, `agentwall-redact`, `agentwall-mcp`, and `agentwall-cli`, and verifying `#![deny(unsafe_op_in_unsafe_fn)]` plus `// SAFETY:` comments on every `unsafe` block in `agentwall-sandbox`.
