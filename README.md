<p align="center">
  <img src="assets/social-preview.png" alt="agentwall social preview" width="100%">
</p>

# agentwall

**Local-first, zero-cloud Rust security firewall, declarative policy engine, zero-ReDoS redactor, OS sandbox wrapper, and tamper-evident audit trail for AI coding agents & MCP servers.**

[![CI](https://github.com/Pastalikek65/agentwall/actions/workflows/ci.yml/badge.svg)](https://github.com/Pastalikek65/agentwall/actions/workflows/ci.yml)
[![License: MIT / Apache-2.0](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue?style=flat-square)](LICENSE-MIT)
[![MSRV: 1.85.0](https://img.shields.io/badge/MSRV-1.85.0-orange?style=flat-square)](Cargo.toml)
[![Rust Edition: 2024](https://img.shields.io/badge/Rust%20Edition-2024-dea584?style=flat-square)](Cargo.toml)

---

![agentwall TUI approval & audit demo](assets/demo.gif)

---

## Why `agentwall`?

AI coding agents (Claude Code, Cursor, Codex CLI, Windsurf, and custom MCP hosts) execute shell commands and third-party Model Context Protocol (MCP) tools with the full ambient authority of your developer workstation. A single prompt-injected GitHub issue, a rug-pulled MCP tool description, or an unguarded `curl | sh` can exfiltrate `~/.ssh`, `~/.aws`, `.env`, or production database credentials—or wipe local state—in milliseconds.

`agentwall` interposes a **single, local-first Rust binary** between your AI agent and its external MCP servers and shell commands—with **zero cloud accounts**, **zero telemetry**, **0.070 ms** hot-path overhead, and **honest, verifiable security boundaries**.

---

## Four Core Pillars

1. **Transparent Stdio & Streamable HTTP/SSE MCP Firewall (`agentwall-mcp`)**
   - Intercepts `tools/call`, `resources/read`, `prompts/get`, and `tools/list` over both newline-delimited Stdio (`agentwall mcp -- <cmd>`) and Streamable HTTP / legacy SSE (`agentwall mcp --http`) through one transport-agnostic `McpInspector`.
   - Forwards unmodified `ALLOW` frames **byte-for-byte** without JSON re-serialization (`INV-05`), enforces fail-closed **Deny-overrides** policy (`DENY > ASK > REDACT > ALLOW`, `INV-02`), drops unsolicited/spoofed JSON-RPC responses (`INV-06`), validates loopback HTTP `Origin`/`Host` headers against DNS rebinding, and pins canonical `tools/list` SHA-256 digests (`tool-pins.json`) to block mid-session and cross-run schema rug-pulls (`INV-07`).

2. **Zero-ReDoS Bidirectional Redactor & Prompt-Injection Guard (`agentwall-redact`)**
   - Built exclusively on finite-automata linear-time matching (`aho-corasick` prefilter + Thompson NFA / lazy DFA `regex` + Luhn PAN checksum + context-aware Shannon entropy) across **14 built-in secret/PII detectors** plus custom rules (`INV-03`).
   - Replaces matched spans with deterministic, idempotent correlation tokens `[REDACTED:<KIND>:<8-hex-sha256>]` (`INV-04`, with optional local salting via `hash_salt_env`). Oversized segments fail closed (`InputTooLarge` → `DENY`) instead of silently forwarding unscanned bytes.
   - Pairs with bounded chunked NFKC normalization, invisible/BiDi Unicode stripping, and deterministic tool-poisoning / indirect prompt-injection heuristics *(documented honestly as defense-in-depth—not a 100% NLP oracle)*.

3. **Cross-Platform `agentwall run` Shell Guard & Honest OS Sandbox (`agentwall-sandbox`)**
   - Tokenizes commands via `ShellGuard` AST analysis to inspect pipelines, chains, subshells, redirections, `sh -c`/`eval`/`powershell -EncodedCommand` smuggling, and lexical path traversal before `exec`.
   - Scrubs inherited environment variables (`env_clear = true` + explicit allowlist + secret denylist globs) and runs commands inside the host OS sandbox (`bwrap`/Landlock on Linux, Seatbelt on macOS, Win32 Job Objects on Windows) while reporting machine-readable `CapabilitySet` guarantees truthfully (`INV-11`).

4. **Tamper-Evident SHA-256 SQLite Audit Trail & Controlling-TTY `ratatui` TUI (`agentwall-cli`)**
   - Every event passes through `agentwall-redact` **before** canonical JSON hashing and SQLite WAL persistence (`INV-08`) on a dedicated writer thread—`audit.db` never stores raw detected secrets.
   - Chains records via `SHA256("agentwall:audit:v1\0" || seq_be_u64 || prev_hash || payload_hash)` (`INV-09`) with external HMAC-SHA256 checkpoint verification (`agentwall audit verify --checkpoint <path>`) against tail truncation, plus JSON and escaped HTML reporting.
   - Interactive `ASK` approvals open a `ratatui` modal directly on `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows)—never touching MCP `stdin`/`stdout`—with mandatory ANSI CSI/OSC-52/OSC-8/DCS/C0/C1/BiDi escape sanitization, high-risk double confirmation, and fail-closed timeout (`INV-10`).

---

## 30-Second Quickstart

### Install Prebuilt Binaries ([GitHub Releases](https://github.com/Pastalikek65/agentwall/releases/tag/v0.1.0))

Prebuilt archives for Linux (`x86_64`, `aarch64`), macOS (`aarch64` Apple Silicon, `x86_64` Intel), and Windows (`x86_64`) are published on [GitHub Releases](https://github.com/Pastalikek65/agentwall/releases) alongside SHA-256 `checksums.txt`:

| Platform | Release Archive |
| :--- | :--- |
| **Linux (`x86_64`)** | [`agentwall-v0.1.0-x86_64-unknown-linux-gnu.tar.gz`](https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/agentwall-v0.1.0-x86_64-unknown-linux-gnu.tar.gz) |
| **Linux (`aarch64` / ARM64)** | [`agentwall-v0.1.0-aarch64-unknown-linux-gnu.tar.gz`](https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/agentwall-v0.1.0-aarch64-unknown-linux-gnu.tar.gz) |
| **macOS (Apple Silicon / `aarch64`)** | [`agentwall-v0.1.0-aarch64-apple-darwin.tar.gz`](https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/agentwall-v0.1.0-aarch64-apple-darwin.tar.gz) |
| **macOS (Intel / `x86_64`)** | [`agentwall-v0.1.0-x86_64-apple-darwin.tar.gz`](https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/agentwall-v0.1.0-x86_64-apple-darwin.tar.gz) |
| **Windows (`x86_64`)** | [`agentwall-v0.1.0-x86_64-pc-windows-msvc.zip`](https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/agentwall-v0.1.0-x86_64-pc-windows-msvc.zip) |
| **SHA-256 Checksums** | [`checksums.txt`](https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/checksums.txt) |

#### Linux & macOS (Download + Verify SHA-256)

```bash
# Linux x86_64 (swap target triple for aarch64-unknown-linux-gnu, aarch64-apple-darwin, or x86_64-apple-darwin)
curl -fsSLO https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/agentwall-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
curl -fsSLO https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/checksums.txt

# Verify SHA-256 checksum (on macOS use: shasum -a 256 -c --ignore-missing checksums.txt)
sha256sum -c --ignore-missing checksums.txt

tar -xzf agentwall-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
install -m 0755 agentwall-v0.1.0-x86_64-unknown-linux-gnu/agentwall ~/.local/bin/agentwall
```

#### Windows PowerShell (Download + Verify SHA-256)

```powershell
Invoke-WebRequest -Uri "https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/agentwall-v0.1.0-x86_64-pc-windows-msvc.zip" -OutFile "agentwall-v0.1.0-x86_64-pc-windows-msvc.zip"
Invoke-WebRequest -Uri "https://github.com/Pastalikek65/agentwall/releases/download/v0.1.0/checksums.txt" -OutFile "checksums.txt"
Get-FileHash .\agentwall-v0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Select-String -Path .\checksums.txt -Pattern "x86_64-pc-windows-msvc.zip"
Expand-Archive -Path .\agentwall-v0.1.0-x86_64-pc-windows-msvc.zip -DestinationPath .\agentwall-release -Force
```

#### Install from Source (`cargo`, Rust 1.85.0+, Edition 2024)

```bash
# Install directly from GitHub
cargo install --git https://github.com/Pastalikek65/agentwall agentwall-cli

# Or build from a local clone
git clone https://github.com/Pastalikek65/agentwall.git
cd agentwall
cargo install --path crates/agentwall-cli
```

### 1. Generate a Tailored Policy & Validate It

```bash
# Presets: default | claude-code | cursor | codex | windsurf
agentwall init --preset claude-code

# Strictly parse, validate (deny_unknown_fields), and compile all rules
agentwall policy check agentwall.toml
```

### 2. Wrap Any Stdio or HTTP/SSE MCP Server

```bash
# Stdio MCP proxy (drop-in replacement in .mcp.json / .cursor/mcp.json / ~/.codex/config.toml)
agentwall mcp --config agentwall.toml -- npx -y @modelcontextprotocol/server-filesystem .

# Streamable HTTP / legacy SSE reverse proxy (loopback + Origin/Host hardening)
agentwall mcp --config agentwall.toml --http 127.0.0.1:8787 --upstream http://127.0.0.1:9000/mcp
```

### 3. Guard & Sandbox Local Shell Commands

```bash
# Inspect your host OS sandbox guarantees honestly
agentwall run --capabilities

# Safe read-only commands execute inside the configured OS sandbox
agentwall run --config agentwall.toml -- git status

# Destructive commands or credential path reads fail closed immediately
agentwall run --config agentwall.toml -- rm -rf /
```

### 4. Offline Redaction Dry-Run & Cryptographic Audit Verification

```bash
# Dry-run secret redaction + indirect prompt-injection heuristics
agentwall redact --config agentwall.toml --check-injection --fail-on-findings --input payload.txt

# Verify the SHA-256 hash chain and external checkpoint (detects edits, deletions & tail truncation)
agentwall audit verify --config agentwall.toml --checkpoint ~/.local/share/agentwall/audit.checkpoint.json

# Inspect summary counts or export a self-contained HTML/JSON forensic report
agentwall audit stats --config agentwall.toml
agentwall audit export --config agentwall.toml --format html --output audit-report.html
```

---

## Verified Performance (Criterion Benchmarks)

Measured with Criterion `v0.5.1` (`--warm-up-time 1 --measurement-time 2`, Windows `x86_64` release build) under a **100+ rule compiled policy**, **all 14 secret detectors**, **injection guard**, and **in-memory tool pin store**:

| Crate & Benchmark | Point Estimate | 95% Confidence Interval | Throughput | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **`agentwall-mcp`** `tools_call_4kib_allow_passthrough_roundtrip` | **`70.09 µs` (`0.070 ms`)** | `[69.587 µs, 70.600 µs]` | `55.74 MiB/s` | **>14× under `< 1 ms` proxy overhead budget** (`70.086 µs` exact) |
| **`agentwall-mcp`** `tools_call_4kib_deny_synthesized_error` | **`34.82 µs`** | `[34.535 µs, 35.087 µs]` | `112.20 MiB/s` | Synthesized JSON-RPC error without upstream call (`34.815 µs` exact) |
| **`agentwall-mcp`** `tools_call_4kib_redact_roundtrip` | **`91.51 µs`** | `[90.612 µs, 92.645 µs]` | `42.69 MiB/s` | Bidirectional secret redaction + re-serialization (`91.510 µs` exact) |
| **`agentwall-mcp`** `tools_list_10_tools_sha256_pin_verify_roundtrip` | **`131.63 µs`** | `[130.98 µs, 132.34 µs]` | `29.68 MiB/s` | Canonical JSON + SHA-256 rug-pull check for 10 tools |
| **`agentwall-redact`** `redact_4kib_clean_code` | **`11.95 µs`** | `[11.875 µs, 12.029 µs]` | `326.80 MiB/s` | All 14 detectors (`11.953 µs` exact) |
| **`agentwall-redact`** `redact_4kib_mixed_secrets` | **`25.44 µs`** | `[25.240 µs, 25.631 µs]` | `153.53 MiB/s` | Multi-secret redaction + SHA-256 tokens (`25.442 µs` exact) |
| **`agentwall-redact`** `redact_64kib_clean_code` | **`188.49 µs`** | `[187.00 µs, 189.98 µs]` | `331.58 MiB/s` | **Linear `O(n)` zero-ReDoS scaling** (`16×` input at `~330 MiB/s`) |
| **`agentwall-redact`** `injection_4kib_clean_tool_output` | **`12.19 µs`** | `[12.099 µs, 12.288 µs]` | `320.43 MiB/s` | NFKC + heuristic scan (`12.191 µs` exact) |
| **`agentwall-redact`** `injection_4kib_poisoned_tool_output` | **`23.26 µs`** | `[23.076 µs, 23.434 µs]` | `167.95 MiB/s` | Poisoned tool output flagged (`23.259 µs` exact) |
| **`agentwall-policy`** `mcp_resource_traversal_deny/100_rules` | **`1.06 µs`** | `[1.0542 µs, 1.0758 µs]` | — | 100+ compiled rules (`1.0646 µs` exact) |
| **`agentwall-policy`** `shell_command_deny/100_rules` | **`2.87 µs`** | `[2.8125 µs, 2.9243 µs]` | — | 100+ compiled rules (`2.8654 µs` exact) |
| **`agentwall-policy`** `shell_command_allow/100_rules` | **`3.17 µs`** | `[3.1429 µs, 3.1910 µs]` | — | 100+ compiled rules (`3.1664 µs` exact) |
| **`agentwall-policy`** `mcp_tools_call_allow/100_rules` | **`3.88 µs`** | `[3.8503 µs, 3.9198 µs]` | — | 100+ compiled rules (`3.8822 µs` exact) |
| **`agentwall-policy`** `mcp_tools_call_deny_sql/100_rules` | **`4.06 µs`** | `[4.0009 µs, 4.1382 µs]` | — | 100+ compiled rules (`4.0631 µs` exact) |

Reproduce locally on your machine:

```bash
cargo bench --workspace
```

---

## Honest Cross-Platform Support Matrix

`agentwall` never disguises best-effort wrappers as kernel isolation (`INV-11`). Every OS backend exposes a machine-readable `CapabilitySet` (inspectable via `agentwall run --capabilities`) classifying each dimension as `KernelEnforced`, `BestEffortWrapper`, or `Unsupported` (matching [`docs/ARCHITECTURE.md` §5](docs/ARCHITECTURE.md#5-honest-cross-platform-support-matrix)):

| Security Capability | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- |
| **MCP Proxy (Stdio + Streamable HTTP/SSE)** | **Full Support** | **Full Support** | **Full Support** |
| **Policy Engine, Zero-ReDoS Redactor, Audit Store** | **Full Support** | **Full Support** | **Full Support** |
| **Interactive TTY Approval (`ratatui`)** | **Full Support** (`/dev/tty`, ANSI-sanitized; headless → fail-closed) | **Full Support** (`/dev/tty`, ANSI-sanitized; headless → fail-closed) | **Full Support** (`CONIN$`/`CONOUT$`, ANSI-sanitized; headless → fail-closed) |
| **Filesystem Isolation** | **`KernelEnforced`** — `bwrap` mount namespaces (`--ro-bind`/`--bind`/`--tmpfs`) + Landlock LSM (`ABI v1+`) | **`KernelEnforced`** *(Apple deprecation caveat)* — Generated Seatbelt SBPL via `/usr/bin/sandbox-exec` (XNU MACF). *Apple formally deprecated the `sandbox-exec` CLI; gated by `acknowledge_apple_deprecation` with fail-closed startup self-probing.* | **`Unsupported`** — *Explicit disclosure: Windows backend does **NOT** provide kernel MAC filesystem isolation comparable to Linux Landlock/`bwrap`. Rely on Shell AST Guard + MCP firewall, run in WSL2/Linux, or set `require_kernel_isolation = true` to fail closed.* |
| **Network Isolation** | **`KernelEnforced`** — `bwrap --unshare-net` (Landlock-only ABI v4+ restricts TCP only) | **`KernelEnforced`** *(Apple deprecation caveat)* — Seatbelt `(deny network*)` via XNU MACF | **`Unsupported`** — No kernel network namespace isolation in the native Windows backend |
| **Process-Tree Containment** | **`KernelEnforced`** — PID namespace (`bwrap --unshare-pid --die-with-parent`) / `PR_SET_PDEATHSIG` | **`BestEffortWrapper`** — POSIX process group (`setpgid` / `killpg`) teardown on exit/timeout | **`KernelEnforced`** — Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, active-process & memory limits) |
| **Environment Scrubbing** | **`KernelEnforced`** *(process-spawn boundary)* — `env_clear()` + allowlist + secret denylist globs | **`KernelEnforced`** *(process-spawn boundary)* — `env_clear()` + allowlist + secret denylist globs | **`BestEffortWrapper`** *(process-spawn boundary)* — `env_clear()` + allowlist + `CreateRestrictedToken` *(without kernel MAC FS isolation, a child can still read credential files on disk)* |

Setting `[sandbox] require_kernel_isolation = true` in `agentwall.toml` fails closed and refuses to execute `agentwall run` on any host where `filesystem_isolation != KernelEnforced`.

---

## How `agentwall` Compares

`agentwall` is designed to be **complementary** to containers and host defenses—not a silver bullet. Here is an honest side-by-side view of what each layer covers and where another tool is the better fit:

| Capability | `agentwall` | Docker / Devcontainers | Built-in Agent Prompts *(Claude Code / Cursor)* | OS-Only Sandboxes *(`bwrap` / `sandbox-exec`)* | Standalone Secret Scanners *(Gitleaks / TruffleHog)* |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **MCP JSON-RPC Inspection & Rug-Pull Pinning (`tools/list` SHA-256)** | **Yes** (Stdio + HTTP/SSE, `0.070 ms`, fail-closed) | No (opaque process/network layer) | Partial (per-tool allowlists; no cross-run schema pinning) | No | No |
| **Inline Bidirectional Secret Redaction** | **Yes** (14 linear-time detectors, zero-ReDoS, both directions) | No | No | No | Offline / git-hook / CI scanning only |
| **Cross-Agent Declarative Policy (`agentwall.toml`)** | **Yes** (single strict policy across Claude Code, Cursor, Codex, Windsurf) | Containerfile / compose only | Per-client silos (config differs per agent) | Low-level mount / SBPL flags | Secret rules only |
| **ANSI-Sanitized Controlling-TTY Approvals** | **Yes** (`/dev/tty` or `CONIN$`/`CONOUT$`, strips CSI/OSC-52/BiDi) | No | Agent-native UI (varies by client) | No | No |
| **Tamper-Evident Audit Trail (Hash Chain + HMAC Checkpoint)** | **Yes** (pre-redacted SQLite WAL + offline `audit verify`) | Container stdout logs only | Basic session transcripts | No | Scan reports only |
| **Kernel Filesystem & Network Isolation** | **Linux & macOS** (`bwrap`/Landlock, Seatbelt); **Windows native FS/Net `Unsupported`** | **Strongest** — full Linux container/VM isolation **including on Windows via WSL2/Hyper-V** | Varies (mostly user-space approvals; partial OS sandbox in some clients) | **Strong** on host OS (requires manual flags/profiles per command) | No |
| **Startup Latency & Runtime Dependencies** | **Single static binary, sub-ms** (zero daemon) | Container daemon + image build / cold start | Built into agent | Native OS binary, millisecond startup | Single binary (offline batch) |

> **Recommendation:** If you need hard kernel filesystem and network isolation on **Windows** (or multi-tenant untrusted code execution), run your agent inside **Docker / a Devcontainer / WSL2**—and layer `agentwall` inside or in front of MCP servers for protocol policy, `tools/list` rug-pull pinning, inline bidirectional secret redaction, and cryptographic audit logging.

---

## Architecture & Workspace Crates

`agentwall` is a **6-crate Cargo workspace** (strict DAG) producing one static binary. Five of six crates enforce `#![forbid(unsafe_code)]`; `unsafe` exists solely inside isolated OS FFI adapter submodules of `agentwall-sandbox` under `#![deny(unsafe_op_in_unsafe_fn)]` and mandatory `// SAFETY:` proofs (`INV-12`).

```mermaid
flowchart TD
    cli["agentwall-cli (Binary, CLI, ratatui TUI, SQLite Audit Store)"]
    mcp["agentwall-mcp (Stdio & Streamable HTTP/SSE JSON-RPC 2.0 Proxy)"]
    sandbox["agentwall-sandbox (Shell AST Guard & OS Sandbox Backends)"]
    policy["agentwall-policy (TOML v1 Loader, Compiler & Fail-Closed Engine)"]
    redact["agentwall-redact (Zero-ReDoS Scanner, Redactor & Injection Guard)"]
    core["agentwall-core (Domain Types, Canonical JSON, Hash Chain, Normalizers)"]

    cli --> mcp
    cli --> sandbox
    cli --> policy
    cli --> redact
    cli --> core

    mcp --> policy
    mcp --> redact
    mcp --> core

    sandbox --> policy
    sandbox --> core

    policy --> core
    redact --> core
```

| Crate | Core Responsibilities | `unsafe` Policy |
| :--- | :--- | :--- |
| **`agentwall-core`** | Shared domain model (`Decision`, `PolicyEvaluation`, `AuditEvent`), deterministic canonical JSON (`float_roundtrip`), SHA-256 hash-chain primitives, path/command normalizers | `#![forbid(unsafe_code)]` |
| **`agentwall-policy`** | `agentwall.toml` (`version = 1`) loader with `#[serde(deny_unknown_fields)]`, semantic validator, linear-time matcher compiler, pure Deny-overrides evaluator | `#![forbid(unsafe_code)]` |
| **`agentwall-redact`** | Zero-ReDoS 14-detector secret/PII scanner (`aho-corasick` + `regex` + Luhn + context-aware Shannon entropy), idempotent redaction tokens, Unicode normalizer & injection heuristics | `#![forbid(unsafe_code)]` |
| **`agentwall-mcp`** | Transport-agnostic `McpInspector`, Stdio NDJSON & Streamable HTTP/SSE proxies, byte-exact passthrough, bounded framing, ID correlation, `tools/list` SHA-256 pinning | `#![forbid(unsafe_code)]` |
| **`agentwall-sandbox`** | `ShellGuard` AST tokenizer & smuggling detector, env scrubbing, cross-platform `SandboxBackend` (`bwrap`/Landlock, Seatbelt, Windows Job Objects) + `CapabilitySet` | `#[forbid(unsafe_code)]` on pure-Rust modules; `#![deny(unsafe_op_in_unsafe_fn)]` + `// SAFETY:` in `platform::*::ffi` only (33 audited FFI blocks) |
| **`agentwall-cli`** | `agentwall` binary (`init`, `policy check`, `mcp`, `run`, `redact`, `audit verify\|export\|stats`), controlling-TTY `ratatui` approval TUI, bundled SQLite WAL audit store | `#![forbid(unsafe_code)]` |

---

## Security Verification & Invariants (`INV-01` – `INV-12`)

Every release enforces 12 machine-verified security invariants defined in [`THREAT_MODEL.md` §6](THREAT_MODEL.md#6-security-invariants-inv-01--inv-12):

- **277 Automated Tests (`cargo test --workspace --all-targets` + `--doc`):** Unit, golden fixture, Stdio & HTTP/SSE E2E, SQLite tamper/raw-disk secret-free E2E, `ratatui` `TestBackend` & escape-sanitizer, CLI smoke, and OS sandbox tests — all passing with zero warnings under `clippy::pedantic -D warnings`.
- **Property-Based Invariant Testing (`proptest`):** 3 dedicated `proptest` suites (13 property tests across `agentwall-core`, `agentwall-policy`, and `agentwall-redact`) verifying hash-chain tamper sensitivity, canonical JSON key-order invariance, policy determinism & deny-monotonicity, arbitrary TOML/UTF-8 panic-freedom, redaction idempotency (`redact(redact(x)) == redact(x)`), zero plaintext secret leaks, and Luhn/entropy bounds.
- **Adversarial ReDoS Regression Suite:** Verifies linear-time bounded execution against pathological backtracking inputs across all detectors and injection heuristics (`INV-03`).
- **4 Standalone `cargo-fuzz` Targets (`fuzz/`):** [`fuzz_policy_toml`](fuzz/fuzz_targets/fuzz_policy_toml.rs), [`fuzz_redact_and_injection`](fuzz/fuzz_targets/fuzz_redact_and_injection.rs), [`fuzz_mcp_framing_and_inspector`](fuzz/fuzz_targets/fuzz_mcp_framing_and_inspector.rs), and [`fuzz_shell_guard`](fuzz/fuzz_targets/fuzz_shell_guard.rs), verified in CI alongside an adversarial smoke test.

---

## Documentation

- **[Threat Model & Invariants (`INV-01`–`INV-12`)](THREAT_MODEL.md)** — Trust boundaries, adversary profiles, concrete attack/mitigation matrix, and explicit non-goals
- **[System Architecture](docs/ARCHITECTURE.md)** — Crate dependency DAG, decision lattice, data-flow pipelines, and cross-platform capability contract
- **[Reference Policy (`examples/agentwall.toml`)](examples/agentwall.toml)** — Fully commented canonical `version = 1` policy schema
- **Architecture Decision Records:**
  - [ADR-0001: Linear-Time Redaction & Zero-ReDoS](docs/adr/0001-linear-time-redaction-and-zero-redos.md)
  - [ADR-0002: Transparent MCP Framing & Controlling-TTY Approval](docs/adr/0002-transparent-mcp-framing-and-tty-approval.md)
  - [ADR-0003: Tamper-Evident Hash-Chain Audit & OS Sandbox Boundaries](docs/adr/0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md)
- **[Security Policy](SECURITY.md)** — Private vulnerability reporting, SLA, scope, and explicit non-goals
- **[Contributing Guide](CONTRIBUTING.md)** — MSRV, `unsafe` policy, Conventional Commits, and zero-shortcut local verification
- **[Changelog](CHANGELOG.md)** — Release history (`v0.1.0`)

---

## License

Dual-licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option.
