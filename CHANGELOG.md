# Changelog

All notable changes to `agentwall` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [0.1.0] - 2026-12-07

Initial open-source release of `agentwall` — a local-first, zero-cloud Rust security firewall, declarative policy engine, zero-ReDoS redactor, OS sandbox wrapper, and tamper-evident audit store for AI coding agents and Model Context Protocol (MCP) servers (Rust Edition 2024, MSRV 1.85.0).

### Added

#### Architecture & Specification
- Authoritative architecture specification ([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)), threat model with invariants `INV-01..INV-12` ([`THREAT_MODEL.md`](THREAT_MODEL.md)), canonical `version = 1` reference policy ([`examples/agentwall.toml`](examples/agentwall.toml)), and Architecture Decision Records (`ADR-0001`–`ADR-0003`).

#### 6-Crate Cargo Workspace (`#![forbid(unsafe_code)]` on 5/6 crates)
- **`agentwall-core`**: Shared domain model (`Decision`, `Action`, `Target`, `PolicyEvaluation`, `AuditEvent`, `HashChainRecord`, `AuditSink`, `ApprovalHandler`), deterministic RFC 8785-inspired canonical JSON serializer (`serde_json` `float_roundtrip`), domain-separated SHA-256 hash-chain primitives (`agentwall:audit:v1\0`), and lexical path/command normalizers.
- **`agentwall-policy`**: Strict `agentwall.toml` (`version = 1`) loader with `#[serde(deny_unknown_fields)]`, semantic validator, linear-time matcher compiler (`regex`, `globset`), and pure order-independent Deny-overrides policy engine (`DENY > ASK > REDACT > ALLOW` with additive `REDACT` composition).
- **`agentwall-redact`**: Zero-ReDoS secret and PII scanner/redactor combining `aho-corasick` prefiltering, Thompson NFA / lazy DFA `regex`, Luhn credit-card validation, context-aware Shannon entropy, and 14 built-in detectors + custom rules emitting idempotent `[REDACTED:<KIND>:<8-hex-sha256>]` tokens (optional salted correlation digest via `hash_salt_env`). Includes bounded chunked NFKC Unicode normalization, invisible/bidi stripping, and deterministic tool-poisoning / indirect prompt-injection heuristic analyzer.
- **`agentwall-mcp`**: Transport-agnostic `McpInspector` pipeline, transparent Stdio NDJSON proxy (`agentwall mcp -- <cmd>`), and Streamable HTTP / legacy SSE reverse proxy (`agentwall mcp --http`) with loopback `Origin`/`Host` validation, byte-exact passthrough on unmodified `ALLOW` frames, streaming `max_frame_bytes` / `max_json_depth` caps, bounded in-flight JSON-RPC `id` correlation, and canonical SHA-256 `tools/list` schema pinning against mid-session and cross-run rug-pulls.
- **`agentwall-sandbox`**: Structured `ShellGuard` AST/tokenizer command inspector (detecting pipes, chains, subshells, redirections, `sh -c`/`eval`/`powershell -EncodedCommand` smuggling, and lexical path traversal), environment scrubbing (`env_clear` + allowlist + secret denylist globs), and cross-platform `SandboxBackend` implementations with honest `CapabilitySet` reporting:
  - Linux: Bubblewrap (`bwrap`) namespaces + Landlock LSM (`KernelEnforced`).
  - macOS: Seatbelt (`/usr/bin/sandbox-exec`) SBPL profiles (`KernelEnforced`, with explicit Apple deprecation disclosure and self-probe).
  - Windows: Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `process_containment = KernelEnforced`) + `CreateRestrictedToken` + env scrubbing (`env_scrubbing = BestEffortWrapper`), honestly reporting `filesystem_isolation = Unsupported` and `network_isolation = Unsupported`.
- **`agentwall-cli`**: Single `agentwall` binary wiring all subcommands:
  - `agentwall init` one-line presets for `default`, `claude-code`, `cursor`, `codex`, and `windsurf`.
  - `agentwall policy check` strict validation & compilation (`--json`).
  - `agentwall mcp` transparent Stdio and Streamable HTTP/SSE proxy.
  - `agentwall run` `ShellGuard` + OS sandbox runner (`--capabilities`).
  - `agentwall redact` offline dry-run secret redaction and `--check-injection` / `--sanitize` / `--fail-on-findings`.
  - `agentwall audit verify|export|stats` backed by a bundled `rusqlite` SQLite WAL store on a dedicated writer thread with mandatory redaction-before-write (`INV-08`), SHA-256 hash chaining (`INV-09`), optional HMAC-SHA256 external checkpoint anchors, and JSON/HTML reporting.
  - Interactive `ratatui` approval TUI bound directly to `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows) with ANSI/OSC/C0/C1/BiDi escape sanitization (`INV-10`), countdown fail-closed timeout, and high-risk confirmation guard.

#### Verification, Benchmarks, Fuzzing & Release Infrastructure
- **277 automated tests** across all 6 crates (`cargo test --workspace --all-targets` + doctests), including golden policy/redactor fixtures, 13 `proptest` invariant tests across 3 suites, an adversarial ReDoS linear-scaling regression suite, SQLite raw-disk secret-free & tamper-detection E2E tests, TUI escape-sanitizer & `TestBackend` render tests, and cross-platform OS sandbox tests.
- **Criterion hot-path benchmarks** (`agentwall-policy`, `agentwall-redact`, `agentwall-mcp`) verifying `70.086 µs` (`0.070 ms`) end-to-end 4 KiB `ALLOW` roundtrip under 100+ compiled rules and all 14 detectors (>14× under the `< 1 ms` budget) and linear $O(n)$ redaction throughput at `~330 MiB/s`.
- **4 standalone `cargo-fuzz` / `libfuzzer-sys` targets** (`fuzz_policy_toml`, `fuzz_redact_and_injection`, `fuzz_mcp_framing_and_inspector`, `fuzz_shell_guard`) plus CI-runnable adversarial smoke test.
- Cross-platform GitHub Actions CI (`.github/workflows/ci.yml`), tag-triggered release workflow (`.github/workflows/release.yml`), and `cargo-dist` (`dist-workspace.toml`) configuration.
