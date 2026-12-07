# Contributing to `agentwall`

Thank you for your interest in contributing to `agentwall`. This project is a security-critical local firewall for AI coding agents and MCP servers, so we hold every change to strict standards for memory safety, fail-closed semantics, linear-time execution, and zero-shortcut verification.

Before proposing large architectural changes, please review [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), and the Architecture Decision Records under `docs/adr/`.

---

## Toolchain & Language Requirements

- **Rust MSRV:** `1.85.0` (enforced by CI on `ubuntu-latest`)
- **Rust Edition:** `2024`
- **Cargo Resolver:** `3`
- **Line Endings:** Unix `LF` (`.gitattributes` enforces `eol=lf`)
- **Formatting:** `rustfmt.toml` (`edition = "2024"`, `newline_style = "Unix"`)

All contributions are dual-licensed under **Apache-2.0 OR MIT** ([LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)).

---

## Workspace Layout & `unsafe` Code Policy (`INV-12`)

`agentwall` is a 6-crate Cargo workspace plus a standalone `fuzz/` crate:

| Crate | Role | `unsafe` Policy |
| :--- | :--- | :--- |
| `crates/agentwall-core` | Domain types, canonical JSON, SHA-256 hash chain, normalizers | `#![forbid(unsafe_code)]` |
| `crates/agentwall-policy` | `agentwall.toml` v1 loader (`deny_unknown_fields`) & fail-closed engine | `#![forbid(unsafe_code)]` |
| `crates/agentwall-redact` | Zero-ReDoS secret/PII redactor & prompt-injection heuristics | `#![forbid(unsafe_code)]` |
| `crates/agentwall-mcp` | Stdio & Streamable HTTP/SSE JSON-RPC 2.0 proxy + tool pinning | `#![forbid(unsafe_code)]` |
| `crates/agentwall-sandbox` | Shell AST guard + OS sandbox backends (Linux/macOS/Windows) | `#[forbid(unsafe_code)]` on pure-Rust modules; `#![deny(unsafe_op_in_unsafe_fn)]` + mandatory `// SAFETY:` in `platform::*::ffi` only |
| `crates/agentwall-cli` | `agentwall` binary, `ratatui` TTY approval UI, SQLite WAL audit store | `#![forbid(unsafe_code)]` |
| `fuzz` | Standalone `libfuzzer-sys` crate (4 libFuzzer targets + smoke test) | `#![forbid(unsafe_code)]` |

### Strict Rules for `unsafe` in `agentwall-sandbox`

- **Never** relax `#![forbid(unsafe_code)]` in any of the other 5 workspace crates or in `fuzz/`.
- Inside `agentwall-sandbox`, pure-Rust modules (`backend`, `env`, `error`, `shell_guard`) enforce `#[forbid(unsafe_code)]`.
- Any `unsafe` block inside `crates/agentwall-sandbox/src/platform::*::ffi` **must**:
  1. Be strictly required for an OS syscall / Win32 / POSIX FFI boundary.
  2. Compile under `#![deny(unsafe_op_in_unsafe_fn)]`.
  3. Carry an immediately preceding `// SAFETY:` comment proving all preconditions, pointer/handle lifetimes, alignment, and error-path cleanup invariants.

---

## Core Security & Engineering Standards

Every pull request must preserve `INV-01`–`INV-12` ([THREAT_MODEL.md §6](THREAT_MODEL.md#6-security-invariants-inv-01--inv-12)):

1. **Fail-Closed by Default (`INV-01`, `INV-02`):** New config fields must live in `#[serde(deny_unknown_fields)]` structs; unknown errors or missing TTYs must fail closed to `DENY`; `DENY > ASK > REDACT > ALLOW` precedence must never weaken.
2. **Zero-ReDoS (`INV-03`):** Never introduce backtracking regex crates (e.g. `fancy-regex`, PCRE). Use Rust's finite-automata `regex`, `globset`, and `aho-corasick` with bounded scan and compile limits.
3. **Zero Raw Secrets in Tests or Logs (`INV-08`):** Never commit real API keys, tokens, or private keys. Construct synthetic test fixtures clearly marked as synthetic (or concatenated at runtime) so secret scanners and contributors never mistake them for live credentials.
4. **Honest Platform Capabilities (`INV-11`):** Never disguise best-effort wrappers as `KernelEnforced` isolation. Any OS backend change must accurately update its `CapabilitySet` and capability tests.
5. **Clippy Pedantic Clean:** Workspace lints enable `clippy::all`, `clippy::pedantic`, `dbg_macro`, `todo`, and `unimplemented` — CI runs with `-D warnings`.

---

## Commit Message Convention

We use atomic [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<scope>): <concise imperative summary>
```

Common types: `feat`, `fix`, `refactor`, `perf`, `test`, `bench`, `docs`, `ci`, `chore`.
Common scopes: `core`, `policy`, `redact`, `mcp`, `sandbox`, `cli`, `audit`, `tui`, `fuzz`, `workspace`, `release`, `oss`.

Keep commits focused and atomic so each commit builds and passes tests cleanly.

---

## Local Verification Commands (Zero Shortcuts)

Run the full verification suite matching [`.github/workflows/ci.yml`](.github/workflows/ci.yml) before opening a pull request.

### POSIX (`bash` / `zsh` on Linux & macOS)

```bash
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo test --workspace --doc
cargo run -p agentwall-cli -- policy check examples/agentwall.toml
cargo bench --workspace --no-run
cargo check --manifest-path fuzz/Cargo.toml
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
cargo test --lib --manifest-path fuzz/Cargo.toml
```

### Windows PowerShell (5.1 & 7+)

```powershell
cargo fmt --all -- --check; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo fmt --manifest-path fuzz/Cargo.toml -- --check; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo clippy --workspace --all-targets --all-features -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test --workspace --all-targets; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test --workspace --doc; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo run -p agentwall-cli -- policy check examples/agentwall.toml; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo bench --workspace --no-run; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo check --manifest-path fuzz/Cargo.toml; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test --lib --manifest-path fuzz/Cargo.toml; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

### Running Benchmarks & Fuzzers

- **Criterion benchmarks:**
  ```bash
  cargo bench --workspace
  ```
- **Nightly `cargo-fuzz` (Linux/macOS):**
  ```bash
  cargo +nightly fuzz run --fuzz-dir fuzz fuzz_policy_toml
  cargo +nightly fuzz run --fuzz-dir fuzz fuzz_redact_and_injection
  cargo +nightly fuzz run --fuzz-dir fuzz fuzz_mcp_framing_and_inspector
  cargo +nightly fuzz run --fuzz-dir fuzz fuzz_shell_guard
  ```

---

## Pull Request Checklist

- [ ] Code compiles cleanly on MSRV `1.85.0` (Edition `2024`).
- [ ] All CI verification commands above pass with zero warnings.
- [ ] New behavior includes unit/integration tests (and `proptest` / golden fixtures where invariants apply).
- [ ] Any `unsafe` changes in `agentwall-sandbox` include explicit `// SAFETY:` proofs.
- [ ] Documentation (`README.md`, `examples/agentwall.toml`, ADRs, or `THREAT_MODEL.md`) updated if contracts or CLI flags changed.
- [ ] Commits follow Conventional Commits and contain no real secrets or unrelated files.
