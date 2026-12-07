# `agentwall` Launch Kit

> **Tone & Integrity Standard:** Engineering-first, verifiable, zero hype. Every latency, throughput, test, and `unsafe`-block figure in this document comes verbatim from the measured repository state (`main` @ `c8f9d7d`, Criterion `--warm-up-time 1 --measurement-time 2`, Windows x86_64 release). Every OS sandbox boundary and heuristic limit matches [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) §5 and [`THREAT_MODEL.md`](../THREAT_MODEL.md) §5 verbatim.

---

## Pre-Flight Launch Asset & Link Checklist

| Asset / Reference | Repository Path | Verification Notes |
| :--- | :--- | :--- |
| 20s TUI & Firewall Demo GIF | [`assets/demo.gif`](../assets/demo.gif) | `1000x560`, 15 fps, `20.00s` exact, `~243 KiB` (2-pass FFmpeg `palettegen`/`paletteuse`) |
| GitHub / Social Preview Card | [`assets/social-preview.png`](../assets/social-preview.png) | Exact `1280x640` PNG (`2:1` Open Graph) |
| Charmbracelet VHS Script | [`demo/agentwall.tape`](../demo/agentwall.tape) | Reproducible contributor tape (`vhs demo/agentwall.tape`) |
| Local Asset Renderer | [`demo/render_assets.py`](../demo/render_assets.py) | Executes real `agentwall` binary in temp dir + reproduces `crates/agentwall-cli/src/tui/ui.rs` modal |
| Threat Model & Non-Goals | [`THREAT_MODEL.md`](../THREAT_MODEL.md) | `TM-01..TM-07`, `INV-01..INV-12`, explicit §5 non-goals |
| Architecture & OS Matrix | [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) | 6-crate DAG, §5 honest Linux/macOS/Windows `CapabilitySet` matrix |
| Reference Policy (`v1`) | [`examples/agentwall.toml`](../examples/agentwall.toml) | Strict `#[serde(deny_unknown_fields)]` schema |
| Architecture Decision Records | [`ADR-0001`](adr/0001-linear-time-redaction-and-zero-redos.md) · [`ADR-0002`](adr/0002-transparent-mcp-framing-and-tty-approval.md) · [`ADR-0003`](adr/0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md) | Zero-ReDoS redaction, byte-exact MCP/TTY isolation, hash-chain audit & OS sandboxes |

> **Demo Transparency Note:** Charmbracelet `vhs` was not installed on the Windows build host where the committed `assets/demo.gif` was produced. `assets/demo.gif` and `assets/social-preview.png` were rendered via `python demo/render_assets.py` using real captured outputs from the compiled `agentwall` binary and the exact `ratatui` modal layout from `crates/agentwall-cli/src/tui/ui.rs`. Contributors with `vhs` installed can also record directly via `vhs demo/agentwall.tape`.

---

## 1. Show HN

### Candidate Titles (Each `<= 80` Characters)

1. `Show HN: Agentwall – Local-first Rust firewall & MCP proxy for AI coding agents` *(79 chars — recommended)*
2. `Show HN: Agentwall – Sub-ms Rust MCP firewall, redactor, and sandbox for agents` *(79 chars)*
3. `Show HN: Agentwall – Local security firewall for Claude Code, Cursor, and MCP` *(77 chars)*

### Show HN Text Body

```markdown
Hi HN,

I built `agentwall` — a single-binary, local-first security firewall and OS sandbox wrapper written in Rust for AI coding agents (Claude Code, Cursor, Codex CLI, Windsurf) and Model Context Protocol (MCP) servers.

### Why I built it

Coding agents routinely invoke third-party MCP servers and shell commands with the full ambient authority of a developer workstation (`~/.ssh`, `~/.aws`, `.env`, production DB credentials, `git push`). Even a single prompt-injected tool output or a mid-session MCP "rug-pull" (`notifications/tools/list_changed`) can turn a helpful session into credential exfiltration or `rm -rf`.

Most mitigations I tried were either heavy (running every local dev tool inside Docker with slow cold starts), cloud-coupled (shipping tool payloads to a third-party gateway), or brittle (substring regexes vulnerable to ReDoS or shell quoting tricks).

### What `agentwall` does (single static Rust binary, zero cloud)

1. **Transparent MCP Proxy (Stdio + Streamable HTTP / legacy SSE):** Wraps any MCP server (`agentwall mcp -- <cmd>` or `agentwall mcp --http 127.0.0.1:8787 --upstream <url>`). Unmodified `ALLOW` frames pass through byte-for-byte with zero JSON re-serialization. Pins `tools/list` canonical `(name, description, inputSchema, annotations)` SHA-256 digests (`pin_on_first_use` / `require_pinned`) and blocks schema rug-pulls with synthesized JSON-RPC error `-32003`.
2. **Fail-Closed Declarative Policy (`agentwall.toml` v1):** Strict `#[serde(deny_unknown_fields)]` so a typo in a `DENY` rule aborts startup instead of silently degrading enforcement. Pure, rule-order-independent precedence: `DENY > ASK > REDACT > ALLOW`, with additive `REDACT` preserved under `ASK`.
3. **Zero-ReDoS Bidirectional Redactor & Heuristic Injection Guard:** Built strictly on `aho-corasick` + finite-automata `regex` (no backtracking PCRE, bounded automaton memory, fail-closed `max_scan_bytes = 4 MiB`), Luhn PAN validation, context-aware Shannon entropy, and deterministic idempotent tokens (`[REDACTED:<KIND>:<8-hex-sha256>]`).
4. **Controlling-TTY Interactive Approval (`ratatui`):** Never touches MCP `stdin`/`stdout`; binds directly to `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows), strips ANSI CSI/OSC-52/BiDi escape sequences before preview display (blocking terminal preview spoofing), requires two-step high-risk confirmation, and fails closed on timeout or headless runs.
5. **Shell AST Guard + Honest Cross-Platform OS Sandbox (`agentwall run -- <cmd>`):** Tokenizes pipelines, subshells, `sh -c`, and path traversals, scrubs inherited env vars (`env_clear` + allowlist/denylist), and delegates to the host OS backend.
6. **Tamper-Evident SQLite Audit Trail:** Mandatory redaction-before-write (`INV-08`), dedicated non-blocking WAL writer thread, canonical sorted-key JSON, domain-separated SHA-256 hash chain, and external `--checkpoint` + optional `HMAC-SHA256` verification against local tail truncation.

### Measured Overhead (Criterion, 100 compiled rules + all 14 detectors)

Reproducible via `cargo bench --workspace` (`--warm-up-time 1 --measurement-time 2`, Windows x86_64 release):

- **4 KiB MCP `tools/call` `ALLOW` passthrough roundtrip:** `70.09 µs` (`0.070 ms`, `55.74 MiB/s`) — >14x under the `< 1 ms` budget
- **4 KiB MCP `tools/call` `DENY` synthesized error:** `34.82 µs` (`112.20 MiB/s`)
- **4 KiB MCP `tools/call` `REDACT` roundtrip:** `91.51 µs` (`42.69 MiB/s`)
- **10-tool `tools/list` SHA-256 pin verification roundtrip:** `131.63 µs` (`29.68 MiB/s`)
- **Redactor linear scaling (all 14 detectors):** `11.95 µs` at 4 KiB (`326.80 MiB/s`) vs `188.49 µs` at 64 KiB (`331.58 MiB/s`) — flat throughput confirming $O(n)$ zero-ReDoS scaling
- **100-rule policy evaluation:** `1.06 µs` – `4.06 µs`

### Honest Boundaries (What this does NOT solve)

I wrote `THREAT_MODEL.md` §5 and `docs/ARCHITECTURE.md` §5 to avoid security theater:

- **Cross-platform OS sandbox asymmetry:**
  - **Linux:** `bwrap` (mount/net/PID/IPC namespaces) + native Landlock LSM fallback (`KernelEnforced` FS/Net/Proc).
  - **macOS:** Generated Seatbelt SBPL via `/usr/bin/sandbox-exec` (`KernelEnforced` FS/Net, `BestEffortWrapper` proc). Apple formally deprecated the `sandbox-exec` CLI; `agentwall` discloses this via `acknowledge_apple_deprecation` and self-probes on startup.
  - **Windows:** Win32 Job Objects (`KILL_ON_JOB_CLOSE`, `process_containment = KernelEnforced`) + restricted token + env scrubbing (`BestEffortWrapper`), while **honestly reporting `filesystem_isolation = Unsupported` and `network_isolation = Unsupported`**. If you set `require_kernel_isolation = true`, Windows fails closed rather than pretending to be a kernel filesystem jail; use WSL2/Linux containers for hard FS confinement on Windows.
- **Prompt-injection detection is NOT a semantic oracle:** `[injection_guard]` uses linear-time Unicode normalization + heuristics as defense-in-depth (catching invisible Unicode Tag smuggling, `<IMPORTANT>` tool poisoning, and common directives), but novel natural-language persuasion can bypass any regex layer. Hard capability restriction (`DENY`/`ASK` rules, redaction, schema pinning, OS sandbox) is the authoritative boundary.

### Specific feedback I'd love from HN

1. For Linux users on Ubuntu 24.04+ with `apparmor_restrict_unprivileged_userns=1`, how smooth is the fallback from `bwrap` to native Landlock ABI v4+ in real dev workflows (`cargo`, `npm`, `pytest`)?
2. On macOS, are folks seeing any new `sandbox-exec` restrictions on recent Sequoia point releases, or exploring Endpoint Security / lightweight VM alternatives for CLI tool sandboxing?
3. What MCP server patterns (especially Streamable HTTP / SSE edge cases or custom auth headers) have bitten you when running proxies in front of Claude Code / Cursor / Codex?

Repo: https://github.com/Pastalikek65/agentwall (dual MIT / Apache-2.0, MSRV 1.85.0, Rust Edition 2024, 277 workspace tests + 4 libFuzzer targets).
```

---

## 2. `r/rust` Post

**Title:** `agentwall: A local-first, zero-ReDoS Rust security firewall & OS sandbox for AI coding agents and MCP (Edition 2024, MSRV 1.85.0, 0.070 ms proxy overhead)`

```markdown
I've been building `agentwall`, a single-binary local security firewall for AI coding agents (Claude Code, Cursor, Codex, Windsurf) and MCP (Model Context Protocol) servers, structured as a 6-crate Cargo workspace on **Rust Edition 2024 (MSRV 1.85.0)**, dual-licensed MIT / Apache-2.0.

Repo: https://github.com/Pastalikek65/agentwall

### Workspace Architecture & `unsafe` Posture

Dependencies form a strict 6-crate DAG (`agentwall-core`, `agentwall-policy`, `agentwall-redact`, `agentwall-mcp`, `agentwall-sandbox`, `agentwall-cli`) with `policy` and `redact` kept as independent siblings for parallel builds:

- **`#![forbid(unsafe_code)]` on 5 of 6 crates** (`core`, `policy`, `redact`, `mcp`, `cli`) plus the standalone `fuzz/` crate.
- **`33` audited `unsafe` blocks total across the entire repo**, confined strictly to `agentwall-sandbox/src/platform::*::ffi` under `#![deny(unsafe_op_in_unsafe_fn)]` with mandatory `// SAFETY:` proofs:
  - **Linux Landlock:** Constructs path `O_PATH | O_CLOEXEC` FDs and the complete Landlock ruleset FD in the parent *before* `fork()`, executing only strictly async-signal-safe syscalls (`prctl(PR_SET_NO_NEW_PRIVS)` + `landlock_restrict_self`) in `pre_exec` with zero heap allocations or mutexes across `fork()` inside a multi-threaded Tokio process.
  - **Windows Job Objects:** Spawns child `CREATE_SUSPENDED`, attaches it to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object (plus memory/process limits), and only then calls `ResumeThread` — eliminating the detach race while honestly reporting `filesystem_isolation = Unsupported` and `network_isolation = Unsupported` in `CapabilitySet`.
  - **macOS:** Generates deterministic Seatbelt SBPL profiles for `/usr/bin/sandbox-exec` (Apple's deprecation explicitly disclosed and startup-probed).

### Interesting Rust Engineering Details

- **Zero-ReDoS Redactor + Chunked NFKC (`agentwall-redact`):** Built strictly on `aho-corasick` prefiltering + finite-automata `regex` (zero backtracking, bounded `size_limit`/`dfa_size_limit`, fail-closed `max_scan_bytes = 4 MiB` returning `InputTooLarge` rather than silently skipping unscanned tails). Unicode normalization in `InjectionAnalyzer` uses chunked NFKC with a homogeneous combining-mark fast path to neutralize adversarial Zalgo / combining-mark floods without quadratic sorting blowups.
- **Byte-Exact MCP Framing + Controlling-TTY `ratatui` (`agentwall-mcp` / `agentwall-cli`):** Unmodified `ALLOW`ed JSON-RPC 2.0 frames forward exact raw bytes (preserving whitespace, key order, and numeric formatting; `serde_json` enables `float_roundtrip` so `tools/list` SHA-256 schema pins never drift by 1 ULP). Interactive `ratatui` approvals bind directly to `/dev/tty` or `CONIN$`/`CONOUT$` on a dedicated blocking task so zero UI bytes ever touch MCP stdio, stripping ANSI CSI/OSC-52/BiDi sequences before rendering.
- **Non-Blocking Bundled SQLite Audit Store:** Dedicated OS writer thread reading from a bounded `mpsc` channel into bundled `rusqlite` WAL mode (`synchronous = FULL`), chaining RFC 8785-inspired sorted-key canonical JSON with domain-separated SHA-256 (`"agentwall:audit:v1\0" || seq_be || prev_hash || payload_hash`) and external HMAC-SHA256 checkpoints.
- **Verification:** `277/277` workspace tests + doc tests, `proptest` suites (policy permutation invariance, deny-monotonicity, redaction idempotency `redact(redact(x)) == redact(x)`, hash-chain tamper sensitivity), ReDoS linear-scaling regression tests, and `4` standalone `cargo-fuzz` / `libFuzzer` harnesses (`fuzz_policy_toml`, `fuzz_redact_and_injection`, `fuzz_mcp_framing_and_inspector`, `fuzz_shell_guard`).

### Verbatim Criterion Benchmarks (`cargo bench --workspace`, Windows x86_64 release)

| Benchmark | Point Estimate | Throughput |
| :--- | ---: | ---: |
| `mcp_proxy_hot_path_100_rules` / `tools_call_4kib_allow_passthrough_roundtrip` | `70.09 µs` (`0.070 ms`) | `55.74 MiB/s` |
| `mcp_proxy_hot_path_100_rules` / `tools_call_4kib_deny_synthesized_error` | `34.82 µs` | `112.20 MiB/s` |
| `mcp_proxy_hot_path_100_rules` / `tools_call_4kib_redact_roundtrip` | `91.51 µs` | `42.69 MiB/s` |
| `mcp_proxy_hot_path_100_rules` / `tools_list_10_tools_sha256_pin_verify_roundtrip` | `131.63 µs` | `29.68 MiB/s` |
| `redactor_hot_path` / `redact_4kib_clean_code` (all 14 detectors) | `11.95 µs` | `326.80 MiB/s` |
| `redactor_hot_path` / `redact_64kib_clean_code` (linear $O(n)$ proof) | `188.49 µs` | `331.58 MiB/s` |
| `redactor_hot_path` / `redact_4kib_mixed_secrets` | `25.44 µs` | `153.53 MiB/s` |
| `policy_eval_100_rules` / `mcp_tools_call_allow` – `deny_sql` | `1.06 – 4.06 µs` | — |

Would love any code review feedback on the `agentwall-sandbox` FFI safety invariants, the `ratatui` `TestBackend` state machine, or the Landlock `pre_exec` setup!
```

---

## 3. `r/LocalLLaMA` & `r/netsec` Posts

### 3A. `r/LocalLLaMA` Post

**Title:** `agentwall: Local-first firewall for MCP servers & coding agents — blocks tool rug-pulls, scrubs secrets in 0.07 ms, and isolates interactive approvals`

```markdown
If you're running local or cloud coding agents (Claude Code, Cursor, Codex, Windsurf) with third-party MCP servers, the agent usually inherits full read/write access to your `~/.ssh`, `~/.aws`, `.env`, and shell — and a single poisoned `tools/list` description or hostile GitHub issue fetched by a tool can hijack the next tool call.

I built `agentwall` (open-source, single Rust binary, zero cloud/telemetry) to sit transparently between your agent and its MCP servers + shell commands:

- **Anti-Rug-Pull `tools/list` Pinning:** Canonicalizes every tool's `(name, description, inputSchema, annotations)` and pins its SHA-256 hash. If an MCP server mutates a tool definition mid-session (`notifications/tools/list_changed`) or after an update to slip in covert exfiltration instructions, `agentwall` blocks it immediately (`-32003`).
- **Bidirectional Zero-ReDoS Redaction:** Scrubs AWS/GCP/GitHub/OpenAI/Anthropic/Stripe/Slack keys, PEM private keys, JWTs, DB URLs, Luhn-valid credit cards, and context-aware high-entropy secrets in both directions (`[REDACTED:<KIND>:<8-hex-sha256>]`) — before secrets leave your machine *and* before `.env` files leak into a remote LLM's context window. Measured at `70.09 µs` (`0.070 ms`) end-to-end for a 4 KiB MCP `tools/call` under 100 rules + all 14 detectors.
- **Controlling-TTY Approval TUI (`ratatui`):** High-impact actions (`git_push*`, `http_*`, `write_file`, `execute_*`) pop a sanitized approval modal directly on `/dev/tty` (`CONIN$`/`CONOUT$` on Windows) without breaking MCP stdio, stripping ANSI/OSC-52/BiDi spoof sequences and requiring two-step confirmation for high-risk calls.
- **30-second setup:** `agentwall init --preset claude-code` (also `cursor`, `codex`, `windsurf`, `default`) writes a validated 23-rule `agentwall.toml` and prints a copy-pasteable MCP config snippet.

**Honest limitations (read `THREAT_MODEL.md` before trusting any security tool):**
- Heuristic prompt-injection scanning (`[injection_guard]`) is defense-in-depth, NOT a 100% NLP oracle. Rely on hard `DENY`/`ASK` policy rules, secret redaction, and OS sandboxing as the real boundary.
- Native OS filesystem/network isolation is kernel-enforced on Linux (`bwrap`/Landlock) and macOS (Seatbelt, Apple deprecation noted), and explicitly `Unsupported` on native Windows (Job Objects enforce process-tree cleanup only; use WSL2/containers on Windows for kernel FS confinement).

Repo & demo: https://github.com/Pastalikek65/agentwall
```

### 3B. `r/netsec` Post

**Title:** `Threat-modeling MCP tool poisoning, ANSI/OSC-52 TTY preview spoofing, and local audit tampering in agentwall (open-source Rust firewall)`

```markdown
Sharing `agentwall` and its accompanying threat model (`THREAT_MODEL.md`, `docs/adr/0001..0003`) — a local-first Rust security firewall mediating MCP JSON-RPC 2.0 traffic (Stdio + Streamable HTTP/SSE) and wrapped shell execution (`agentwall run`).

Rather than claiming "AI firewall solves prompt injection", we designed around four concrete local adversary profiles (`ADV-01..ADV-04`) and 12 release-blocking security invariants (`INV-01..INV-12`):

1. **MCP Tool Poisoning & Schema Rug-Pulls (`TM-01`, `INV-07`):** Canonical sorted-key JSON + SHA-256 pinning of `(name, description, inputSchema, annotations)` across `tools/list` responses (`-32003` on mismatch), paired with invisible Unicode Tag (`U+E0000..U+E007F`), zero-width, BiDi, and homoglyph normalization before linear-time poisoning heuristics.
2. **TTY Preview Spoofing & OSC-52 Clipboard Hijack (`TM-07`, `INV-10`):** A hostile MCP server or prompt-injected agent can embed `rm -rf ~/\x1b[2K\x1b[1Ggit status`, OSC-52 clipboard writes, or Unicode RLO (`U+202E`) into tool args so an interactive approval dialog looks benign. `agentwall` isolates interactive `ratatui` prompts onto `/dev/tty` (`CONIN$`/`CONOUT$`), strips ANSI CSI/OSC/DCS/C0/C1/BiDi controls with a visible warning banner showing stripped sequence counts, runs a second defense-in-depth redaction pass after escape stripping (so attackers cannot split secrets with ANSI escapes), and enforces two-step confirmation for `high`/`critical` rules.
3. **Adversarial ReDoS & 4 MiB Padding Bypasses (`TM-03`, `INV-03`):** Exclusively finite-automata `regex` + `aho-corasick` (no PCRE backtracking, bounded NFA/DFA compile memory). Segments exceeding `max_scan_bytes` (default `4 MiB` inside `16 MiB` MCP frames) return `RedactError::InputTooLarge` and fail closed (`DENY`) instead of silently truncating unscanned tail bytes. Confirmed linear $O(n)$ throughput: `326.80 MiB/s` at 4 KiB vs `331.58 MiB/s` at 64 KiB.
4. **Redaction-Before-Audit & Local Tail Truncation (`TM-06`, `INV-08`, `INV-09`):** All payloads pass through `agentwall-redact` *before* canonical hashing or SQLite WAL insertion (verified in CI by scanning raw `.db` and `.db-wal` file bytes for sentinel secrets). Domain-separated SHA-256 hash chaining (`"agentwall:audit:v1\0" || seq_be || prev_hash || payload_hash`) catches mutation/deletion/reordering; external `--checkpoint` files signed with out-of-band `HMAC-SHA256` (`AGENTWALL_AUDIT_HMAC_KEY`) address the local tail-truncation blind spot.
5. **Honest Platform Boundaries (`TM-04`, `INV-11`):** Linux `bwrap`/Landlock (`KernelEnforced`), macOS Seatbelt (`KernelEnforced`, Apple deprecation disclosed & probed), Windows Job Objects (`process_containment = KernelEnforced`, `filesystem_isolation = Unsupported`, `network_isolation = Unsupported`, failing closed if `require_kernel_isolation = true`).

Repo, threat model, 277 tests, and 4 libFuzzer targets: https://github.com/Pastalikek65/agentwall
Critiques of the threat model, residual risks, or bypass vectors are very welcome.
```

---

## 4. X / Bluesky / LinkedIn 5-Post Thread

### Post 1 *(Attach [`assets/demo.gif`](../assets/demo.gif))*

```text
AI coding agents run MCP servers and shell tools with your full workstation credentials (~/.ssh, ~/.aws, .env).

We built agentwall — a single-binary, local-first Rust security firewall for Claude Code, Cursor, Codex & MCP.

20s demo: policy check -> rm -rf blocked -> secret redacted -> live ratatui TTY approval -> SHA-256 audit verified.
```

### Post 2 *(Attach [`assets/social-preview.png`](../assets/social-preview.png))*

```text
Zero cloud. Zero runtime dependencies. Sub-millisecond hot path.

Measured with Criterion (100 compiled rules + all 14 secret detectors):
- 4 KiB MCP ALLOW passthrough: 70.09 µs (0.070 ms) — >14x under 1 ms
- 4 KiB MCP DENY: 34.82 µs
- 4 KiB MCP REDACT: 91.51 µs
- 10-tool SHA-256 rug-pull pin check: 131.63 µs
- Redactor throughput: ~330 MiB/s flat from 4 KiB -> 64 KiB (linear O(n), zero ReDoS)
```

### Post 3 *(Security Depth — MCP Rug-Pulls & TTY Spoofing)*

```text
Two real attacks most wrappers miss:

1. MCP rug-pulls: a vetted server mutates tools/list mid-session to slip in covert exfiltration prompts. agentwall pins canonical SHA-256 hashes per tool and fails closed (-32003).

2. TTY preview spoofing: ANSI CSI/OSC-52 escapes disguised in tool args. Our /dev/tty ratatui modal strips escapes, displays the stripped count, and requires two-step high-risk confirm.
```

### Post 4 *(Engineering Honesty — Zero Security Theater)*

```text
No security theater in THREAT_MODEL.md:

- Linux: bwrap namespaces + Landlock LSM (KernelEnforced FS/Net/Proc)
- macOS: Seatbelt sandbox-exec (KernelEnforced, Apple deprecation explicitly disclosed)
- Windows: Job Objects kill child trees, but FS/Net isolation is honestly marked Unsupported (fail-closed with require_kernel_isolation = true)
- Prompt-injection heuristics are defense-in-depth, NOT a 100% NLP oracle.
```

### Post 5 *(Rust Craft & Call to Action)*

```text
Built as a 6-crate Rust Edition 2024 workspace (MSRV 1.85.0):
- #![forbid(unsafe_code)] on 5/6 crates (33 audited OS FFI blocks in agentwall-sandbox)
- 277 tests + proptest + ReDoS suite + 4 cargo-fuzz targets
- Hash-chained SQLite WAL audit with mandatory redaction-before-write + HMAC checkpoints

Get started in 30s:
`agentwall init --preset claude-code`

MIT / Apache-2.0: https://github.com/Pastalikek65/agentwall
```

---

## 5. Hard Q&A Prep (Top 6 Skeptical HN / Reddit Questions)

### Q1: "Why not just run the agent in Docker / a devcontainer?"

**Answer:**
If you already run your entire workflow cleanly inside a container or microVM, keep doing that — containers and `agentwall` are complementary, not mutually exclusive. In practice, two gaps remain even when people reach for Docker:
1. **MCP & secret mediation inside the session:** A container boundary doesn't inspect JSON-RPC `tools/call` arguments, doesn't detect a mid-session `tools/list` schema rug-pull from a remote MCP server, doesn't scrub accidental AWS/OpenAI/JWT tokens before they enter an external MCP endpoint or cloud LLM context, and doesn't give you a controlling-TTY approval gate with a hash-chained audit trail.
2. **Developer ergonomics & latency:** Spinning up containers for every sub-second local CLI call (`git status`, `cargo test`, local macOS/Linux SDKs) adds cold-start friction and requires a privileged container daemon. `agentwall` adds `0.070 ms` to MCP calls and uses native kernel primitives (`bwrap`/Landlock on Linux, Seatbelt on macOS) with zero daemon. And on Windows, where native kernel MAC FS isolation is unavailable, we explicitly recommend WSL2 or Linux containers in `THREAT_MODEL.md` §5.

### Q2: "Can regex actually catch semantic prompt injection?"

**Answer:**
No — and we state this bluntly in `THREAT_MODEL.md` §4 (`TM-02`), §5, and `ADR-0001`. No static regex or heuristic engine (and honestly, no current LLM guardrail classifier either) is a 100% oracle against arbitrary natural-language persuasion, paraphrasing, or multi-turn social engineering.

In `agentwall`, `[injection_guard]` is strictly a **fast, linear-time defense-in-depth tripwire** (catching invisible Unicode Tag `U+E0000..U+E007F` smuggling, BiDi overrides, `<IMPORTANT>`/`<SYSTEM>` tool-poisoning directives, and chat-template spoofing in `12.19–23.26 µs` per 4 KiB). We never treat it as the primary security boundary. The authoritative defense is **deterministic capability containment**: even if the LLM is completely prompt-injected, hard `DENY`/`ASK` rules, `tools/list` SHA-256 pinning, bidirectional redaction, environment scrubbing, and OS sandboxing still govern what the agent can actually execute or read.

### Q3: "Why is Windows filesystem isolation marked `Unsupported`? Why not AppContainer or WSL?"

**Answer:**
Because pretending Win32 Job Objects + `CreateRestrictedToken` equals Linux Landlock/`bwrap` would be dishonest security theater. Win32 Job Objects give us real, kernel-enforced process-tree containment (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, plus memory/process caps, attached before `ResumeThread` on a `CREATE_SUSPENDED` child), and `env_clear()` strips inherited secret env vars. However, without kernel MAC filesystem/network isolation, an allowed child process (`python`, `node`, `cargo`) can still open `~/.ssh` or `.env` on disk or open outbound sockets.

We intentionally deferred Windows AppContainer to v2+ because real-world developer toolchains (`cargo`, `git`, `node`, `python`, MSVC linkers) routinely break under AppContainer package SID ACLs without fragile per-directory ACL mutations. Instead, `agentwall run --capabilities` exposes a machine-readable `CapabilitySet` reporting `filesystem_isolation: unsupported` and `network_isolation: unsupported` on Windows, warns at runtime (`warn_no_kernel_fs_isolation = true`), and **fails closed** if `require_kernel_isolation = true` is set — directing Windows users who need kernel MAC isolation to WSL2 or Linux containers.

### Q4: "Isn't macOS `sandbox-exec` deprecated by Apple?"

**Answer:**
Yes — Apple formally marked the `/usr/bin/sandbox-exec` CLI deprecated for third-party apps (since macOS 10.15), even though XNU's TrustedBSD MACF `Sandbox.kext` continues to enforce generated SBPL profiles in the kernel on current macOS (Sonoma/Sequoia) and Apple's own system services rely on it heavily.

Rather than hiding that risk, `agentwall` treats it as a first-class design constraint (`ADR-0003`, `THREAT_MODEL.md` §5):
1. `[sandbox.macos].acknowledge_apple_deprecation` makes the tradeoff explicit in config.
2. `MacOsSeatbeltBackend` runs a lightweight startup self-probe against `sandbox_exec_path`. If a future macOS update restricts or removes `sandbox-exec`, `agentwall` detects it immediately and **fails closed** (or degrades its `CapabilitySet` truthfully) instead of silently running commands unsandboxed.
3. All platform backends sit behind the `SandboxBackend` trait so a future macOS isolation backend can slot in cleanly without changing policy schemas.

### Q5: "Doesn't an inline proxy + secret scanner add noticeable latency?"

**Answer:**
No — measured end-to-end overhead is **70 microseconds (`0.070 ms`)** for a representative 4 KiB MCP `tools/call` `ALLOW` frame under a 100-rule compiled policy, all 14 built-in secret detectors, injection guard, and in-memory pin store — over **14x below** our `< 1 ms` budget, and completely invisible next to LLM token generation (hundreds of milliseconds to seconds) or upstream MCP tool execution.

Why it stays flat under adversarial load:
- **Zero backtracking:** `aho-corasick` prefiltering skips clean payloads in `11.95 µs` at 4 KiB (`326.80 MiB/s`) and `188.49 µs` at 64 KiB (`331.58 MiB/s`), proving linear $O(n)$ scaling.
- **Byte-exact passthrough:** Unmodified `ALLOW` frames forward the original wire bytes without JSON re-serialization.
- **Zero disk fsyncs on Tokio workers:** SQLite WAL writes (`synchronous = FULL`) happen asynchronously on a dedicated OS writer thread over a bounded `mpsc` channel.
- Reproduce locally anytime with `cargo bench --workspace`.

### Q6: "What stops an attacker with local write access from truncating the tail of the SQLite audit log?"

**Answer:**
Nothing inside a writable local SQLite file alone can stop tail truncation or a full rewrite from genesis — that's an inherent cryptographic property of unanchored local hash chains, and we document that blind spot explicitly in `ADR-0003` and `THREAT_MODEL.md` (`TM-06`).

Here is how `agentwall` separates what unanchored chaining catches from how you close the tail-truncation gap:
- **Hash chain (`INV-09`):** Domain-separated `SHA-256("agentwall:audit:v1\0" || seq_be || prev_hash || payload_hash)` over canonical sorted-key JSON deterministically detects any **modification**, **middle deletion**, **insertion**, or **reordering**.
- **Tail truncation & DB reset mitigation:** `agentwall` writes periodic and on-shutdown external checkpoint files (`{seq, entry_hash, timestamp_utc}`) optionally authenticated with `HMAC-SHA256` using an out-of-band key referenced by `AGENTWALL_AUDIT_HMAC_KEY` (scrubbed from child processes and never stored in `agentwall.toml` or `audit.db`). Running `agentwall audit verify --checkpoint <path>` verifies the HMAC and asserts the SQLite tip has not rolled back or diverged from the checkpoint.
- **Residual risk:** If an attacker has root/Administrator access and controls *both* `audit.db` and the checkpoint/HMAC key, they can rewrite history — which is explicitly listed as out of scope in `THREAT_MODEL.md` §5. High-assurance operators should store checkpoints on read-only/append-only storage or ship them out-of-band.
