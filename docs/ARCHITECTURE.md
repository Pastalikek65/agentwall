# `agentwall` System Architecture

> **Status:** Phase 0 Design Specification (Authoritative Baseline)
> **Toolchain:** Rust Edition **2024** | MSRV **1.85.0**
> **Scope:** Local-first AI coding agent & MCP security firewall, declarative policy engine, zero-ReDoS secret/injection redactor, OS sandbox wrapper, and tamper-evident cryptographic audit trail.

## 1. Vision & Design Principles

AI coding agents (Claude Code, Codex, Cursor, Windsurf, and custom MCP hosts) invoke local shells and third-party Model Context Protocol (MCP) servers with the full ambient authority of the developer's workstation. A single prompt-injected tool output, a rug-pulled MCP tool definition, or an unguarded `curl | sh` can exfiltrate credentials (`~/.ssh`, `~/.aws`, `.env`, API tokens) or destroy local state in milliseconds.

`agentwall` interposes a **single, local-first Rust binary** between the AI agent and its external tools/shell without requiring cloud accounts, remote telemetry, or fragile runtime dependencies.

### Core Engineering Principles

1. **Fail-Closed by Default**
   - Unrecognized keys in `agentwall.toml` are rejected at load time via `#[serde(deny_unknown_fields)]` so a typo in a `DENY` rule can never silently degrade enforcement.
   - Unmatched actions fall back to the configured default policy (`Deny` in engine defaults; never implicit `Allow`).
   - Malformed JSON-RPC frames, oversized payloads, policy evaluation errors, redaction errors, and headless approval timeouts fail closed.
2. **Zero-ReDoS & Bounded Execution**
   - Every pattern matcher across `agentwall-policy` and `agentwall-redact` uses finite-automata linear-time engines (`regex` DFA/NFA and `aho-corasick`) with guaranteed $O(m \cdot n)$ worst-case execution—never backtracking PCRE engines.
   - All network/stdio frame readers, in-flight request tables, regex compilation budgets, and audit queues enforce explicit upper bounds to prevent memory-exhaustion DoS.
3. **Byte-Exact Transparent Proxying**
   - For unmodified `Allow`ed MCP frames, `agentwall-mcp` forwards the **exact original wire bytes** without JSON re-serialization, preserving whitespace, key order, and numeric formatting.
   - Because MCP stdio owns `stdin` and `stdout`, interactive approvals never touch stdio; the `ratatui` approval UI binds directly to the controlling terminal (`/dev/tty` on Unix, `CONIN$`/`CONOUT$` on Windows) and strips ANSI/control escape sequences from untrusted payloads before display.
4. **Honest Security Boundaries (Zero Security Theater)**
   - Cross-platform OS sandboxing exposes a machine-readable `CapabilitySet` with explicit `EnforcementLevel` (`KernelEnforced`, `BestEffortWrapper`, `Unsupported`).
   - Where the host OS lacks kernel Mandatory Access Control (MAC) filesystem isolation (e.g., Windows without AppContainer/hypervisor isolation), `agentwall` reports `Unsupported` transparently rather than claiming sandbox guarantees it cannot enforce.
   - Heuristic prompt-injection and tool-poisoning analyzers are documented as defense-in-depth, not a semantic oracle.
5. **Sub-Millisecond Proxy Overhead**
   - `agentwall` budgets **< 1 ms p99** added latency on the MCP hot path for typical JSON-RPC frames (excluding upstream server time, background SQLite fsyncs, and interactive operator approval time).
6. **Memory Safety & Minimal `unsafe` Surface**
   - Five of the six workspace crates enforce `#![forbid(unsafe_code)]`.
   - `unsafe` is permitted **solely** inside isolated OS FFI adapter modules within `agentwall-sandbox` (e.g., Linux Landlock syscalls and Windows Job Object Win32 calls), where `#![deny(unsafe_op_in_unsafe_fn)]` and mandatory `// SAFETY:` invariant justifications are strictly enforced.

### Companion Design Artifacts

| Document | Purpose |
| :--- | :--- |
| [THREAT_MODEL.md](../THREAT_MODEL.md) | Trust boundaries, adversary profiles, attack/mitigation matrix, explicit non-goals, and invariants `INV-01..INV-12` |
| [examples/agentwall.toml](../examples/agentwall.toml) | Canonical `version = 1` reference policy schema |
| [ADR-0001](adr/0001-linear-time-redaction-and-zero-redos.md) | Linear-time redaction, zero-ReDoS guarantees, and prompt-injection heuristics |
| [ADR-0002](adr/0002-transparent-mcp-framing-and-tty-approval.md) | Byte-exact MCP stdio/HTTP framing, schema pinning, and `/dev/tty` / `CONIN$` approval TUI |
| [ADR-0003](adr/0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md) | Hash-chained SQLite WAL audit log, tail-truncation anchors, and cross-platform OS sandbox boundaries |
| [PHASE1_PLAN.md](PHASE1_PLAN.md) | Phase 1 implementation plan, atomic commit sequence, API checklist, and test/verification gates |

---

## 2. Workspace Architecture & Crate Dependency DAG

`agentwall` is organized as a **6-crate Rust Cargo workspace** (Edition 2024, MSRV 1.85.0) producing a single `agentwall` binary. Dependencies form a strict directed acyclic graph (DAG) with `agentwall-policy` and `agentwall-redact` kept as independent siblings for parallel compilation and clean domain separation.

```mermaid
flowchart TD
    cli["agentwall-cli\n(Binary, CLI, ratatui TUI, SQLite Audit Store)"]
    mcp["agentwall-mcp\n(Stdio & HTTP/SSE JSON-RPC 2.0 Proxy)"]
    sandbox["agentwall-sandbox\n(Shell AST Guard & OS Sandbox Backends)"]
    policy["agentwall-policy\n(TOML v1 Loader, Compiler & Fail-Closed Engine)"]
    redact["agentwall-redact\n(Zero-ReDoS Scanner, Redactor & Injection Guard)"]
    core["agentwall-core\n(Domain Types, Canonical JSON, Hash Chain, Normalizers)"]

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

### Crate Responsibility & API Boundary Matrix

| Crate | Allowed Internal Deps | Core Responsibilities | Key Public Types & Traits | `unsafe` Policy |
| :--- | :--- | :--- | :--- | :--- |
| **`agentwall-core`** | *(none)* | Shared domain model, canonical RFC 8785-inspired deterministic JSON serializer, SHA-256 hash-chain primitives, lexical path & command normalizers, shared error types. Minimal dependency footprint. | `Decision`, `Action`, `Target`, `PolicyEvaluation`, `RuleMatch`, `AuditEvent`, `HashChainRecord`, `AuditSink` (trait), `ApprovalHandler` (trait), `ApprovalRequest`, `ApprovalOutcome`, `canonical_json()`, `compute_entry_hash()`, `verify_chain()`, `normalize_path()` | `#![forbid(unsafe_code)]` |
| **`agentwall-policy`** | `agentwall-core` | Declarative `agentwall.toml` (`version = 1`) deserialization (`#[serde(deny_unknown_fields)]`), semantic schema validation, linear-time matcher compilation (`regex`, `globset`, exact/prefix), deterministic Deny-overrides policy evaluator with full rule decision traces. | `PolicyConfig`, `PolicyLoader`, `CompiledPolicy`, `PolicyEngine`, `EvaluationContext`, `RuleMatcher`, `PolicyError`, `ValidationReport` | `#![forbid(unsafe_code)]` |
| **`agentwall-redact`** | `agentwall-core` | Zero-ReDoS secret/PII scanner & redactor (`aho-corasick` prefilter + DFA `regex` + Luhn PAN validator + context-aware Shannon entropy scanner) and Tool Poisoning / Indirect Prompt Injection heuristic analyzer with Unicode invisible/homoglyph normalization. | `Redactor`, `RedactorConfig`, `RedactionResult`, `Finding`, `SecretKind`, `RedactionToken`, `InjectionAnalyzer`, `InjectionReport`, `InjectionSignal`, `format_redaction_token()` | `#![forbid(unsafe_code)]` |
| **`agentwall-mcp`** | `agentwall-core`, `agentwall-policy`, `agentwall-redact` | Transport-agnostic `McpInspector` pipeline plus Stdio NDJSON proxy (`agentwall mcp -- <cmd>`) and Streamable HTTP / legacy SSE proxy (`agentwall mcp --http`). Byte-exact passthrough for unmodified frames, interception of `tools/call`, `resources/read`, `prompts/get`, and `tools/list` SHA-256 schema pinning (rug-pull detection). | `McpInspector`, `StdioProxy`, `HttpProxy`, `ProxyConfig`, `ToolPinStore`, `ToolFingerprint`, `InspectOutcome`, `McpError` | `#![forbid(unsafe_code)]` |
| **`agentwall-sandbox`** | `agentwall-core`, `agentwall-policy` | Shell command tokenizer/AST extractor (`ShellGuard`) inspecting pipelines, subshells, redirections, and nested interpreters (`sh -c`, `xargs`), plus cross-platform `SandboxBackend` abstraction with honest `CapabilitySet` reporting and environment scrubbing. | `ShellGuard`, `ParsedCommand`, `ShellAst`, `SandboxBackend` (trait), `SandboxSpec`, `CapabilitySet`, `EnforcementLevel`, `LinuxBackend`, `MacOsBackend`, `WindowsBackend`, `SandboxError` | `#![forbid(unsafe_code)]` in pure Rust modules; `#![deny(unsafe_op_in_unsafe_fn)]` + mandatory `// SAFETY:` in OS FFI modules only |
| **`agentwall-cli`** | All 5 library crates | Single `agentwall` binary entry point, `clap` subcommand routing, `ratatui` controlling-TTY approval handler (`/dev/tty` or `CONIN$`/`CONOUT$` with ANSI sanitization), SQLite (`rusqlite` bundled, WAL mode) tamper-evident audit store and dedicated writer thread, signal handling. | Binary crate (`agentwall`): subcommands `mcp`, `run`, `init`, `policy check`, `redact`, `audit verify\|export\|stats`; `SqliteAuditStore`, `TtyApprovalHandler` | `#![forbid(unsafe_code)]` |

> **Workspace Lint Enforcement Note:** Because Cargo's `forbid` lint level cannot be downgraded in a member crate that inherits `[lints] workspace = true`, `agentwall-core`, `agentwall-policy`, `agentwall-redact`, `agentwall-mcp`, and `agentwall-cli` inherit workspace-level `unsafe_code = "forbid"` (and also declare `#![forbid(unsafe_code)]` in `src/lib.rs` / `src/main.rs`). `agentwall-sandbox` configures `[lints.rust]` locally with `unsafe_op_in_unsafe_fn = "deny"` and restricts `unsafe` blocks strictly to its gated `platform::*::ffi` submodules.

---

## 3. Core Domain Contracts

### 3.1 Policy Decision Lattice & Additive `Redact` Semantics

Every rule in `agentwall.toml` maps to a `Decision`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Redact,
    Ask,
    Deny,
}
```

*(In TOML/JSON schemas `Decision` serializes as `"allow" | "redact" | "ask" | "deny"`; documentation and TUI badges display `ALLOW | REDACT | ASK | DENY`.)*

Precedence follows a strict **fail-closed Deny-overrides** total order: **`Deny > Ask > Redact > Allow`**.

Because `Redact` is a content transformation rather than purely an allow/block gate, `PolicyEngine` separates the **control-flow decision** from **additive content redaction** inside `PolicyEvaluation`:

```rust
pub struct PolicyEvaluation {
    /// Winning control-flow decision under Deny > Ask > Redact > Allow.
    pub decision: Decision,
    /// True whenever content redaction MUST execute if traffic proceeds
    /// (computed *after* `[defaults]` fallback resolution):
    /// true when `decision == Decision::Redact` (from a rule or `[defaults]` fallback),
    /// OR when `decision == Decision::Ask` and at least one matching rule specified `Redact`.
    pub redact_payload: bool,
    /// Ordered list of every rule that matched the action/target.
    pub matched_rules: Vec<RuleMatch>,
    /// Rule ID responsible for `decision` (`None` if `[defaults]` fallback applied).
    pub winning_rule_id: Option<String>,
    /// Human-readable deterministic explanation for TUI display and audit logs.
    pub reason: String,
    /// True when zero explicit rules matched and fail-closed default applied.
    pub default_applied: bool,
}
```

#### Combination Truth Table

| Matched Rule Actions | Effective `decision` | `redact_payload` | Runtime Behavior |
| :--- | :--- | :--- | :--- |
| Any set containing `Deny` | `Deny` | `false` *(blocked; audit payload still redacted)* | Immediately block request/command; return synthetic JSON-RPC error or non-zero exit. |
| `Ask` + `Redact` (+ optional `Allow`) | `Ask` | **`true`** | Prompt operator via TTY (showing redacted, ANSI-sanitized preview). If approved, redact payload before forwarding; if rejected/timed out, block. |
| `Ask` (+ optional `Allow`), no `Redact` | `Ask` | `false`* | Prompt operator via TTY. If approved, forward (still subject to global `[redaction]` scanner if enabled). |
| `Redact` (+ optional `Allow`), no `Deny`/`Ask` | `Redact` | **`true`** | Allow traffic **only after** redacting matched content; fail closed if redaction fails. |
| `Allow` only | `Allow` | `false`* | Forward byte-exact (unless global `[redaction]` scanner finds secrets in enabled direction). |
| No matching rules | `[defaults]` fallback (engine default: `Deny`) | `true` if fallback is `Redact`, else `false`* | Apply fail-closed fallback (`default_applied = true`); `redact_payload` is computed after fallback resolution. |

*\*Global `[redaction]` scanning configured for outbound/inbound directions still inspects traffic independently of rule-level `Redact` actions; if global redaction modifies a payload, the frame is re-serialized cleanly and flagged in the audit event.*

### 3.2 Redaction Token Contract

Every redacted span is replaced with a deterministic, correlation-safe token:

```text
[REDACTED:<KIND>:<8-hex-sha256>]
```

- `<KIND>`: Uppercase canonical detector identifier (e.g., `AWS_ACCESS_KEY`, `GITHUB_TOKEN`, `OPENAI_KEY`, `ANTHROPIC_KEY`, `PRIVATE_KEY`, `JWT`, `CREDIT_CARD`, `HIGH_ENTROPY_SECRET`, or `CUSTOM_<KIND>` derived from validated `[[redaction.custom_rules]].kind` matching `^[A-Z][A-Z0-9_]{1,48}$`, such as `CUSTOM_ACME_INTERNAL_TOKEN`).
- `<8-hex-sha256>`: First 8 lowercase hexadecimal characters (32 bits) of `SHA-256(matched_raw_bytes)` (or salted `SHA-256(salt || "\0" || matched_raw_bytes)` when `[redaction].hash_salt_env` is set to deter offline dictionary probing of low-entropy PII such as PANs). This allows operators to correlate repeated leaks of the same secret across tool calls and audit logs without ever storing or displaying the plaintext secret.
- Redaction tokens are explicitly exempt from re-detection so redaction is strictly **idempotent**: `redact(redact(x)) == redact(x)`.

### 3.3 Configuration Schema Contract (`agentwall.toml`)

Policies are authored in a single declarative TOML file with top-level `version = 1` and `snake_case` keys/enum values validated under `#[serde(deny_unknown_fields)]`:

- `[defaults]` — Fallback decisions (`mcp_action`, `shell_action`), `headless_ask_fallback`, and `on_policy_error`.
- `[approval]` — Interactive TTY mode (`tty_mode`: `"auto" | "tty_only" | "headless_deny"`), `timeout_seconds` (timeout $\rightarrow$ `Deny`), `sanitize_terminal_escapes`, `max_preview_bytes`, session remember, and high-risk confirmation.
- `[audit]` — SQLite database path (`db_path`), `hash_chain`, mandatory `redact_before_write`, external `checkpoint_path` / `checkpoint_interval_events` / `hmac_key_env`, and payload bounds.
- `[mcp]`, `[mcp.http]`, & `[[mcp.rules]]` — Frame size ceiling (`max_frame_bytes`, default 16 MiB), `max_json_depth`, `max_inflight_requests` (default `256`), `passthrough_unmodified_bytes`, `tool_pinning` (`"off" | "warn" | "pin_on_first_use" | "require_pinned"`), `on_tool_pin_mismatch`, `drop_unsolicited_responses`, server allow/deny lists, loopback HTTP/Origin checks, and rules matching `tools/call`, `resources/read`, `prompts/get` with argument/path/URI glob & regex matchers.
- `[shell]` & `[[shell.rules]]` — Shell AST tokenizer guard (`parse_mode`, `block_shell_smuggling`, `normalize_paths`, `max_command_bytes`) and command/argument/path/pipe-to-shell rules.
- `[redaction]` (`[redaction.detectors]`, `[redaction.entropy]`, `[redaction.allowlist]`, `[[redaction.custom_rules]]`) — `enabled`, `direction` (`"outbound" | "inbound" | "both"`), `token_format`, optional `hash_salt_env`, `max_scan_bytes`, `max_regex_size_bytes`, built-in detector toggles, context-aware Shannon entropy thresholds, allowlists, and custom linear-time rules.
- `[injection_guard]` — `enabled`, `mode` (`"off" | "heuristic"`), `tool_poisoning_action`, `response_injection_action`, `strip_invisible_unicode`, `sanitize_flagged_responses`, `sensitivity` (`"low" | "balanced" | "high"`), and `custom_patterns`.
- `[sandbox]` — Cross-platform settings (`enabled`, `require_kernel_isolation`, `allow_network`, read-only/writable/denied paths, `env_clear` + `env_allowlist` + `env_denylist_globs`, resource limits) plus OS-specific tables `[sandbox.linux]`, `[sandbox.macos]`, and `[sandbox.windows]`.

See [examples/agentwall.toml](../examples/agentwall.toml) for the full normative schema.

### 3.4 CLI Command Surface

```text
agentwall mcp [--config <path>] -- <server_cmd> [args...]
agentwall mcp [--config <path>] --http [<listen_addr>] --upstream <url>
agentwall run [--config <path>] [--show-capabilities] -- <cmd> [args...]
agentwall init [--preset <name>] [--output <path>] [--force]
agentwall policy check <path> [--json]
agentwall redact [--config <path>] [--input <path>] [--json] [--check-injection] [--fail-on-findings]
agentwall audit verify [--config <path>] [--db <path>] [--checkpoint <path>] [--json]
agentwall audit export [--config <path>] [--db <path>] [--format jsonl|csv] [--since <rfc3339>] [--output <path>]
agentwall audit stats [--config <path>] [--db <path>] [--json]
```

---

## 4. Data Flow Pipelines

### 4.1 MCP Security Proxy Pipeline (Stdio & Streamable HTTP / Legacy SSE)

Both Stdio (`agentwall mcp -- <cmd>`) and Streamable HTTP / legacy SSE (`agentwall mcp --http`) transports feed into a single transport-agnostic **`McpInspector`**. All async I/O runs on Tokio without blocking worker threads; SQLite writes run on a dedicated OS writer thread, and `ratatui` interactive approvals run on a dedicated blocking task attached to the controlling TTY.

```mermaid
flowchart TD
    subgraph ClientSide["AI Coding Agent (Semi-Trusted)"]
        Client["MCP Client\n(Claude Code / Codex / Cursor)"]
    end

    subgraph Proxy["agentwall-mcp (Tokio Async Runtime)"]
        TransportIn["Transport Adapter\nStdio NDJSON (16 MiB cap)\nor Streamable HTTP / SSE"]
        ReqParse["JSON-RPC 2.0 Parser\nCapture Raw Bytes + Track Request ID"]
        PolicyEval["agentwall-policy\nPolicyEngine::evaluate\n(tools/call, resources/read, prompts/get)"]
        ApproveCheck{"Decision?"}
        DenySynth["Synthesize JSON-RPC 2.0 Error\n(Matching Request ID)"]
        OutRedact["agentwall-redact\nOutbound Secret/PII Redaction"]
        ForwardChoice{"Mutated?"}
        RawFwd["Forward Exact Raw Bytes\n(Zero Re-Serialization)"]
        MutFwd["Serialize & Forward\nRedacted Frame"]

        RespIn["Upstream Frame Reader\n(16 MiB cap + ID Correlation)"]
        PinCheck["tools/list Schema Pinning\n(SHA-256 Rug-Pull Check &\nTool Poisoning Scan)"]
        InScan["agentwall-redact\nInbound Secret Redaction +\nPrompt Injection Heuristics"]
        RespFwd["Forward Raw or Sanitized\nResponse to Client"]
    end

    subgraph SideChannels["Isolated Side Channels (Off Tokio Hot Path)"]
        TtyTask["Dedicated Blocking Task\nratatui Approval TUI\n(/dev/tty or CONIN$/CONOUT$)\nANSI-Sanitized Preview"]
        AuditChan["Bounded MPSC Channel\n(Pre-Redacted AuditEvent)"]
        SqliteThread["Dedicated OS Writer Thread\nrusqlite Bundled (WAL Mode)\nHash-Chained Append"]
    end

    subgraph Upstream["Untrusted MCP Server"]
        Server["Local Child Process (Stdio)\nor Remote HTTP/SSE Endpoint"]
    end

    Client -->|"Request Frame"| TransportIn
    TransportIn --> ReqParse
    ReqParse --> PolicyEval
    PolicyEval --> ApproveCheck

    ApproveCheck -->|"Deny"| DenySynth
    DenySynth -->|"Error Response"| Client
    DenySynth -.->|"Redacted Event"| AuditChan

    ApproveCheck -->|"Ask"| TtyTask
    TtyTask -->|"Denied / Timeout"| DenySynth
    TtyTask -->|"Approved"| OutRedact

    ApproveCheck -->|"Allow / Redact"| OutRedact
    OutRedact --> ForwardChoice
    ForwardChoice -->|"No"| RawFwd
    ForwardChoice -->|"Yes"| MutFwd
    RawFwd --> Server
    MutFwd --> Server
    ForwardChoice -.->|"Redacted Event"| AuditChan

    Server -->|"Response / Notification"| RespIn
    RespIn --> PinCheck
    PinCheck --> InScan
    InScan --> RespFwd
    RespFwd --> Client
    InScan -.->|"Redacted Event"| AuditChan

    AuditChan --> SqliteThread
```

**Key Runtime Mechanics:**
- **In-Flight Correlation:** A bounded map keyed by normalized JSON-RPC `id` (`String | Number`) tracks in-flight client requests (`method`, `tool_name`, `timestamp`, `policy_decision`) with a configurable eviction TTL so responses to `tools/list`, `tools/call`, `resources/read`, and `prompts/get` are inspected with full request context while defending against ID-spoofing or memory leaks from dropped responses.
- **Rug-Pull Detection:** On the first `tools/list` response from a server in a session (or against the persisted `tool_pin_store_path` lockfile), `ToolPinStore` canonicalizes each tool's `{name, description, inputSchema, annotations}` via `agentwall-core::canonical_json` and stores its SHA-256 digest. Any mid-session or cross-run mutation of a previously pinned tool triggers `on_tool_pin_mismatch` (`deny` default, or `ask` / `warn`), preventing covert schema/description swaps.
- **Stdio Integrity:** `agentwall-cli` routes all internal diagnostic logs (`tracing`) exclusively to `stderr` (or a configured log file) and opens the interactive approval TUI directly on `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows), guaranteeing zero non-protocol bytes ever enter `stdout`.

---

### 4.2 Shell Guard & OS Sandbox Pipeline (`agentwall run -- <cmd>`)

```mermaid
flowchart TD
    Invoke["agentwall run -- cmd args..."]
    Parse["agentwall-sandbox::ShellGuard\nTokenize / Parse Shell AST\n(Pipes, Chains, Subshells, sh -c, Redirects)"]
    Norm["agentwall-core::normalize_path\nLexical Path Normalization +\nBest-Effort Symlink Inspection"]
    Eval["agentwall-policy::PolicyEngine\nEvaluate Every Sub-Command,\nExtracted Path, and Target"]
    Gate{"Effective Decision?"}
    Block["Abort Execution\nEmit Redacted AuditEvent\nExit Non-Zero"]
    AskTty["TTY ApprovalHandler\n(ANSI-Sanitized Command Preview\n+ Matched Rule Trace)"]
    CapCheck["SandboxBackend::capabilities()\nVerify require_kernel_isolation\nAgainst Host CapabilitySet"]
    EnvScrub["Environment Scrubbing\nenv_clear() + Explicit Allowlist\n(Strip AWS/OpenAI/GitHub/SSH Vars)"]
    Spawn["OS Sandbox Spawn\nLinux: bwrap / Landlock\nmacOS: Seatbelt Profile\nWindows: Job Object + Restricted Proc"]
    Reap["Signal Forwarding & Process-Tree Reaping\n(SIGINT/SIGTERM or Job Close)"]
    Audit["Redact Command/Metadata ->\nAppend Hash-Chained AuditEvent"]
    Exit["Propagate Child Exit Code"]

    Invoke --> Parse --> Norm --> Eval --> Gate
    Gate -->|"Deny"| Block
    Gate -->|"Ask"| AskTty
    AskTty -->|"Denied / Timeout"| Block
    AskTty -->|"Approved"| CapCheck
    Gate -->|"Allow / Redact"| CapCheck
    CapCheck -->|"Insufficient Isolation\n(Strict Mode)"| Block
    CapCheck -->|"Satisfied"| EnvScrub --> Spawn --> Reap --> Audit --> Exit
```

**Security Notes on Shell Guard & TOCTOU:**
- Recursive AST inspection catches compound evasion patterns (`echo ok && rm -rf /`, `curl https://... | sh`, `bash -c "..."`, `$(...)` command substitution, output redirections to `~/.ssh/authorized_keys`).
- Because user-space path inspection prior to `exec` is inherently subject to Time-of-Check-to-Time-of-Use (TOCTOU) symlink races, `ShellGuard` is explicitly paired with OS-level filesystem enforcement (`bwrap`/Landlock on Linux, Seatbelt on macOS) wherever supported, and documented as a residual risk on Windows (see [THREAT_MODEL.md](../THREAT_MODEL.md)).

---

### 4.3 Tamper-Evident Hash-Chained Audit Write & Verification Flow

```mermaid
flowchart LR
    subgraph Producers["Event Producers"]
        McpProd["agentwall-mcp"]
        RunProd["agentwall-sandbox / cli"]
    end

    subgraph WritePath["Tamper-Evident Write Pipeline (Non-Blocking)"]
        PreRedact["Mandatory Redaction Gate\nagentwall-redact::Redactor\n(Zero Raw Secrets Enter Store)"]
        Mpsc["Bounded MPSC Channel\n(Backpressure / Fail-Closed)"]
        Canon["agentwall-core::canonical_json\nSorted-Key Compact JSON"]
        HashCalc["SHA-256 Chain Link\npayload_hash = SHA256(canon)\nentry_hash = SHA256(domain || seq || prev || payload)"]
        Sqlite["SQLite WAL Store\n(Dedicated Writer Thread)\nAtomic Transaction INSERT"]
        Anchor["Optional External Checkpoint\n/ HMAC Head Anchor File"]
    end

    subgraph VerifyPath["Offline Verification (agentwall audit verify)"]
        Stream["Stream Rows Ordered\nby seq ASC"]
        CheckSeq["Assert Contiguous seq = 1..N\n& Genesis prev_hash"]
        Rehash["Recompute payload_hash\n& entry_hash per Row"]
        CheckAnchor["Optional --checkpoint Verify\n(Detects Tail Truncation)"]
        Verdict["Exit 0 (Intact) or\nExit Non-Zero (First Tampered seq)"]
    end

    McpProd --> PreRedact
    RunProd --> PreRedact
    PreRedact --> Mpsc --> Canon --> HashCalc --> Sqlite
    Sqlite -.-> Anchor

    Sqlite --> Stream --> CheckSeq --> Rehash --> CheckAnchor --> Verdict
```

#### Cryptographic Hash-Chain Specification (Aligned with [ADR-0003](adr/0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md))

1. **Redaction-Before-Persistence Invariant:** Every `AuditEvent` passes through `agentwall-redact` *before* canonical serialization so the SQLite database never becomes a plaintext credential vault.
2. **Canonical Payload Digest:**
   - `canonical_bytes = canonical_json(event_payload)` (RFC 8785-inspired deterministic UTF-8 JSON: object keys sorted lexicographically by Unicode code point, no extraneous whitespace, canonical string escaping).
   - `payload_hash = SHA-256(canonical_bytes)` (32 raw bytes).
3. **Domain-Separated Chain Link:**
   - Genesis anchor (`seq = 0` virtual predecessor): fixed 32-byte constant `GENESIS_HASH = [0u8; 32]` (hex `0000...0000`), defined in `agentwall-core::hash_chain::GENESIS_HASH` so every verifier agrees deterministically.
   - For each record `seq >= 1` (encoded as 8-byte big-endian `u64`):
     ```text
     entry_hash = SHA-256("agentwall:audit:v1\0" || seq.to_be_bytes() || prev_hash_32B || payload_hash_32B)
     ```
4. **Tamper Detection & Honest Tail-Truncation Mitigation:**
   - Standard chain verification detects **modification**, **middle deletion**, **insertion**, and **reordering** of any record with cryptographic certainty.
   - Because an attacker with write access to the local SQLite file can delete the last $k$ rows (tail truncation) without breaking the remaining prefix chain, `agentwall` supports writing an external head checkpoint `(seq, entry_hash)` (optionally authenticated via HMAC-SHA256 using an operator-supplied key outside the workspace) and verifying against it via `agentwall audit verify --checkpoint <path>`.

---

## 5. Honest Cross-Platform Support Matrix

`agentwall-sandbox` exposes a single `SandboxBackend` trait whose `capabilities()` method returns a machine-readable `CapabilitySet`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnforcementLevel {
    /// Enforced by the OS kernel across child processes and symlinks.
    KernelEnforced,
    /// Enforced via user-space wrapper or deprecated/advisory OS facility.
    BestEffortWrapper,
    /// Not provided by the host OS backend; reported honestly with zero fallback theater.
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
```

| Security Capability | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- |
| **MCP Proxy (Stdio + Streamable HTTP/SSE)** | **Full Support** (`Kernel`-independent user-space proxy) | **Full Support** | **Full Support** |
| **Policy Engine, Zero-ReDoS Redactor, Audit Store** | **Full Support** | **Full Support** | **Full Support** |
| **Interactive TTY Approval (`ratatui`)** | **Full Support** (`/dev/tty`, ANSI-sanitized; headless $\rightarrow$ fail-closed) | **Full Support** (`/dev/tty`, ANSI-sanitized; headless $\rightarrow$ fail-closed) | **Full Support** (`CONIN$`/`CONOUT$`, ANSI-sanitized; headless $\rightarrow$ fail-closed) |
| **Filesystem Isolation** | **`KernelEnforced`** — `bwrap` (mount namespaces, read-only binds, tmpfs) with Landlock LSM (`landlock` ABI v1+) fallback/layering | **`KernelEnforced`** *(deprecation caveat)* — Generated Seatbelt (`.sb`) profile invoked via `/usr/bin/sandbox-exec` (XNU MACF kernel enforcement). *Explicit caveat: Apple formally deprecated the `sandbox-exec` CLI for third-party apps; functional on current macOS (gated by `acknowledge_apple_deprecation`), but long-term Apple support is not guaranteed.* | **`Unsupported`** — *Explicit disclosure: Windows backend does **NOT** provide kernel MAC filesystem isolation comparable to Linux Landlock/`bwrap`. Rely on Shell AST Guard + MCP firewall + policy rules; do not treat `agentwall run` on Windows as a kernel filesystem jail.* |
| **Network Isolation** | **`KernelEnforced`** — `bwrap --unshare-net` (isolated network namespace) | **`KernelEnforced`** *(deprecation caveat)* — Seatbelt `(deny network*)` enforced by XNU MACF | **`Unsupported`** — No kernel network namespace isolation in the Phase 4 native Windows backend |
| **Process-Tree Containment** | **`KernelEnforced`** — PID namespace (`bwrap --unshare-pid --die-with-parent`) / `PR_SET_PDEATHSIG` | **`BestEffortWrapper`** — Dedicated process group (`setpgid`) + `killpg` teardown on exit/timeout | **`KernelEnforced`** — Win32 Job Objects with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` ensuring child trees terminate atomically on parent exit |
| **Environment Scrubbing** | **`KernelEnforced`** *(process-spawn boundary)* — `env_clear()` + explicit allowlist before `exec` | **`KernelEnforced`** *(process-spawn boundary)* — `env_clear()` + explicit allowlist before `exec` | **`BestEffortWrapper`** *(process-spawn boundary)* — `env_clear()` + explicit allowlist + `CreateRestrictedToken` where supported *(note: without kernel MAC filesystem isolation, a child may still read credential files on disk)* |

If `[sandbox].require_kernel_isolation = true` is set in `agentwall.toml`, `agentwall run` refuses to execute on any platform where `filesystem_isolation != EnforcementLevel::KernelEnforced` (failing closed with an actionable diagnostic explaining the host `CapabilitySet`).

---

## 6. Performance, Memory & Reliability Architecture

### 6.1 Sub-Millisecond Proxy Overhead Budget (`< 1 ms` p99)

For a representative 4 KiB JSON-RPC 2.0 `tools/call` frame under a 100-rule policy and all built-in secret detectors enabled, `agentwall` targets **< 1.0 ms p99** end-to-end proxy overhead (excluding upstream MCP server latency and human approval time):

| Hot-Path Stage | Target p99 Budget | Architectural Mechanism |
| :--- | :--- | :--- |
| NDJSON frame read & size check | `< 80 µs` | Reusable `BytesMut` / `Vec<u8>` buffer with single-pass newline scan and zero per-byte syscalls |
| Structural JSON-RPC parse | `< 150 µs` | `serde_json` parse only on intercepted methods; raw original buffer retained for byte-exact forwarding |
| Policy evaluation (`agentwall-policy`) | `< 120 µs` | Pre-compiled immutable `Arc<CompiledPolicy>` (`RegexSet`, `GlobSet`, `HashMap` exact-tool index); zero runtime regex compilation |
| Secret/PII & injection scan (`agentwall-redact`) | `< 450 µs` | `aho-corasick` fast literal prefilter rejects >95% of clean payloads before running DFA `regex` / Luhn / entropy checks |
| Non-blocking audit enqueue | `< 30 µs` | Bounded `tokio::sync::mpsc` send to dedicated SQLite writer thread; zero disk I/O or `fsync` on proxy tasks |
| Byte-exact frame write & flush | `< 80 µs` | Direct `write_all` of unmodified raw frame slice (or single-pass re-serialization if redacted) |
| **Total Proxy Overhead** | **`~0.91 ms` (< 1.0 ms p99)** | Measured continuously via Criterion microbenchmarks and proxy loopback benchmarks |

### 6.2 Concurrency & Non-Blocking Runtime Discipline

- **Shared Immutable Engines:** `CompiledPolicy` and `Redactor` are compiled once at startup, wrapped in `Arc`, and accessed lock-free across all concurrent MCP streams and HTTP connections.
- **Zero Blocking on Tokio Workers:**
  - SQLite (`rusqlite` bundled, WAL mode) runs exclusively on a single dedicated `std::thread` reading from a bounded channel. This naturally serializes `seq` assignment and `prev_hash` chaining with zero lock contention and zero Tokio worker stalls.
  - Interactive `ratatui` approvals run via `tokio::task::spawn_blocking` guarded by an async `Mutex<()>` so concurrent `Ask` events queue cleanly onto the single controlling TTY rather than corrupting terminal state.
- **HTTP & SSE Scalability:** Streamable HTTP / legacy SSE proxy shares the exact same `Arc<McpInspector>` as the Stdio proxy, supporting concurrent client sessions with per-session `ToolPinStore` isolation.

### 6.3 Bounded Memory & DoS Resilience

- **Frame Ceiling:** `max_frame_bytes` (default `16 MiB`, configurable in `[mcp]`) is enforced incrementally while reading bytes from stdio/HTTP *before* allocating a JSON DOM; oversized frames are rejected immediately with a JSON-RPC error or HTTP `413 Payload Too Large`.
- **Segment Scan Ceiling:** `max_scan_bytes` (default `4 MiB` per scanned string segment in `[redaction]`) fails closed with `RedactError::InputTooLarge` ($\rightarrow$ `Deny` per `INV-01`), never silently truncating or forwarding unscanned tail bytes.
- **Regex Compilation Limits:** User-supplied regexes in `agentwall.toml` are compiled with bounded `RegexBuilder::size_limit` and `dfa_size_limit` (default `10 MiB`), preventing compile-time memory exhaustion from malicious configs.
- **Bounded Queues & Maps:**
  - In-flight JSON-RPC correlation table enforces a hard entry cap (`max_inflight_requests`, default `256`) and per-request timeout (`request_timeout_seconds`, default `120 s`).
  - Audit writer MPSC channel has a bounded capacity (default `1024`), applying async backpressure to producers rather than allowing unbounded RAM growth or silently dropping records; unrecoverable SQLite writer or channel errors fail closed per `[defaults].on_policy_error = "deny"` (see [ADR-0003](adr/0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md)).

### 6.4 Graceful Shutdown, Signal Forwarding & Terminal Safety

- **Stdio EOF & Signal Propagation:** On client `stdin` EOF or `SIGINT`/`SIGTERM` (Unix) / Ctrl-C (Windows), `agentwall mcp` propagates shutdown signals to the child MCP server, waits up to a bounded grace window (default `3 s`), and terminates lingering process trees (via process groups / PID namespace / Job Object).
- **Audit Drain on Exit:** Before `agentwall` exits, the audit channel closes and the main task awaits the dedicated SQLite writer thread (up to a bounded flush timeout) so the final `Deny`/exit event is durably committed and chained.
- **Panic-Safe Terminal Restoration:** `TtyApprovalHandler` installs a RAII drop guard (and cooperates with a global panic hook) to restore terminal cooked mode and leave the alternate screen buffer on `/dev/tty` or `CONOUT$` even if a panic or signal interrupts an approval prompt.

---

## 7. Traceability & Governance

| Design Concern | Authoritative Specification | Owning Crate(s) |
| :--- | :--- | :--- |
| Threat model, trust boundaries & invariants `INV-01..INV-12` | [THREAT_MODEL.md](../THREAT_MODEL.md) | All 6 crates |
| Declarative policy schema (`version = 1`) | [examples/agentwall.toml](../examples/agentwall.toml) | `agentwall-policy` |
| Zero-ReDoS redaction & injection heuristics | [ADR-0001](adr/0001-linear-time-redaction-and-zero-redos.md) | `agentwall-redact` |
| Byte-exact MCP framing, schema pinning & TTY approval | [ADR-0002](adr/0002-transparent-mcp-framing-and-tty-approval.md) | `agentwall-mcp`, `agentwall-cli` |
| Hash-chained SQLite audit & OS sandbox boundaries | [ADR-0003](adr/0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md) | `agentwall-core`, `agentwall-sandbox`, `agentwall-cli` |
| Phase 1 scaffolding, commits, APIs & test gates | [PHASE1_PLAN.md](PHASE1_PLAN.md) | `agentwall-core`, `agentwall-policy`, `agentwall-redact`, `agentwall-cli` |
