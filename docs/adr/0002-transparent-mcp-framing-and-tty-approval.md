# ADR 0002: Transparent Byte-Exact MCP Framing, Multi-Transport Inspection, and Out-of-Band TTY Approval

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** `agentwall` Architecture & Security Team
- **Owning Crate(s):** `agentwall-mcp`, `agentwall-cli` (core types in `agentwall-core`, policy in `agentwall-policy`, scanning in `agentwall-redact`)
- **Related Documents:** [ARCHITECTURE.md](../ARCHITECTURE.md), [THREAT_MODEL.md](../../THREAT_MODEL.md), [agentwall.toml](../../examples/agentwall.toml), [ADR 0001](./0001-linear-time-redaction-and-zero-redos.md), [ADR 0003](./0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md)

---

## Context

`agentwall mcp` functions as a transparent inline security proxy positioned between an AI coding agent (MCP client such as Claude Code, Cursor, Windsurf, VS Code Copilot, or Codex CLI) and one or more MCP servers across two transport families:

- **Stdio Transport (`agentwall mcp -- <cmd>`):** The MCP client spawns `agentwall`, which in turn spawns the upstream MCP server child process and proxies newline-delimited JSON-RPC 2.0 messages over `stdin` and `stdout`.
- **HTTP Transports (`agentwall mcp --http`):** Supports modern **Streamable HTTP** (MCP 2025-03-26+, single endpoint handling JSON and `text/event-stream` responses) as well as **legacy HTTP+SSE** (MCP 2024-11-05, `GET /sse` + `POST <message_endpoint>`).

Implementing a production-grade transparent MCP proxy introduces three tightly coupled systems-engineering hazards:

1. **Wire Compatibility vs. Adversarial Framing:** The MCP stdio specification mandates newline-delimited UTF-8 JSON-RPC 2.0 messages with no embedded unescaped newlines and forbids any non-protocol output on `stdout`. Unconditionally deserializing and re-serializing every message risks dropping unknown protocol extensions, altering key ordering or float formatting, and wasting CPU cycles on `ALLOW`ed traffic. Conversely, naive `read_line` buffering allows a malicious server to trigger an Out-of-Memory (OOM) crash by streaming gigabytes without a newline.
2. **Concurrent Protocol State & Mid-Session Rug-Pulls:** MCP multiplexes concurrent in-flight JSON-RPC requests matched asynchronously by `id` (integer or string), carries unidirectional notifications (no `id`), permits server-initiated requests (e.g., `sampling/createMessage`, `roots/list`), and allows servers to emit `notifications/tools/list_changed` and silently mutate tool descriptions or schemas mid-session ("rug-pull" attacks).
3. **The Stdio vs. Interactive TUI Collision Problem:** When `agentwall mcp -- <cmd>` runs in stdio mode, `agentwall`'s own `stdin` (fd 0) and `stdout` (fd 1) are the live JSON-RPC protocol pipes connected to the MCP client. When a policy rule evaluates to `ASK`, launching a `ratatui` interactive approval prompt on `stdin`/`stdout` would immediately corrupt the JSON-RPC stream, crash the AI client, or consume protocol bytes as keypresses. Furthermore, GUI IDE hosts frequently spawn stdio MCP servers detached with *no* controlling terminal at all, and displaying raw untrusted tool arguments in a terminal creates an ANSI escape / Bidi terminal-hijacking vector.

---

## Decision Drivers

1. **Byte-Exact Passthrough on `ALLOW`:** Unmodified frames must be forwarded byte-for-byte without JSON re-serialization, preserving exact wire fidelity and staying within the `<1 ms` p99 proxy overhead budget.
2. **Bounded Memory Under Hostile Streams:** Enforce a strict, configurable per-frame byte cap (`[mcp].max_frame_bytes`, default `16 MiB` = `16_777_216` bytes) incrementally during I/O reads, plus bounded in-flight request tables.
3. **Single Unified Inspection Engine (`McpInspector`):** Stdio, Streamable HTTP, and legacy SSE must share one transport-agnostic security state machine so policy enforcement (`DENY > ASK > REDACT > ALLOW`, with additive `REDACT` composition), redaction, injection guard, and schema pinning can never drift across transports.
4. **Zero `stdout` Corruption & Zero `unsafe` in CLI TUI:** Interactive `ratatui` approvals must never read from `stdin` or write to `stdout`, must sanitize untrusted payloads against ANSI/VT100 and Bidi spoofing, and must preserve `#![forbid(unsafe_code)]` in `agentwall-cli`.
5. **Fail-Closed Behavior When Detached or Timed Out:** When no controlling TTY exists or an operator fails to respond before timeout, `ASK` must fail closed to `DENY` rather than hanging indefinitely or failing open.

---

## Considered Options

### Framing & Inspection Strategy

- **Option 1A: Unconditional Typed Deserialize & Re-Serialize**
  - *Pros:* Simple code path; easy to mutate fields.
  - *Cons:* Drops unknown/future MCP extension fields unless every struct carries flatten maps, mutates whitespace/key order/numeric representations, and pays full serialization overhead even when a frame is `ALLOW`ed untouched.
- **Option 1B: Raw Byte/Regex Inspection Without JSON-RPC Parsing**
  - *Pros:* Zero JSON parsing overhead.
  - *Cons:* Cannot reliably distinguish methods, extract structured `tools/call` arguments, decode `\uXXXX` JSON escapes, track concurrent `id`s, pin `tools/list` canonical schemas, or synthesize spec-compliant JSON-RPC 2.0 error responses.
- **Option 1C (Chosen): Bounded Raw-Frame Capture + Read-Only JSON Inspection + Zero-Mutation Byte Forwarding on `ALLOW`, Structured Mutation Only on `REDACT` / `DENY`**
  - *Pros:* Byte-exact wire transparency on `ALLOW`, full protocol/AST awareness, OOM-resistant incremental framing, and clean JSON-RPC error synthesis on `DENY`.
  - *Cons:* Briefly holds both raw bytes and parsed `serde_json::Value` in memory during inspection (bounded by `max_frame_bytes`).

### Interactive Approval Transport

- **Option 2A: Render TUI to `stderr` and Read From `stdin`**
  - *Pros:* None viable.
  - *Cons:* Fundamentally broken—`stdin` is owned by the MCP client JSON-RPC stream, and `stderr` is often redirected to a host log buffer rather than an interactive terminal.
- **Option 2B: Mandatory Always-On Background Daemon / Desktop GUI**
  - *Pros:* Works even when MCP servers are spawned detached from GUI IDEs.
  - *Cons:* Destroys zero-setup single-binary CLI ergonomics for terminal-based agents (Claude Code, Codex CLI, Aider) where a controlling terminal already exists.
- **Option 2C (Chosen): Transport-Agnostic `ApprovalHandler` Trait With Direct Controlling-Terminal TUI (`/dev/tty` on Unix, `CONIN$`/`CONOUT$` on Windows) + Fail-Closed Headless Fallback (`DENY`) + Extensible Local IPC Companion Backend**
  - *Pros:* Zero-setup interactive TUI in terminal agents, zero interference with `stdin`/`stdout`, strict fail-closed safety in detached IDE/CI hosts, and a clean trait boundary for companion attach (`agentwall approve` over Unix domain socket / Windows named pipe) in future releases.
  - *Cons:* Detached GUI IDE sessions cannot present an inline TTY prompt directly and must either use declarative `ALLOW`/`DENY`/`REDACT` rules or attach a companion approval client.

---

## Decision

We adopt **Option 1C** and **Option 2C** across `agentwall-mcp` and `agentwall-cli`.

### 1. Bounded Byte-Exact Stdio Framing (`agentwall-mcp`)

- **Incremental Bounded Reader (`BoundedFrameReader`):** Reads newline-delimited frames (`\n`, tolerating optional trailing `\r` during parsing) incrementally from Tokio `AsyncBufRead` into a capped buffer enforcing `[mcp].max_frame_bytes` (default `16_777_216` bytes / 16 MiB) and `[mcp].max_json_depth` (default `64`, preventing parser stack exhaustion) (`INV-05`).
  - If a frame reaches `max_frame_bytes` before encountering `\n`, the reader stops reading immediately without allocating further memory, emits an audit record (`DENY` / `frame_limit_exceeded`), and fails closed: for client-originated streams, it returns JSON-RPC error `-32600` (Invalid Request) and terminates the desynchronized stream; for upstream server streams, it terminates the child stream and returns `-32000` to any affected in-flight client requests.
  - Empty lines are ignored safely; invalid UTF-8 or malformed JSON fails closed (never forwarded blindly).
- **Zero-Mutation Fast Path (`[mcp].passthrough_unmodified_bytes = true`):**
  - Each frame is kept as an immutable `raw_bytes: Bytes` alongside its parsed `serde_json::Value` envelope (`jsonrpc`, `id`, `method`, `params` / `result` / `error`).
  - Whenever `McpInspector` permits a frame (`Decision::Allow`, `Decision::Redact`, or approved `Decision::Ask`) AND scanning produces zero modifications (`RedactionResult.was_modified == false` and `[injection_guard]` does not mutate the frame), the proxy writes `raw_bytes` + `\n` directly to the destination sink and flushes—zero JSON re-serialization and 100% byte-exact preservation of whitespace, key order, floats, and unknown extension fields (`INV-05`).
- **Selective Mutation Path (Modified `REDACT` / `ASK + REDACT` / Sanitized Injection):**
  - Only when `agentwall-redact` actually modifies at least one decoded `Value::String` leaf (`was_modified == true`, whether triggered by `PolicyEvaluation.redact_payload == true` or global `[redaction]`) or `[injection_guard]` (`sanitize_flagged_responses = true`) strips/quarantines a flagged span does `agentwall-mcp` mutate the parsed `serde_json::Value` in place (see [ADR 0001](./0001-linear-time-redaction-and-zero-redos.md)) and serialize compact single-line JSON (`serde_json::to_vec`, which escapes all newlines as `\n` so framing invariants can never be broken). If redaction returns `Err(RedactError::InputTooLarge)` (segment exceeding `max_scan_bytes`), `McpInspector` fails closed to `DENY` (`-32001`).
- **Fail-Closed Interception (`DENY`):**
  - **Client -> Server Request (has `id`):** Dropped before ever reaching the upstream MCP server (`INV-06`). `agentwall-mcp` immediately synthesizes a JSON-RPC 2.0 error response back to the client using the exact original `id` (preserving string vs. integer type) and implementation-defined server error codes in `-32000..-32099`:
    - `-32001`: Policy denied (`DENY` rule or default fail-closed deny).
    - `-32002`: Interactive approval denied, timed out, or headless/no-TTY fail-closed.
    - `-32003`: `tools/list` schema pin mismatch (rug-pull detected).
    - `-32004`: Tool poisoning / indirect prompt injection blocked by `[injection_guard]`.
    ```json
    {"jsonrpc":"2.0","id":42,"error":{"code":-32001,"message":"Blocked by agentwall policy","data":{"rule_id":"mcp-deny-secret-file-tool-args","decision":"deny","reason":"Protected credential path"}}}
    ```
  - **Notifications (no `id`):** Dropped on wire with an audit event; no response is synthesized (per JSON-RPC 2.0).
  - **Server -> Client Response Blocked:** Replaced with a synthesized JSON-RPC 2.0 error response carrying the correlated request `id` so the AI client never deadlocks waiting for a missing reply.
  - **JSON-RPC Batch Arrays:** Although MCP 2025-06-18 deprecated JSON-RPC batching, earlier MCP revisions (2025-03-26) allowed batch arrays. To prevent batch-smuggling bypasses, any JSON array frame is capped at a strict internal batch bound (64 elements) and every element is inspected individually through `McpInspector`, mixing forwarded elements and synthesized per-ID error elements cleanly (never allowing a benign first element to smuggle a blocked sibling).
- **Child `stderr` Isolation:** The upstream MCP server's `stderr` is forwarded strictly to `agentwall`'s own `stderr` (never `stdout`), optionally scrubbed through `agentwall-redact` when configured so server debug logs cannot leak secrets either.

### 2. Concurrent In-Flight Correlation & `tools/list` Schema Pinning

`McpInspector` maintains explicit per-session protocol state:

- **Bounded Bidirectional In-Flight Request Maps (`INV-06`):**
  - `client_in_flight: HashMap<RequestKey, InFlightRequest>` (capped at `[mcp].max_inflight_requests`, default `256`, with per-request eviction timeout `[mcp].request_timeout_seconds`, default `120`) tracks client-initiated requests (`tools/call`, `resources/read`, `prompts/get`, `tools/list`, etc.).
  - `RequestKey` explicitly distinguishes `RequestKey::Number(i64)` from `RequestKey::String(String)` so `"1"` and `1` can never collide.
  - When a server response arrives, `McpInspector` pops the matching `InFlightRequest`. When `[mcp].drop_unsolicited_responses = true` (default), responses carrying an unknown or duplicate `id` are dropped fail-closed and audit-logged (blocking response spoofing).
  - A separate `server_in_flight` map tracks server-initiated requests (e.g., `sampling/createMessage`, `roots/list`, `elicitation/create`) so server IDs cannot collide with client IDs; server-initiated requests are evaluated by policy (`ASK`/`DENY` by default for high-risk capabilities like `sampling/createMessage`).
- **`tools/list` SHA-256 Schema Pinning (Rug-Pull Protection, `INV-07`):**
  - Whenever a correlated `tools/list` response arrives, `McpInspector` canonicalizes each tool entry (`name`, `description`, `inputSchema`, `annotations`) using `agentwall-core::canonical_json` and computes `tool_hash = SHA-256(canonical_tool_json)`.
  - Each tool's description and schema strings are also passed through `agentwall-redact`'s `InjectionAnalyzer` (`tool_poisoning_action`, default `"deny"`) before forwarding.
  - Configured via `[mcp].tool_pinning`, `[mcp].tool_pin_store_path`, and `[mcp].on_tool_pin_mismatch`:
    - `pin_on_first_use` (default): First observed `tools/list` pins `(server_id, tool_name) -> tool_hash` in memory and in `tool_pin_store_path`. Any subsequent `tools/list` (for example after `notifications/tools/list_changed` or across runs) where an existing tool's hash changes triggers `on_tool_pin_mismatch` (`"deny"` with `-32003` default, or `"ask"` displaying a sanitized diff, or `"warn"`).
    - `require_pinned`: Validates every advertised tool against pre-approved SHA-256 pins in `tool_pin_store_path`; unpinned or mutated tools are denied fail-closed (`-32003`).
    - `warn`: Audit-logs schema mutations without blocking.
    - `off`: Disables schema pinning (explicit opt-out; not recommended).

### 3. Unified `McpInspector` Across Stdio, Streamable HTTP, and Legacy SSE

All transports act purely as framing adapters feeding the exact same `McpInspector` pipeline:

```text
  ┌──────────────────┐   ┌─────────────────────────┐   ┌────────────────────┐
  │ StdioTransport   │   │ StreamableHttpTransport │   │ LegacySseTransport │
  │ (stdin/stdout)   │   │ (POST /mcp + SSE resp)  │   │ (GET /sse + POST)  │
  └────────┬─────────┘   └────────────┬────────────┘   └─────────┬──────────┘
           └──────────────────────────┼──────────────────────────┘
                                      ▼
                    ┌───────────────────────────────────┐
                    │           McpInspector            │
                    │  • In-flight ID correlation       │
                    │  • Policy engine (agentwall-policy)│
                    │  • Redaction + injection guard    │
                    │  • tools/list SHA-256 pinning     │
                    │  • Async ApprovalHandler          │
                    │  • Pre-redacted AuditEvent sink   │
                    └─────────────────┬─────────────────┘
                                      ▼
        InspectOutcome::{ForwardRaw(Bytes), ForwardMutated(Vec<u8>), RespondError(Vec<u8>), Drop}
```

- **Streamable HTTP (`agentwall mcp --http`):** Acts as a local reverse proxy configured via `[mcp.http]` (`bind_address = "127.0.0.1:8787"` loopback default, `require_origin_check = true` against `allowed_origins` + `Host` header validation against DNS rebinding, `max_body_bytes = 16777216`), preserving `Mcp-Session-Id` and `MCP-Protocol-Version` headers, and supporting both single `application/json` responses and chunked `text/event-stream` responses by inspecting each SSE `data:` JSON-RPC event frame incrementally without buffering unbounded streams.
- **Legacy HTTP+SSE:** Proxies `GET /sse`, rewrites the server-advertised `event: endpoint` message URL so subsequent client `POST` calls route through `agentwall`'s listener, and passes every `POST` body and SSE `event: message` payload through `McpInspector`.

### 4. Out-of-Band Interactive TTY Approval & Headless Fallback (`agentwall-core` + `agentwall-cli`)

`agentwall-mcp` has zero dependency on `ratatui` or terminal I/O. It depends exclusively on the async `ApprovalHandler` trait defined in `agentwall-core::traits` and implemented by `TtyApprovalHandler` in `agentwall-cli`:

```rust
pub trait ApprovalHandler: Send + Sync {
    fn request_approval<'a>(
        &'a self,
        request: ApprovalRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ApprovalOutcome, ApprovalError>> + Send + 'a>>;
}
```

#### Interactive Controlling-Terminal Backend (`TtyApprovalHandler` in `agentwall-cli`)

- **Complete Isolation From `stdin`/`stdout`:**
  - **Unix (Linux & macOS):** Opens `/dev/tty` directly via `std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")`. `ratatui::backend::CrosstermBackend` writes exclusively to this `/dev/tty` handle, and `crossterm` automatically opens `/dev/tty` for raw-mode toggling and key-event reads whenever `stdin` is a pipe (`!isatty(0)`)—never touching fd 0 (`stdin`) or fd 1 (`stdout`).
  - **Windows:** Opens `CONOUT$` with both read and write access via `OpenOptions::new().read(true).write(true).open("CONOUT$")` (required because Win32 console queries such as `GetConsoleScreenBufferInfo` and `GetConsoleMode` used by `crossterm`/`ratatui` need `GENERIC_READ | GENERIC_WRITE`) for `ratatui::backend::CrosstermBackend` output, and relies on `crossterm`'s Win32 Console API reading directly from `CONIN$` (`ReadConsoleInputW`)—completely bypassing redirected `STD_INPUT_HANDLE` / `STD_OUTPUT_HANDLE` pipes carrying MCP JSON-RPC traffic.
  - Because `crossterm` encapsulates the underlying `termios` / Win32 Console syscalls safely, `agentwall-cli` remains strictly `#![forbid(unsafe_code)]`.
- **Serialized Non-Blocking Queue:** Concurrent `ASK` requests are serialized behind an async `tokio::sync::Mutex` (FIFO queue; the TUI header displays pending queue depth), and blocking TTY I/O runs on a dedicated `spawn_blocking` task so Tokio executor threads stay responsive for other in-flight `ALLOW`/`DENY` frames. An RAII `Drop` guard unconditionally restores terminal raw mode and exits the alternate screen buffer on decision, timeout, Ctrl-C, or error.
- **Mandatory ANSI & Control-Character Sanitization (Terminal Hijack Defense, `INV-10`):**
  - Controlled by `[approval].sanitize_terminal_escapes = true` (default), every untrusted string rendered inside the approval UI (server ID, tool name, arguments, target path, shell command, injection finding excerpt) MUST pass through `sanitize_for_terminal(&str)` before reaching `ratatui`:
    1. Strips all ANSI/VT100 escape sequences: CSI (`ESC [ ...`), OSC (`ESC ] ... BEL/ST` — blocking OSC 52 clipboard exfiltration and OSC 8 spoofed hyperlinks), DCS, APC, PM, and lone `ESC` (`0x1B`).
    2. Strips all C0 (`0x00..=0x1F`, converting `\t` to spaces and preserving only explicit `\n` line breaks inside bounded preview boxes), `DEL` (`0x7F`), and C1 (`0x80..=0x9F`) controls.
    3. Strips Unicode Bidi override/isolate characters (`U+202A..U+202E`, `U+2066..U+2069`) and zero-width / Tag invisibles (`U+200B..U+200F`, `U+2060`, `U+FEFF`, `U+E0000..U+E007F`) so an attacker cannot visually disguise destructive arguments inside the prompt (Trojan Source visual spoofing).
    4. Truncates oversized argument previews safely on UTF-8 char boundaries to `[approval].max_preview_bytes` (default `8192`) with an explicit byte-length indicator.
- **Operator Actions, High-Risk Friction & Timeout:** Displays matched rule ID, severity badge, target, secret-redacted + ANSI-sanitized payload preview, and countdown timer bound to `[approval].timeout_seconds` (default `60`). Operator options: `[a]` Allow once, `[s]` Allow for session when `[approval].allow_session_remember = true` (in-memory only, scoped strictly to the exact `(server_id, method, tool_name, rule_id)` tuple—never persisted to disk or global wildcard), `[d]` Deny. Rules tagged `severity = "high"` or `"critical"` enforce `[approval].require_confirmation_for_high_risk = true` (requiring explicit confirmation rather than a single stray keypress) to mitigate approval fatigue. Timeout expiry fails closed to `DENY` (`-32002`).

#### Headless & Detached-IDE Fallback (`[approval].tty_mode` & `[defaults].headless_ask_fallback`)

When no controlling terminal exists (e.g., `/dev/tty` returns `ENXIO`/`ENOENT` or Windows `CONIN$`/`CONOUT$` is unavailable because a GUI IDE spawned the MCP server detached, or in CI):

1. **Schema `version = 1` Modes (`[approval].tty_mode`):**
   - `"auto"` (default): Open `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows); if unavailable, apply `[defaults].headless_ask_fallback` (strictly validated as `"deny"` in schema `version = 1` per `INV-01`, synthesizing JSON-RPC `-32002` and emitting an audit record—never hanging and never silently failing open).
   - `"tty_only"`: Require a controlling TTY at startup; abort fail-closed if unavailable.
   - `"headless_deny"`: Never prompt interactively; treat every `ASK` deterministically as `DENY` (`-32002`).
2. **Extensible Local IPC Companion Backend (Phase 2+ Roadmap):** Because `McpInspector` depends only on `agentwall_core::traits::ApprovalHandler`, a future `IpcApprovalHandler` can listen on a user-only local endpoint—Unix Domain Socket (`0600` in `$XDG_RUNTIME_DIR/agentwall/` or `~/.agentwall/run/`) on Unix, or DACL-restricted Named Pipe (`\\.\pipe\agentwall-<sid>-<pid>`) on Windows—allowing an external terminal (`agentwall approve`) or companion tray GUI to answer `ASK` prompts for detached IDE sessions under the exact same fail-closed timeout semantics.

---

## Consequences

### Positive

- **Zero Wire Regression on `ALLOW`:** Byte-exact forwarding ensures compatibility with strict or experimental MCP clients/servers and keeps proxy overhead well under `<1 ms` p99.
- **OOM & Protocol Attack Resilience:** Hard frame-size caps, in-flight request limits, unsolicited response drops, and `tools/list` SHA-256 pinning close the primary MCP protocol attack vectors.
- **Stdio & Terminal Safety:** Direct `/dev/tty` and `CONIN$`/`CONOUT$` routing eliminates stdout stream corruption, while mandatory ANSI/Bidi sanitization prevents malicious payloads from hijacking the operator's terminal.
- **Transport Parity:** A single `McpInspector` guarantees identical security posture across Stdio, Streamable HTTP, and legacy SSE.

### Negative & Tradeoffs

- **Peak Per-Frame Memory Overhead:** Keeping `raw_bytes` alongside parsed `serde_json::Value` temporarily holds roughly $2\times$–$3\times$ the frame size in memory during inspection (dropped immediately on forward). Capping `max_frame_bytes` at `16 MiB` default bounds worst-case memory predictably.
- **Detached GUI IDE Friction Until Companion IPC Lands:** Users running `agentwall mcp` inside detached GUI IDEs without a controlling terminal will have `ASK` rules fail closed to `DENY` unless they configure explicit `ALLOW`/`DENY`/`REDACT` rules or attach the planned companion approver. We accept this tradeoff strictly over failing open.
- **SSE Event Granularity:** For Streamable HTTP / legacy SSE responses, `McpInspector` must buffer each individual SSE `data:` event (bounded by `max_frame_bytes`) before forwarding it, introducing sub-millisecond per-event buffering latency rather than byte-by-byte streaming.

---

## Verification Criteria

All criteria below are mandatory for `agentwall-mcp` and `agentwall-cli` approval integration:

1. **Byte-Exact Passthrough Golden Tests:**
   - Corpus of valid MCP JSON-RPC 2.0 frames containing unusual key orderings, arbitrary whitespace, scientific-notation numbers, Unicode strings, and unknown MCP extension fields must exit the proxy **byte-for-byte identical** when evaluated as `ALLOW`.
2. **Adversarial Framing & DoS Tests:**
   - Streaming `max_frame_bytes + 1` bytes without `\n`, JSON nesting deeper than `max_json_depth` (`64`), embedded NUL bytes, invalid UTF-8 sequences, truncated JSON, oversized JSON-RPC batches, and flooding `> max_inflight_requests` (`256`) pipelined requests must fail closed cleanly with zero OOMs and zero panics.
3. **Concurrency, ID Typing, and Rug-Pull Tests:**
   - Out-of-order concurrent responses matched accurately by request `id`, explicitly testing `"1"` (string) vs. `1` (integer) non-collision and dropping unsolicited unknown-ID responses.
   - Mid-session `notifications/tools/list_changed` followed by a mutated `tools/list` description or `inputSchema` must trigger a SHA-256 pin mismatch, emit JSON-RPC error `-32003`, and prevent the mutated tool definition from reaching the client.
4. **Multi-Transport Parity Suite:**
   - Run the same policy (`ALLOW`, `ASK`, `DENY`, `REDACT`), redaction, injection-guard, and tool-pinning test matrix across Stdio, Streamable HTTP, and Legacy SSE transports, asserting identical decisions, JSON-RPC error codes, and audit records.
5. **Stdio Isolation, ANSI Sanitization, and Headless Fallback Tests:**
   - PTY-backed integration test (Unix) verifying `stdout` emits exclusively valid JSON-RPC 2.0 lines while an interactive `ASK` prompt renders and receives keystrokes over `/dev/tty`; console-handle isolation test on Windows verifying `CONOUT$`/`CONIN$` separation from redirected `stdout`/`stdin`.
   - Unit and `proptest` tests confirming `sanitize_for_terminal` strips every `ESC` (`0x1B`), CSI, OSC 52/OSC 8, C0/C1 control byte, zero-width char, Unicode Tag char, and Bidi override.
   - Detached / no-TTY test verifying immediate fail-closed `DENY` (`-32002`) without blocking, plus timeout expiry test verifying fail-closed `DENY` and clean terminal restoration.
