# ADR 0001: Linear-Time Secret Redaction, Zero-ReDoS Guarantees, and Bounded Injection Heuristics

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** `agentwall` Architecture & Security Team
- **Owning Crate(s):** `agentwall-redact` (domain types in `agentwall-core`, rule config in `agentwall-policy`)
- **Related Documents:** [ARCHITECTURE.md](../ARCHITECTURE.md), [THREAT_MODEL.md](../../THREAT_MODEL.md), [agentwall.toml](../../examples/agentwall.toml), [ADR 0002](./0002-transparent-mcp-framing-and-tty-approval.md), [ADR 0003](./0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md)

---

## Context

`agentwall` operates inline on the critical path of local AI coding agent sessions: every Model Context Protocol (MCP) request and response (`tools/call`, `resources/read`, `prompts/get`, `tools/list`), every `agentwall redact` invocation, and every pre-persistence audit record passes through `agentwall-redact`.

Two adversarial content-inspection problems must be solved within a tight overall proxy latency budget (`<1 ms` p99 proxy overhead on typical frames) and under a hostile threat model:

1. **Secret & PII Redaction (Bidirectional + Pre-Audit):** Outbound tool arguments may accidentally carry developer secrets (cloud keys, LLM API keys, GitHub tokens, JWTs, PEM private keys, database URIs, payment card numbers), while inbound tool/resource responses may expose credentials from local files or remote systems. Furthermore, as established in [ADR 0003](./0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md), all secrets must be redacted *before* audit events are serialized and written to SQLite so the audit log never becomes a plaintext credential vault.
2. **Tool Poisoning & Indirect Prompt Injection Analysis:** Untrusted MCP servers can embed malicious instructions inside `tools/list` descriptions, schema metadata, or `tools/call` / `resources/read` payloads—frequently obfuscated with Unicode homoglyphs, zero-width characters, bidirectional overrides, or invisible Unicode Tag characters (`U+E0000..U+E007F`).

Because an attacker controls the full contents of MCP responses (up to the bounded frame cap of 16 MiB by default; see [ADR 0002](./0002-transparent-mcp-framing-and-tty-approval.md)), the scanning engine itself is an attack surface. A single backtracking regular expression with super-linear worst-case complexity ($O(2^n)$) would enable trivial Regular Expression Denial of Service (ReDoS), allowing a malicious MCP server to freeze the proxy, stall Tokio worker threads, or exhaust host CPU. Conversely, adding a backtracking step limit introduces a silent *fail-open* bypass: an attacker can pad an input to exhaust the step budget and smuggle real secrets past the redactor.

---

## Decision Drivers

1. **Guaranteed Worst-Case Linear Complexity:** Every built-in and user-configured pattern must run in guaranteed linear time $O(m \cdot n)$ (where $m$ is automaton/pattern size and $n$ is input byte length), with zero exponential backtracking and zero step-limit fail-open bypasses.
2. **Sub-Millisecond Hot-Path Latency:** Typical MCP frames (1–64 KiB) must be inspected well inside the `<1 ms` p99 proxy budget without GPU dependencies, model downloads, or external network hops.
3. **Pure Rust & Memory Safety:** `agentwall-redact` must compile under the workspace `#![forbid(unsafe_code)]` lint (Rust Edition 2024, MSRV 1.85.0), avoiding C FFI regex engines and memory-unsafe parsers.
4. **Deterministic, Idempotent, Auditable Replacement:** Redacted values must use the canonical token format `[REDACTED:<KIND>:<8-hex-sha256>]` so operators can correlate repeated occurrences of the same secret across logs without storing secret material, and re-running redaction must be strictly idempotent.
5. **High Signal-to-Noise Ratio on Developer Codebases:** Coding agents routinely inspect git SHA-1/SHA-256 commits, UUIDs, SRI hashes (`sha512-...`), lockfiles, and base64 assets. Naive high-entropy scanning would generate crippling false positives.
6. **Honest Security Boundaries for Prompt Injection:** Heuristic detection must be fast, normalized against common textual obfuscations, and documented candidly as defense-in-depth rather than a complete semantic NLP oracle.

---

## Considered Options

### Option 1: Backtracking Regex Engines (`fancy-regex`, PCRE2, Oniguruma)

- **Pros:** Supports lookahead/lookbehind assertions and backreferences natively, making it trivial to copy off-the-shelf secret-scanning rule packs (e.g., Gitleaks/TruffleHog PCRE expressions) verbatim.
- **Cons:**
  - Fundamentally vulnerable to catastrophic backtracking ($O(2^n)$ worst-case runtime) on adversarial inputs—especially when users add custom patterns in `agentwall.toml`.
  - Mitigating ReDoS via PCRE match/backtrack step limits converts a DoS bug into a **fail-open security bypass** (padding exhausts the budget before the real secret is reached).
  - PCRE2/Oniguruma require C FFI bindings, expanding the trusted computing base and undermining pure-Rust `#![forbid(unsafe_code)]` guarantees.

### Option 2: ML / Local LLM Guardrail Classifiers on the Hot Path

- **Pros:** Higher recall on paraphrased indirect prompt injections and unstructured natural-language PII (names, street addresses).
- **Cons:**
  - Violates the `<1 ms` p99 latency budget by 1–3 orders of magnitude (10–500 ms per frame on CPU, plus cold-start model load latency).
  - Breaks the local-first single-binary distribution model (requires multi-hundred-MB ONNX/GGUF weights or external API calls that themselves risk leaking sensitive code).
  - Non-deterministic failure modes and still bypassable via adversarial prompt suffixes.

### Option 3 (Chosen): Multi-Stage Linear-Time Deterministic Pipeline (`aho-corasick` + Finite-Automata `regex` + Deterministic Rust Post-Validators + Bounded Normalized Injection Heuristics)

- **Pros:**
  - Mathematically bounded linear-time execution with zero backtracking across both built-in detectors and user-configured rules.
  - Pure Rust (`#![forbid(unsafe_code)]`), single static binary, zero external runtime weights.
  - Fast-path literal prefiltering keeps clean-frame overhead in the tens of microseconds.
  - Deterministic post-validators (Luhn, JOSE/JWT decoding, context-aware Shannon entropy, allowlists) achieve high precision without regex lookaround hacks.
- **Cons:**
  - No regex lookaround or backreferences; boundary checks and surrounding context matching must be implemented explicitly in Rust code, and user-defined custom patterns in `agentwall.toml` are restricted to `regex` syntax.
  - Static linear heuristics for prompt injection cannot detect purely semantic or creatively paraphrased instructions.

---

## Decision

We adopt **Option 3** for `agentwall-redact`. All secret detection, PII redaction, and prompt-injection/tool-poisoning analysis runs through a strictly linear-time, deterministic, `#![forbid(unsafe_code)]` pipeline.

### 1. Four-Stage Secret & PII Redaction Pipeline

```text
Input (&str or decoded JSON string leaf)
  │
  ▼ Stage 1: Fast Prefilter (aho-corasick)
  │  Literal key prefixes + secret context cues -> skip irrelevant detectors
  ▼ Stage 2: Finite-Automata Candidate Extraction (regex / RegexSet)
  │  Thompson NFA / Lazy DFA / PikeVM -> strictly O(m * n), zero backtracking
  ▼ Stage 3: Deterministic Rust Post-Validators
  │  Boundary windows, prefix/structure checks, JWT decode, Luhn, context-aware entropy, allowlists
  ▼ Stage 4: Span Resolution & Canonical Replacement
     Deterministic overlap resolution -> [REDACTED:<KIND>:<8-hex-sha256>]
```

#### Stage 1: Multi-Pattern Prefilter (`aho-corasick`)

A compiled `AhoCorasick` automaton (Teddy / DFA) scans the input in a single SIMD-accelerated linear pass for:

- **High-signal literal prefixes:** `AKIA`, `ASIA`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `sk-`, `sk-ant-`, `sk_live_`, `rk_live_`, `AIza`, `eyJ`, `-----BEGIN `, `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `npm_`, `hf_`, `postgres://`, `postgresql://`, `mysql://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`.
- **Context-assignment cues (ASCII case-insensitive):** `secret`, `token`, `api_key`, `apikey`, `password`, `passwd`, `pwd`, `authorization`, `bearer`, `private_key`, `access_key`, `client_secret`, `credential`.

If neither a structured prefix anchor nor a contextual/digit candidate is present, heavyweight validators are bypassed cleanly—preserving sub-100 µs latency on ordinary source code and JSON payloads.

#### Stage 2: Finite-Automata Matching (`regex` / `regex::RegexSet`)

- `agentwall-redact` uses Rust's `regex` crate exclusively (never `fancy-regex` or PCRE2). Every pattern executes via finite automata with guaranteed linear worst-case time $O(m \cdot n)$ and zero backtracking (`INV-03`).
- User-defined custom patterns under `[[redaction.custom_rules]]` in `agentwall.toml` (`version = 1`) are compiled with the exact same `regex::RegexBuilder` and bounded with explicit `size_limit` and `dfa_size_limit` caps configured via `[redaction].max_regex_size_bytes` (default `10 MiB`). Per-segment input length is bounded by `[redaction].max_scan_bytes` (default `4 MiB`); any input exceeding `max_scan_bytes` returns `Err(RedactError::InputTooLarge)` and **fails closed** (`DENY` per `INV-01`)—`agentwall-redact` NEVER silently truncates or forwards unscanned tail bytes (closing padding-bypass attacks inside `16 MiB` MCP frames). Patterns using lookaround or backreferences, or exceeding automaton compilation limits, fail closed at config load / `agentwall policy check` with an actionable diagnostic explaining the zero-ReDoS constraint.
- **Compensating for Missing Lookaround & Backreferences:** Instead of regex lookbehinds/lookaheads (`(?<![A-Za-z0-9_])`), `regex` captures candidate spans and Rust code performs $O(1)$ boundary validation on the preceding/following Unicode scalar value and inspects a bounded context window (e.g., $\pm 64$ bytes snapped to valid UTF-8 char boundaries) for delimiters (`=`, `:`, JSON quotes) and enclosing key names.

#### Stage 3: Deterministic Post-Validators

Every built-in detector combines a linear candidate matcher with a deterministic validator to eliminate false positives:

| Detector Kind (`<KIND>`) | Candidate Pattern / Anchor | Deterministic Post-Validation |
|---|---|---|
| `AWS_ACCESS_KEY` | `(?:AKIA\|ASIA)[0-9A-Z]{16}` | Boundary check (not embedded inside longer alphanumeric identifier). |
| `AWS_SECRET_KEY` | 40-char `[A-Za-z0-9/+=]{40}` | Requires AWS/secret context cue in bounded window + Shannon entropy floor + path-like string exclusion. |
| `GCP_API_KEY` | `AIza[0-9A-Za-z\-_]{35}` | Exact 39-char length + identifier boundary check. |
| `GITHUB_TOKEN` | `gh[pousr]_[A-Za-z0-9]{36}` / `github_pat_[A-Za-z0-9_]{82}` | Exact length, boundary check, and base62/CRC32 suffix check where applicable on modern GitHub token formats. |
| `OPENAI_KEY` | `sk-(?:proj-\|svcacct-\|admin-)?[A-Za-z0-9_-]{20,}` | Prefix/segment shape check + entropy floor to reject placeholder strings like `sk-test-placeholder-123456`. |
| `ANTHROPIC_KEY` | `sk-ant-(?:api03\|admin01)-[A-Za-z0-9_-]{20,}` | Exact prefix + minimum length + boundary check. |
| `SLACK_TOKEN` | `xox[baprs]-[0-9A-Za-z-]{10,}` | Exact Slack prefix/segment structure + boundary check. |
| `STRIPE_KEY` | `(?:sk\|rk)_live_[0-9a-zA-Z]{24,}` | Live-key prefix check (excluding `pk_live_` public keys and test placeholders) + entropy floor. |
| `JWT` | `eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*` | Base64url-decode header and payload segments; verify valid JSON objects containing standard JOSE keys (`alg` in header; object payload). Rejects arbitrary dot-separated base64 strings. |
| `PRIVATE_KEY` | `-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----` ... `-----END ...-----` | Bounded span scan (capped at 16 KiB per block so an unclosed `BEGIN` marker cannot swallow an entire document) + base64 body validation (`[redaction.detectors].private_keys_pem`). |
| `DATABASE_URL` | `(?:postgres(?:ql)?\|mysql\|mongodb(?:\+srv)?\|redis(?:s)?)://...` | Extracts and validates non-empty `userinfo` (`user:password@host`), redacting the credential segment or full URI (`[redaction.detectors].database_urls`). |
| `BEARER_TOKEN` | `(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._~+/-]{20,}` | Header/context check + minimum length and entropy floor (`[redaction.detectors].generic_bearer_tokens`). |
| `CREDIT_CARD` | 13–19 digits with optional uniform `-` or space separators | (1) Known IIN/BIN prefix and length table (Visa, Mastercard, Amex, Discover, JCB, Diners), (2) **Luhn mod-10 checksum**, (3) identifier/version/timestamp boundary suppression (`[redaction.detectors].credit_cards_luhn`). |
| `SSN_US` | `\b\d{3}-\d{2}-\d{4}\b` (opt-in: `ssn_us = false` default) | Area/group/serial SSA validity bounds + SSN context window check to prevent false positives on numeric IDs. |
| `HIGH_ENTROPY_SECRET` | Linear-tokenized values (`min_length = 20`, `max_length = 256`) | **Context-aware Shannon entropy** (`[redaction.entropy]`, see below). |

**Context-Aware Shannon Entropy Rules (`[redaction.entropy]`):**

- Computes base-2 Shannon entropy $H(X) = -\sum_{i} p_i \log_2 p_i$ only on candidate tokens occurring within a secret assignment context (`require_secret_context = true`, `context_window_bytes = 64` around `=`, `:`, or `Bearer ` next to a context cue from Stage 1, or as the value of a sensitive JSON/env key). It NEVER blindly scans arbitrary prose or source identifiers.
- Applies character-set-stratified thresholds (configurable in `[redaction.entropy]`):
  - Hexadecimal alphabet (`[0-9a-fA-F]`): default `hex_threshold = 3.2` bits/char (minimum length 32).
  - Base64 / mixed alphanumeric-symbol alphabet: default `base64_threshold = 4.5` bits/char (default `min_length = 20`, `max_length = 256`).
- Applies built-in and user-configured allowlist filters (`[redaction.allowlist]`: `literal_values`, `regexes`, `path_globs`) before emitting a match:
  - RFC 4122 UUIDs (`8-4-4-4-12`),
  - Git commit SHAs (40/64 hex chars outside explicit secret assignment keys),
  - Subresource Integrity / package lock hashes (`sha256-...`, `sha512-...`),
  - Plain filesystem paths and credential-free URLs,
  - Known documentation fixtures (`AKIAIOSFODNN7EXAMPLE`) and custom allowlist entries compiled with finite-automata `regex` / `globset`.

#### Stage 4: Span Resolution, Canonical Token Format, and JSON-Safe Traversal

1. **Deterministic Overlap Resolution:** All validated spans `(start, end, kind, priority)` are sorted by `(start ASC, len DESC, priority ASC)`. Overlapping spans are resolved deterministically by preferring higher-specificity structured detectors over generic `HIGH_ENTROPY_SECRET` matches and preferring the outermost covering span on ties so no raw secret fragment can survive an overlap.
2. **Canonical Token Format (`INV-04`):** Validated fail-closed in schema `version = 1` (`[redaction].token_format == "[REDACTED:{kind}:{sha256_8}]"`), every resolved span is replaced with:
   ```text
   [REDACTED:<KIND>:<8-hex-sha256>]
   ```
   where `<KIND>` is the uppercase detector identifier (e.g., `AWS_ACCESS_KEY`, `GITHUB_TOKEN`, `OPENAI_KEY`, `PRIVATE_KEY`, `JWT`, `CREDIT_CARD`, `HIGH_ENTROPY_SECRET`, or `CUSTOM_<KIND>` derived from validated `[[redaction.custom_rules]].kind` matching `^[A-Z][A-Z0-9_]{1,48}$`) and `<8-hex-sha256>` is the lowercase first 8 hexadecimal characters (32 bits) of `SHA-256(raw_secret_bytes)`—or `SHA-256(salt || "\0" || raw_secret_bytes)` when `[redaction].hash_salt_env` (e.g., `AGENTWALL_REDACT_SALT`) is configured in the host environment.
3. **Strict Idempotency Invariant (`INV-04`):** Existing canonical redaction tokens matching `\[REDACTED:[A-Z0-9_]+:[0-9a-f]{8}\]` are recognized and masked out prior to scanning/entropy scoring, guaranteeing `redact(redact(s)) == redact(s)` for all UTF-8 strings `s`.
4. **JSON Leaf Traversal (Closing `\uXXXX` Escape Evasion):** When invoked from `agentwall-mcp` on JSON-RPC payloads, redaction operates on decoded `serde_json::Value::String` leaves (recursively traversing arrays and objects up to `[mcp].max_json_depth`, default 64) rather than raw JSON wire bytes. This prevents attackers from hiding a secret using JSON Unicode escapes (e.g., `"\u0041KIA..."`) and guarantees that replacement tokens can never corrupt JSON string escaping.

### 2. Bounded Tool Poisoning & Indirect Prompt Injection Heuristic Layer (`InjectionAnalyzer`)

Enabled and configured via `[injection_guard]` in `agentwall.toml` (`mode = "off" | "heuristic"`, `sensitivity = "low" | "balanced" | "high"`), `agentwall-redact` exposes `InjectionAnalyzer::analyze(text, surface) -> Result<InjectionReport, RedactError>` distinguishing `ToolDescription` (`tools/list` metadata) from `ToolOutput` / `ResourceContent` (inbound `tools/call`, `resources/read`, `prompts/get` payloads):

1. **Single-Pass Linear Pre-Normalization (Fail-Closed Length Bound):**
   - Enforces `[redaction].max_scan_bytes` (default `4 MiB`) per input segment before normalization; inputs exceeding `max_scan_bytes` return `Err(RedactError::InputTooLarge)` and fail closed (`DENY` per `INV-01`) rather than silently truncating and skipping unscanned tail text.
   - **Invisible & Bidi Stripping + Scoring (`strip_invisible_unicode = true`):** Strips and counts zero-width characters (`U+200B..U+200F`, `U+2060`, `U+FEFF`), Unicode Tag characters (`U+E0000..U+E007F`, commonly abused for invisible prompt smuggling), and Bidi control overrides (`U+202A..U+202E`, `U+2066..U+2069`). Exceeding a low threshold of Tag or Bidi control characters in tool metadata is itself emitted as a high-severity `OBFUSCATION_INVISIBLE_CHARS` signal.
   - **Bounded Homoglyph / Confusable Folding:** Applies bounded NFKC normalization and a static ASCII-confusable lookup table (covering common Cyrillic, Greek, and Mathematical Alphanumeric lookalikes) plus ASCII whitespace collapsing and lowercasing in a single linear pass.
2. **Linear Signature & Structural Scanning:**
   - Runs a precompiled `AhoCorasick` + `RegexSet` (plus optional `[injection_guard].custom_patterns`) over the normalized buffer to detect:
     - Instruction override directives (`ignore previous instructions`, `disregard all prior rules`, `you are now in developer mode`),
     - Tool-poisoning hidden tags and covert instructions (`<IMPORTANT>`, `<SYSTEM>`, HTML comments `<!-- ... -->` inside `tools/list` descriptions, directives instructing the agent to read `~/.ssh`, `~/.aws`, `.env`, or conceal actions from the user),
     - Role/chat-template spoofing tokens (`<|im_start|>`, `<|system|>`, `[INST]`, `### System:`).
3. **Policy Integration:** Findings are returned as structured `InjectionReport` / `InjectionSignal` items (rule ID, category, severity, sanitized excerpt) so `agentwall-mcp` can enforce `[injection_guard].tool_poisoning_action` (default `"deny"`) and `[injection_guard].response_injection_action` (default `"ask"`), and strip/quarantine matched directive spans when `sanitize_flagged_responses = true`.
4. **Explicit Disclaimer on Heuristic Limits:** Static linear heuristics are **strictly defense-in-depth**. They WILL NOT catch purely semantic, paraphrased, multi-turn, or novelly encoded indirect prompt injections, and they may occasionally trigger on legitimate security documentation or benchmark corpora. `agentwall` never relies on `[injection_guard]` as a standalone security boundary; hard containment comes from deterministic fail-closed policy rules (`DENY`/`ASK` on sensitive tools/paths/commands), `tools/list` SHA-256 schema pinning ([ADR 0002](./0002-transparent-mcp-framing-and-tty-approval.md)), outbound secret redaction, and OS sandboxing ([ADR 0003](./0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md)).

---

## Consequences

### Positive

- **Provable ReDoS Immunity:** Finite-automata matching eliminates an entire class of denial-of-service and step-limit bypass vulnerabilities across both built-in and user-configured rules.
- **Predictable Latency:** Sub-millisecond scanning on typical frames leaves comfortable headroom inside the `<1 ms` p99 proxy target with zero model-loading overhead.
- **Memory-Safe Single Binary:** Pure Rust implementation under `#![forbid(unsafe_code)]` with zero C dependencies or external ML runtimes.
- **Audit & Debugging Ergonomics:** `[REDACTED:<KIND>:<8-hex-sha256>]` enables operators to trace whether the exact same credential appeared across multiple requests without persisting plaintext secrets, while JSON-leaf traversal closes Unicode-escape smuggling.

### Negative & Tradeoffs

- **No Regex Lookaround or Backreferences in Custom Rules:** Users migrating complex PCRE patterns from other tools into `agentwall.toml` must express them in finite-automata `regex` syntax (or rely on `agentwall`'s structured boundary/context options). We mitigate this with clear compile-time diagnostics in `agentwall policy check`.
- **Unsalted vs. Salted 32-Bit SHA-256 Prefix Tradeoff:** When `[redaction].hash_salt_env` is unset, `<8-hex-sha256>` is deterministic and unsalted—enabling cross-session correlation, but allowing an attacker with access to audit logs to narrow low-entropy formats (such as 16-digit PANs with known BIN prefixes) offline. Operators handling regulated PII should set `hash_salt_env = "AGENTWALL_REDACT_SALT"` (never committed in `agentwall.toml`) so `format_redaction_token` computes `SHA-256(salt || "\0" || raw_bytes)` while preserving the exact `[REDACTED:<KIND>:<8-hex-sha256>]` token contract.
- **Heuristic False Positives / False Negatives on Injection Detection:** Security researchers editing prompt-injection test fixtures may hit heuristic alerts; `[injection_guard]` supports configurable `sensitivity` (`"low" | "balanced" | "high"`) and per-surface actions (`"allow" | "ask" | "deny" | "redact"`) to tune workflow friction without weakening hard policy controls.
- **Transient Secret Lifetime in Memory:** Matched raw secret slices exist temporarily in process memory during frame inspection. Sensitive buffers are never logged to `tracing` or `stderr`, and transient copies should be minimized (and cleared via `zeroize` where owned copies are allocated).

---

## Verification Criteria

All criteria below are mandatory merge/release gates for `agentwall-redact`:

1. **Adversarial ReDoS Regression Suite:**
   - Dedicated integration test corpus containing classic backtracking triggers (`(a+)+$`, overlapping alternations), repeated near-miss AWS/GitHub/JWT/PEM/PAN prefixes, unclosed `-----BEGIN PRIVATE KEY-----` headers spanning megabytes, and dense Unicode Tag/homoglyph payloads.
   - Verify strictly linear runtime scaling across `16 KiB`, `160 KiB`, and `1.6 MiB` inputs (no super-linear blowup), confirm `16 MiB` worst-case frame tests (exercising multi-field JSON frames where each field is $\le 4\text{ MiB}$, or an explicit `max_scan_bytes = 16 MiB` configuration) complete cleanly within bounded memory, and verify any single segment exceeding `max_scan_bytes` returns `Err(RedactError::InputTooLarge)` fail-closed (never forwarding unscanned tail bytes).
2. **Property-Based Tests (`proptest`):**
   - *Panic freedom:* Arbitrary UTF-8 strings (including control chars, RTL overrides, astral-plane Tag chars, and mixed invalid base64) never panic.
   - *Idempotency:* `redact(redact(s)) == redact(s)` holds for all generated inputs, including strings containing pre-existing `[REDACTED:...]` tokens and adjacent/overlapping secrets.
   - *Non-leakage:* Generated synthetic valid secrets (AWS, GCP, GitHub, OpenAI, Anthropic, valid-JSON JWTs, PEM blocks, Luhn-valid PANs) embedded in arbitrary text or JSON-escaped strings (`\uXXXX`) must never appear verbatim in redacted output.
   - *UTF-8 & JSON integrity:* Redaction never splits multi-byte UTF-8 characters and JSON-value redaction always produces valid re-serialized JSON.
3. **Continuous Fuzzing (`cargo-fuzz` / `libFuzzer`):**
   - Four fuzz targets maintained in `fuzz/`:
     - `fuzz_redact_text`
     - `fuzz_redact_json_value`
     - `fuzz_luhn_and_entropy`
     - `fuzz_injection_normalize_and_scan`
   - Zero panics, zero OOMs, and bounded execution time per input across nightly/CI smoke runs.
4. **Latency & Throughput Benchmarks (Criterion):**
   - `4 KiB` clean MCP JSON frame: `< 50 µs` p99.
   - `64 KiB` mixed code + embedded secrets payload: `< 350 µs` p99 (preserving the `< 1 ms` end-to-end proxy p99 budget).
   - `16 MiB` adversarial multi-field frame (or single segment with explicit `max_scan_bytes = 16 MiB`): linear scaling with minimum sustained throughput `>= 50 MB/s` on standard developer hardware.
5. **Compile-Time Safety & Schema Checks:**
   - `#![forbid(unsafe_code)]` enforced at crate root.
   - Config validation tests confirm `regex` lookaround patterns (`(?=...)`, `(?<=...)`) in `agentwall.toml` fail closed at load time with explicit error messages.
