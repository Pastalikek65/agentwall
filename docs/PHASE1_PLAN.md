# `agentwall` Phase 1 Implementation Plan

> **Status:** Phase 0 Planning Blueprint (Ready for Phase 1 Execution)
> **Toolchain:** Rust Edition **2024** | MSRV **1.85.0**
> **Governing Specs:** [ARCHITECTURE.md](ARCHITECTURE.md) | [THREAT_MODEL.md](../THREAT_MODEL.md) | [examples/agentwall.toml](../examples/agentwall.toml) | [ADR-0001](adr/0001-linear-time-redaction-and-zero-redos.md) | [ADR-0003](adr/0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md)

## 1. Phase 1 Scope & Boundaries

Phase 1 delivers the **foundational core, policy engine, zero-ReDoS redactor, injection heuristic analyzer, and immediately runnable CLI verification commands** inside the full 6-crate Cargo workspace.

### Included in Phase 1

1. **Workspace Scaffolding (All 6 Crates Registered):**
   - Root `Cargo.toml` declaring all 6 workspace members (`agentwall-core`, `agentwall-policy`, `agentwall-redact`, `agentwall-mcp`, `agentwall-sandbox`, `agentwall-cli`), Edition 2024, MSRV `1.85.0`, shared dependency pins, and strict compiler/Clippy lints.
   - `agentwall-mcp` and `agentwall-sandbox` are created as **minimal zero-logic skeleton crates** (`Cargo.toml` + `src/lib.rs` with crate-level `#![forbid(unsafe_code)]` / lint headers and module overview docstrings) so the workspace DAG and `cargo test --workspace` are stable from Commit 1 with zero restructuring churn in Phases 2–5.
2. **`agentwall-core` (Complete Phase 1 Foundation):**
   - Core domain types: `Decision` (`Allow | Redact | Ask | Deny`), `Action`, `Target`, `PolicyEvaluation`, `RuleMatch`, `AuditEvent`, `HashChainRecord`, plus async trait contracts (`ApprovalHandler`, `AuditSink`) used by later phases.
   - Canonical RFC 8785-inspired deterministic JSON serializer (`canonical_json`).
   - SHA-256 hash-chain primitives (`GENESIS_HASH`, `compute_payload_hash`, `compute_entry_hash`, `verify_chain`).
   - Lexical path and command normalization helpers (`normalize_path`, `normalize_command_name`).
   - Structured `thiserror` error types (`CoreError`, `ChainError`).
3. **`agentwall-policy` (Complete Phase 1 Engine):**
   - Declarative `agentwall.toml` (`version = 1`) schema definitions with `#[serde(deny_unknown_fields)]` covering all sections of [examples/agentwall.toml](../examples/agentwall.toml).
   - Strict semantic validator (`version == 1`, unique rule IDs, valid regex/glob compilation budgets, valid entropy thresholds, non-empty match selectors).
   - Pre-compiled linear-time matchers (`regex` with `size_limit`/`dfa_size_limit`, `globset`, exact/prefix matchers, normalized path matchers).
   - Deterministic fail-closed `PolicyEngine` implementing Deny-overrides precedence (`Deny > Ask > Redact > Allow`), additive `redact_payload` combination semantics, full matched-rule traces, and fail-closed default fallback.
4. **`agentwall-redact` (Complete Phase 1 Scanner & Heuristic Analyzer):**
   - Zero-ReDoS secret & PII scanner/redactor built on `aho-corasick` prefiltering + finite-automata `regex` + Luhn credit-card validator + context-aware Shannon entropy scanner.
   - Deterministic redaction token generator `[REDACTED:<KIND>:<8-hex-sha256>]` with strict idempotency (tokens never re-trigger detectors).
   - Tool Poisoning & Indirect Prompt Injection heuristic analyzer with pre-scan Unicode normalization (zero-width/invisible character stripping, BiDi control detection, basic homoglyph folding) and structured severity/category signals.
5. **`agentwall-cli` (Minimal Runnable Phase 1 Subcommands):**
   - `agentwall policy check <path> [--json]` — Parses, strictly validates, and compiles any `agentwall.toml`, printing a concise human or JSON diagnostic report and exiting `0` on valid or `2` on schema/validation failure.
   - `agentwall redact [--config <path>] [--input <path>] [--json] [--check-injection] [--fail-on-findings]` — Dry-run redaction and injection analysis over `stdin` or a file, printing redacted output (or structured JSON report with findings and spans) so operators and CI pipelines can test policies and detectors immediately.

### Explicitly Deferred to Phases 2–5

- **Phase 2 (`agentwall-mcp`):** Transparent Stdio & Streamable HTTP/SSE MCP security proxy, tool-level RBAC, `tools/list` schema pinning, response sanitization, and end-to-end proxy tests.
- **Phase 3 (`agentwall-cli`):** Tamper-evident SQLite WAL hash-chain audit store (`agentwall audit verify|export|stats`) and `ratatui` controlling-TTY interactive approval TUI (`/dev/tty`, `CONIN$`/`CONOUT$`).
- **Phase 4 (`agentwall-sandbox` & `agentwall-cli`):** Shell AST tokenizer/evaluator, cross-platform OS sandbox backends (Linux `bwrap`/Landlock, macOS Seatbelt, Windows Job Objects) via `agentwall run`, and 1-line preset scaffolding (`agentwall init --preset ...`).
- **Phase 5 (Benchmarks, Fuzzing & Release):** Criterion benchmarks (`< 1 ms` proxy overhead), `cargo-fuzz` targets, GitHub Actions CI + `cargo-dist` release automation, `vhs` demo GIF, social preview, and launch kit.

---

## 2. Ordered Atomic Commit Plan

Phase 1 is executed in **8 atomic Conventional Commits**. Every commit leaves the entire workspace formatted, Clippy-clean (`-D warnings`), and passing `cargo test --workspace`.

| # | Conventional Commit Message | Files Created / Modified | Verification Gate for Commit |
| :--- | :--- | :--- | :--- |
| **1** | `chore(workspace): scaffold 6-crate Cargo workspace, lints, and formatting config` | `Cargo.toml`, `rustfmt.toml`, `.gitignore`, `crates/agentwall-{core,policy,redact,mcp,sandbox,cli}/Cargo.toml`, minimal `src/lib.rs` / `src/main.rs` | `cargo check --workspace --all-targets` & `cargo clippy --workspace --all-targets -- -D warnings` pass cleanly |
| **2** | `feat(core): implement domain types, canonical JSON, SHA-256 hash chain, and normalizers` | `crates/agentwall-core/src/{lib,decision,action,audit,canonical_json,hash_chain,normalize,traits,error}.rs` | Unit tests for `Decision` ordering, `canonical_json` key sorting, hash-chain append/verify, and path normalization pass |
| **3** | `feat(policy): implement agentwall.toml v1 schema loader and strict validator` | `crates/agentwall-policy/src/{lib,schema,loader,validate,error}.rs` | Parses `examples/agentwall.toml` cleanly; rejects unknown keys, unsupported versions, duplicate rule IDs, and malformed regex/globs |
| **4** | `feat(policy): implement linear-time rule compiler and deterministic fail-closed engine` | `crates/agentwall-policy/src/{compiler,matcher,engine}.rs`, updates to `lib.rs` | Unit tests verify `Deny > Ask > Redact > Allow`, `Ask + Redact` additive `redact_payload`, rule trace ordering, and fail-closed defaults |
| **5** | `feat(redact): implement zero-ReDoS secret/PII scanner, Luhn/entropy validators, and redactor` | `crates/agentwall-redact/src/{lib,finding,token,patterns,luhn,entropy,redactor,error}.rs` | Built-in secret detectors, Luhn validator, entropy context filter, overlap resolution, and `[REDACTED:<KIND>:<8-hex-sha256>]` idempotency tests pass |
| **6** | `feat(redact): implement Unicode normalizer and tool-poisoning/prompt-injection heuristic analyzer` | `crates/agentwall-redact/src/{unicode_norm,injection}.rs`, updates to `lib.rs` | Detects hidden zero-width payloads, BiDi overrides, instruction-override patterns, and poisoned tool descriptions with bounded linear scans |
| **7** | `feat(cli): wire agentwall policy check and agentwall redact dry-run subcommands` | `crates/agentwall-cli/src/{main,cli,exit_codes,commands/mod,commands/policy,commands/redact}.rs` | CLI integration tests (`assert_cmd` or `std::process::Command`) verify exit codes, `--json` output, stdin/file input, and `--fail-on-findings` |
| **8** | `test(workspace): add golden fixtures, adversarial ReDoS suite, and proptest invariants` | `crates/agentwall-core/tests/proptest_chain.rs`, `crates/agentwall-policy/tests/{golden_policy,proptest_policy}.rs`, `crates/agentwall-redact/tests/{golden_redact,adversarial_redos,proptest_redact}.rs`, `tests/golden/*` | Full Phase 1 verification gate passes (`fmt`, `clippy -D warnings`, all unit/golden/ReDoS/proptest suites, live `examples/agentwall.toml` check) |

---

## 3. Module-by-Module File Tree & Public API Checklist

### 3.1 Phase 1 Workspace File Tree

```text
agentwall/
├── Cargo.toml                                  # 6-crate workspace, Edition 2024, MSRV 1.85.0, shared deps & lints
├── rustfmt.toml                                # edition = "2024", consistent formatting rules
├── THREAT_MODEL.md                             # Phase 0 security spec
├── examples/
│   └── agentwall.toml                          # Reference v1 policy validated by Phase 1 tests
├── docs/
│   ├── ARCHITECTURE.md
│   ├── PHASE1_PLAN.md
│   └── adr/
│       ├── 0001-linear-time-redaction-and-zero-redos.md
│       ├── 0002-transparent-mcp-framing-and-tty-approval.md
│       └── 0003-tamper-evident-hash-chain-audit-and-os-sandbox-boundaries.md
└── crates/
    ├── agentwall-core/                         # [Phase 1: Full] #![forbid(unsafe_code)]
    │   ├── Cargo.toml
    │   ├── src/
    │   │   ├── lib.rs
    │   │   ├── decision.rs                     # Decision, PolicyEvaluation, RuleMatch
    │   │   ├── action.rs                       # Action, Target, Direction, RequestContext
    │   │   ├── audit.rs                        # AuditEvent, AuditEventPayload, AuditSeverity
    │   │   ├── canonical_json.rs               # Deterministic sorted-key JSON serializer
    │   │   ├── hash_chain.rs                   # GENESIS_HASH, HashChainRecord, compute_*, verify_chain
    │   │   ├── normalize.rs                    # Lexical path & command normalizers
    │   │   ├── traits.rs                       # ApprovalHandler, ApprovalRequest, ApprovalOutcome, AuditSink
    │   │   └── error.rs                        # CoreError, ChainError
    │   └── tests/
    │       └── proptest_chain.rs
    ├── agentwall-policy/                       # [Phase 1: Full] #![forbid(unsafe_code)]
    │   ├── Cargo.toml
    │   ├── src/
    │   │   ├── lib.rs
    │   │   ├── schema.rs                       # Serde TOML v1 structs (#[serde(deny_unknown_fields)])
    │   │   ├── loader.rs                       # PolicyLoader (from_str, from_path)
    │   │   ├── validate.rs                     # Semantic validation + ValidationReport
    │   │   ├── compiler.rs                     # CompiledPolicy (bounded Regex/GlobSet builders)
    │   │   ├── matcher.rs                      # Exact, prefix, glob, regex, normalized-path matchers
    │   │   ├── engine.rs                       # PolicyEngine::evaluate
    │   │   └── error.rs                        # PolicyError
    │   └── tests/
    │       ├── golden_policy.rs
    │       └── proptest_policy.rs
    ├── agentwall-redact/                       # [Phase 1: Full] #![forbid(unsafe_code)]
    │   ├── Cargo.toml
    │   ├── src/
    │   │   ├── lib.rs
    │   │   ├── finding.rs                      # Finding, SecretKind, Span, Severity
    │   │   ├── token.rs                        # RedactionToken, format_redaction_token, is_redaction_token
    │   │   ├── patterns.rs                     # Built-in aho-corasick prefilters + DFA regex catalog
    │   │   ├── luhn.rs                         # Deterministic PAN Luhn checksum & length/IIN validation
    │   │   ├── entropy.rs                      # Context-aware Shannon entropy calculator & allowlist filter
    │   │   ├── redactor.rs                     # Redactor, RedactorConfig, RedactionResult, span merge
    │   │   ├── unicode_norm.rs                 # Invisible/zero-width/BiDi detection & NFKC/homoglyph folding
    │   │   ├── injection.rs                    # InjectionAnalyzer, InjectionReport, InjectionSignal
    │   │   └── error.rs                        # RedactError
    │   └── tests/
    │       ├── golden_redact.rs
    │       ├── adversarial_redos.rs
    │       └── proptest_redact.rs
    ├── agentwall-mcp/                          # [Phase 1: Skeleton only] #![forbid(unsafe_code)]
    │   ├── Cargo.toml
    │   └── src/lib.rs
    ├── agentwall-sandbox/                      # [Phase 1: Skeleton only] local lint config ready for Phase 4 FFI
    │   ├── Cargo.toml
    │   └── src/lib.rs
    └── agentwall-cli/                          # [Phase 1: policy check + redact] #![forbid(unsafe_code)]
        ├── Cargo.toml
        ├── src/
        │   ├── main.rs
        │   ├── cli.rs                          # clap Parser + Subcommand definitions
        │   ├── exit_codes.rs                   # Deterministic exit codes (0, 1, 2)
        │   └── commands/
        │       ├── mod.rs
        │       ├── policy.rs                   # `agentwall policy check`
        │       └── redact.rs                   # `agentwall redact`
        └── tests/
            └── cli_smoke.rs
```

### 3.2 Public API Checklist

#### Crate 1: `agentwall-core`
- [ ] `Decision` enum (`Allow`, `Redact`, `Ask`, `Deny`) deriving `Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize` with `#[serde(rename_all = "snake_case")]` (matching [examples/agentwall.toml](../examples/agentwall.toml)) and exact variant ordering `Allow < Redact < Ask < Deny`.
- [ ] `Action` enum (`McpToolCall`, `McpResourceRead`, `McpPromptGet`, `McpToolsList`, `ShellCommand`, `FileRead`, `FileWrite`, `NetworkConnect`).
- [ ] `Target` struct / enum capturing server name, tool/resource/prompt identifier, shell argv, normalized path, and structured arguments (`serde_json::Value` or map of string fields).
- [ ] `PolicyEvaluation` struct (`decision: Decision`, `redact_payload: bool`, `matched_rules: Vec<RuleMatch>`, `winning_rule_id: Option<String>`, `reason: String`, `default_applied: bool`).
- [ ] `RuleMatch` struct (`rule_id: String`, `decision: Decision`, `description: Option<String>`).
- [ ] `AuditEvent` & `HashChainRecord` structs (`seq: u64`, `timestamp_utc: String`, `prev_hash: [u8; 32]`, `payload_hash: [u8; 32]`, `entry_hash: [u8; 32]`, `canonical_payload: String`).
- [ ] `canonical_json(value: &serde_json::Value) -> Result<String, CoreError>` (recursive lexicographical key sort, compact UTF-8 output, rejection of non-finite floats).
- [ ] `hash_chain::{GENESIS_HASH, DOMAIN_PREFIX, compute_payload_hash, compute_entry_hash, build_record, verify_chain}` where `DOMAIN_PREFIX = b"agentwall:audit:v1\0"` and `GENESIS_HASH = [0u8; 32]`.
- [ ] `normalize::{normalize_path, normalize_command_name}` (resolves `.` and `..` lexically, normalizes `\` to `/` for cross-platform glob/prefix policy matching, strips redundant separators, handles Windows drive/UNC prefixes cleanly without panicking).
- [ ] `traits::{ApprovalHandler, ApprovalRequest, ApprovalOutcome, AuditSink}` (async trait boundaries using Rust 2024 native RPITIT or `Pin<Box<dyn Future>>` object-safe wrappers so `agentwall-mcp` and `agentwall-sandbox` remain decoupled from `ratatui` and `rusqlite`).

#### Crate 2: `agentwall-policy`
- [ ] `PolicyConfig` matching `examples/agentwall.toml` (`version: u32`, `defaults`, `approval`, `audit`, `mcp`, `shell`, `redaction`, `injection_guard`, `sandbox`), with `#[serde(deny_unknown_fields)]` on every config struct.
- [ ] `PolicyLoader::from_str(toml: &str) -> Result<PolicyConfig, PolicyError>` and `PolicyLoader::from_path(path: &Path) -> Result<PolicyConfig, PolicyError>`.
- [ ] `validate_config(config: &PolicyConfig) -> Result<ValidationReport, PolicyError>` checking:
  - `version == 1`
  - Fail-closed v1 invariants (`INV-01`): `defaults.headless_ask_fallback == "deny"` and `defaults.on_policy_error == "deny"`
  - Canonical redaction token invariant (`INV-04`): `redaction.token_format == "[REDACTED:{kind}:{sha256_8}]"`
  - Unique rule IDs across `[[mcp.rules]]`, `[[shell.rules]]`, and `[[redaction.custom_rules]]`
  - Valid custom redaction rule `kind` matching `^[A-Z][A-Z0-9_]{1,48}$`
  - Bounded regex compilation (`size_limit` and `dfa_size_limit` capped by `max_regex_size_bytes`, default `10 MiB`)
  - Valid `globset` patterns
  - Valid entropy thresholds (`0.0 < threshold <= 8.0`), scan size bounds (`max_scan_bytes >= 1024`), and frame size bounds (`max_frame_bytes >= 1024`)
  - Fail-closed network-isolation consistency: `[sandbox].allow_network == false` must not conflict with OS-specific overrides (`[sandbox.linux].unshare_net == false` or `[sandbox.macos].deny_network_outbound == false`)
- [ ] `CompiledPolicy::compile(config: PolicyConfig) -> Result<Self, PolicyError>` pre-compiling all regexes, globs, and normalized path matchers once.
- [ ] `PolicyEngine::new(compiled: Arc<CompiledPolicy>)` and `PolicyEngine::evaluate(&self, ctx: &EvaluationContext) -> PolicyEvaluation`.
- [ ] Exact precedence invariant in `PolicyEngine::evaluate`:
  - Collect all matching rules in deterministic declaration order.
  - If empty: set `winning_decision` to the `[defaults]` fallback (`default_applied = true`, `winning_rule_id = None`).
  - Otherwise: set `winning_decision = max(matched.decision)` under `Allow < Redact < Ask < Deny` and record deterministic `winning_rule_id` (first matching rule in declaration order with `decision == winning_decision`).
  - Compute `redact_payload` *after* `[defaults]` fallback resolution: `redact_payload = (winning_decision == Decision::Redact) || (winning_decision == Decision::Ask && matched.iter().any(|r| r.decision == Decision::Redact))` (so a `[defaults]` fallback of `Redact` yields `redact_payload = true`).

#### Crate 3: `agentwall-redact`
- [ ] `SecretKind` enum (`AwsAccessKey`, `AwsSecretKey`, `GitHubToken`, `OpenAiKey`, `AnthropicKey`, `GcpApiKey`, `SlackToken`, `StripeKey`, `Jwt`, `PrivateKeyPem`, `BearerToken`, `DatabaseUrl`, `CreditCardPan`, `SsnUs`, `HighEntropySecret`, `Custom(String)`), where `SecretKind::Custom(kind)` wraps a validated `[[redaction.custom_rules]].kind` (`^[A-Z][A-Z0-9_]{1,48}$`) and `as_token_kind(&self) -> Cow<'_, str>` returns canonical uppercase identifiers, emitting `CUSTOM_<KIND>` for custom rules (e.g., `CUSTOM_ACME_INTERNAL_TOKEN`).
- [ ] `format_redaction_token(kind: &SecretKind, raw_match: &[u8], salt: Option<&[u8]>) -> String` producing `[REDACTED:<KIND>:<8-hex-sha256>]` (lowercase 8-char hex prefix of `SHA-256(raw_match)`, or salted `SHA-256(salt || "\0" || raw_match)` when `[redaction].hash_salt_env` is configured).
- [ ] `RedactorConfig` matching `[redaction]` in `examples/agentwall.toml` (`enabled`, `direction`, `token_format`, `hash_salt_env`, `max_scan_bytes`, `max_regex_size_bytes`, `[redaction.detectors]`, `[redaction.entropy]`, `[redaction.allowlist]`, `[[redaction.custom_rules]]`).
- [ ] `Redactor::new(config: RedactorConfig) -> Result<Self, RedactError>` compiling a single `AhoCorasick` prefilter + bounded finite-automata `Regex` matchers.
- [ ] `Redactor::redact_str(&self, input: &str) -> Result<RedactionResult, RedactError>` (`redacted: String`, `findings: Vec<Finding>`, `was_modified: bool`) failing closed with `Err(RedactError::InputTooLarge)` whenever `input.len() > max_scan_bytes` (never silently truncating or forwarding unscanned tail bytes), with deterministic overlapping-span resolution (longest / highest-priority match wins, left-to-right non-overlapping replacement, existing `[REDACTED:...]` tokens skipped so redaction is strictly idempotent).
- [ ] `luhn::is_valid_pan(candidate: &str) -> bool` (strips allowed separators `-`/` `, validates 13–19 digits, rejects all-identical digits, verifies Luhn mod-10 checksum).
- [ ] `entropy::shannon_entropy(bytes: &[u8]) -> f64` + context-aware filter (requires secret-like key/assignment context or high-entropy charset mix, excludes UUIDs, git SHAs in non-secret contexts, URLs, file paths, and configured allowlist patterns).
- [ ] `InjectionAnalyzer::analyze(&self, text: &str, surface: InjectionSurface) -> Result<InjectionReport, RedactError>` failing closed with `Err(RedactError::InputTooLarge)` when `text.len() > max_scan_bytes`, where `InjectionSurface` distinguishes `ToolDescription` (tool poisoning) from `ToolOutput` / `ResourceContent` (indirect prompt injection), running linear-time Unicode normalization (detecting invisible zero-width chars `U+200B..U+200F`, `U+2060`, `U+FEFF`, BiDi overrides `U+202A..U+202E`, `U+2066..U+2069`, Unicode tag characters `U+E0000..U+E007F`) plus bounded linear-time heuristic rules.

#### Crate 4: `agentwall-cli` (Phase 1 Subset)
- [ ] `agentwall policy check <path> [--json]` — Loads, validates, compiles policy; displays rule count, defaults, warnings (e.g., overly broad `ALLOW` rules or disabled redaction), and exits `0` (valid) or `2` (validation failure).
- [ ] `agentwall redact [--config <path>] [--input <path>] [--json] [--check-injection] [--fail-on-findings]` — Reads UTF-8 text from `--input` or `stdin`, runs `Redactor` (and optionally `InjectionAnalyzer`), writes redacted output or JSON report to `stdout`, and exits `2` when `--fail-on-findings` is set and findings are present (`0` otherwise, `1` on I/O or config error).

---

## 4. Comprehensive Testing & Verification Strategy

### 4.1 Unit Tests (Co-Located per Module)
- **`agentwall-core`:** `Decision` Ord invariants; `canonical_json` nested objects/arrays/escaped Unicode; `hash_chain` genesis handling, single-record chain, multi-record chain, exact error variant on mutated payload/seq/prev_hash; `normalize_path` edge cases (`../`, `./`, duplicate slashes, mixed Windows/Unix separators, root clamping, empty string).
- **`agentwall-policy`:** `version != 1` failure; unknown top-level/nested TOML field failure (`deny_unknown_fields`); v1 invariant rejections (`headless_ask_fallback != "deny"`, `on_policy_error != "deny"`, non-canonical `token_format`, invalid custom `kind`, conflicting `[sandbox].allow_network = false` vs OS network flags); duplicate rule ID rejection; oversized regex rejection; exact/prefix/glob/regex/path matching; `Deny > Ask > Redact > Allow` resolution; `Ask + Redact` sets `redact_payload = true`; unmatched request falls back to `[defaults]` with `default_applied = true` and `redact_payload = (fallback == Redact)`.
- **`agentwall-redact`:** Positive & negative test vectors for every built-in secret detector (using synthetic, non-live test fixtures formatted to match real prefixes); `CUSTOM_<KIND>` token formatting; fail-closed `Err(RedactError::InputTooLarge)` when exceeding `max_scan_bytes`; Luhn valid/invalid PANs and false-positive rejection (order IDs, timestamps); entropy threshold boundary tests and UUID/hex-commit allowlist suppression; overlapping span tie-breaking; invisible Unicode & BiDi override detection in `InjectionAnalyzer`.
- **`agentwall-cli`:** Subcommand exit codes (`0`, `1`, `2`), valid & broken TOML reporting, `--json` schema validity, stdin piping and file input for `agentwall redact`, `--fail-on-findings` behavior.

### 4.2 Deterministic Golden Tests
Committed fixture files under `tests/golden/` verify exact end-to-end determinism:
1. **Reference Config Validation:** `examples/agentwall.toml` MUST parse, pass `validate_config`, and compile with zero warnings in CI tests. If the example config drifts from `agentwall-policy::schema`, CI fails immediately.
2. **Golden Policy Decision Matrix:** Table-driven JSON/TOML test cases pairing realistic MCP `tools/call`, `resources/read`, `prompts/get`, and shell inputs against `examples/agentwall.toml` and asserting exact `(decision, redact_payload, winning_rule_id, matched_rule_ids)`.
3. **Golden Redaction Fixtures:** Input documents containing mixed secrets (AWS key, GitHub PAT, PEM block, JWT, Luhn PAN, Bearer token, high-entropy assignment, plus benign code/UUIDs) asserted byte-for-byte against committed expected output containing exact `[REDACTED:<KIND>:<8-hex-sha256>]` tokens.

### 4.3 Adversarial ReDoS & Pathological Input Tests
Dedicated integration test suite (`crates/agentwall-redact/tests/adversarial_redos.rs`) validating zero catastrophic backtracking and linear scaling:
- **Classic ReDoS Traps:** `("a".repeat(N) + "!")`, nested quote/delimiter floods, repeated near-miss prefixes (`"AKIA".repeat(N)`, `"ghp_".repeat(N)`, `"-----BEGIN PRIVATE KEY-----" + "A".repeat(N)` without footer, `"eyJ" + "a".repeat(N) + "." + "b".repeat(N)`).
- **Unicode & Control Floods:** 100,000 zero-width joiners (`\u{200B}`), 100,000 BiDi override characters, mixed 4-byte UTF-8 emoji/CJK boundaries to ensure byte-offset slicing never splits a UTF-8 code point.
- **Linear Scaling Assertion:** Measure execution across 10 KiB, 100 KiB, and 1 MiB adversarial payloads; assert worst-case 1 MiB scan completes well under a conservative CI ceiling (e.g., `< 250 ms` even in unoptimized debug builds, `< 20 ms` in release) with no superlinear blowup.

### 4.4 Property-Based Invariants (`proptest`)

Every core mathematical invariant is continuously fuzzed via `proptest` (default `256` cases per property in CI, expandable via `PROPTEST_CASES`):

| Property Suite | Crate | Formal Invariant Verified |
| :--- | :--- | :--- |
| **`prop_policy_determinism`** | `agentwall-policy` | $\forall P, r: \text{eval}(P, r) \equiv \text{eval}(P, r)$ (bit-for-bit identical `decision`, `redact_payload`, `winning_rule_id`, and `matched_rules`). |
| **`prop_deny_dominance_monotonicity`** | `agentwall-policy` | $\forall P, r$, appending any matching `Deny` rule $d$ produces $\text{eval}(P \cup \{d\}, r).\text{decision} = \text{Deny}$. Appending a matching `Ask` rule never downgrades `Deny` or weakens `Ask` to `Allow`. Appending a matching `Redact` rule to an `Allow` evaluation upgrades it to `(Redact, redact\_payload = true)`, and to an `Ask` evaluation yields `(Ask, redact\_payload = true)`. |
| **`prop_redaction_idempotency`** | `agentwall-redact` | $\forall s \in \text{UTF-8}$ with $|s| \le \text{max\_scan\_bytes}$: let $r_1 = \text{redact\_str}(s)?$ and $r_2 = \text{redact\_str}(r_1.\text{redacted})?$; then $r_2.\text{redacted} = r_1.\text{redacted}$, $r_2.\text{was\_modified} = \text{false}$, and $r_2.\text{findings}.\text{is\_empty}()$. |
| **`prop_utf8_panic_freedom`** | `agentwall-core`, `agentwall-redact` | $\forall s \in \text{arbitrary UTF-8}$ (including control chars, combining marks, BiDi overrides, NUL bytes, path separators): `normalize_path(s)`, `Redactor::redact_str(s)`, `InjectionAnalyzer::analyze(s, _)`, and `canonical_json(&Value::String(s))` NEVER panic; `redact_str` and `analyze` return either valid UTF-8 `Ok(...)` or `Err(RedactError::InputTooLarge)` when $|s| > \text{max\_scan\_bytes}$. |
| **`prop_hash_chain_tamper_sensitivity`** | `agentwall-core` | For any generated valid chain $C = [e_1, \dots, e_n]$ ($n \ge 1$): (a) `verify_chain(&C)` succeeds; (b) flipping any bit in any `canonical_payload`, `payload_hash`, `prev_hash`, or `entry_hash` fails verification at the exact mutated `seq`; (c) deleting any record $e_i$ ($i < n$) or swapping $(e_i, e_j)$ fails verification deterministically. |
| **`prop_canonical_json_key_order_invariance`** | `agentwall-core` | For any JSON object with randomly permuted key insertion orders, `canonical_json` produces identical output bytes and identical `compute_payload_hash` digests. |

---

## 5. Zero-Shortcut Verification Gate

Phase 1 is **NOT complete** until every command below exits with status `0` and zero warnings on the clean workspace:

### PowerShell (Windows)
```powershell
cargo fmt --all -- --check; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo clippy --workspace --all-targets --all-features -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test --workspace --all-targets; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo run -p agentwall-cli -- policy check examples/agentwall.toml; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

### POSIX Shell (Linux / macOS)
```bash
set -euo pipefail
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo run -p agentwall-cli -- policy check examples/agentwall.toml
```

### Phase 1 Exit Checklist

- [ ] All 8 Conventional Commits are atomic, cleanly scoped, and individually green.
- [ ] `agentwall-core`, `agentwall-policy`, `agentwall-redact`, `agentwall-mcp`, and `agentwall-cli` all enforce `#![forbid(unsafe_code)]` with zero `unsafe` blocks anywhere in Phase 1.
- [ ] `examples/agentwall.toml` passes `agentwall policy check` under strict `#[serde(deny_unknown_fields)]` with zero errors.
- [ ] `agentwall redact` dry-run successfully redacts test secrets into `[REDACTED:<KIND>:<8-hex-sha256>]` and returns exit code `2` with `--fail-on-findings`.
- [ ] All unit tests, golden fixtures, adversarial ReDoS scaling tests, and all 6 `proptest` invariant suites pass cleanly.
- [ ] Zero compiler warnings, zero Clippy warnings (`-D warnings`), and zero `cargo fmt` diffs.
