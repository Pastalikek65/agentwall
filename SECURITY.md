# Security Policy

`agentwall` is a security boundary for AI coding agents and Model Context Protocol (MCP) ecosystems. We treat security reports with the highest priority and practice engineering honesty about both what `agentwall` enforces and where its security boundaries end.

---

## Supported Versions

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `0.1.x` | Yes | Active security patches and invariant fixes |
| `< 0.1.0` | No | Pre-release development snapshots |

---

## Reporting a Vulnerability

**Please do NOT open public GitHub issues, discussions, or pull requests for suspected security vulnerabilities.**

To report a vulnerability privately:

1. **Preferred — GitHub Private Vulnerability Reporting:** Use the repository's **Security → Advisories → Report a vulnerability** workflow on GitHub.
2. **What to include in your report:**
   - Affected crate(s) and version / commit SHA (`agentwall --version` or `git rev-parse HEAD`).
   - Host OS and architecture (especially for `agentwall-sandbox` or TTY issues).
   - Security invariant violated (for example `INV-01` through `INV-12` in [THREAT_MODEL.md](THREAT_MODEL.md)).
   - Minimal reproduction steps, policy snippet (`agentwall.toml`), or synthetic payload (please never include real credentials or production secrets).
   - Impact assessment and any suggested mitigation, if available.

### Response & Disclosure SLA

| Milestone | Target SLA |
| :--- | :--- |
| Initial acknowledgement of report | Within **48 hours** |
| Triage, severity assessment & invariant mapping | Within **5 business days** |
| Fix development & coordinated patch release (Critical / High) | Within **14 days** (best effort, coordinated with reporter) |
| Coordinated public advisory & CVE assignment (if applicable) | Upon patch release or 90 days max |

We follow coordinated vulnerability disclosure and gladly credit reporters in release notes and advisories (or keep attribution anonymous on request).

---

## Security Scope

Our authoritative trust boundaries, adversary profiles (`ADV-01..ADV-04`), threat matrix (`TM-01..TM-07`), and release-blocking security invariants (`INV-01..INV-12`) are defined in [THREAT_MODEL.md](THREAT_MODEL.md).

### In Scope (Qualifying Security Bugs)

- **Fail-open or policy bypass (`INV-01`, `INV-02`):** Malformed `agentwall.toml` accepted silently, unknown fields ignored, `DENY` overridden by `ASK`/`REDACT`/`ALLOW`, rule-order sensitivity, or headless/timed-out `ASK` resolving to `ALLOW`.
- **ReDoS or unbounded memory DoS (`INV-03`, `INV-05`):** Super-linear CPU scaling in secret/PII redaction, injection heuristics, or policy matching; bypassing `max_frame_bytes`, `max_json_depth`, or `max_scan_bytes` to OOM or forward unscanned tail bytes.
- **Secret leakage or redaction bypass (`INV-04`, `INV-08`):** Unredacted matched secrets surviving into forwarded frames, `audit.db` raw SQLite pages, checkpoint files, or `stderr` diagnostics, or non-idempotent redaction tokens.
- **MCP framing & correlation flaws (`INV-05`, `INV-06`, `INV-07`):** Unsolicited JSON-RPC responses accepted, request-ID spoofing, mutated `tools/list` schemas bypassing SHA-256 pinning, or HTTP/SSE `Origin`/`Host` check bypasses enabling localhost DNS rebinding.
- **Audit hash-chain integrity flaws (`INV-09`):** Undetected modification, deletion, insertion, or reordering in `agentwall audit verify`, or checkpoint/HMAC verification bypasses.
- **TTY / Stdio hijacking (`INV-10`):** Non-protocol bytes leaking to MCP `stdout`, or ANSI CSI/OSC 52/OSC 8/DCS/APC/BiDi control sequences surviving terminal sanitization into the `ratatui` approval UI.
- **Shell AST smuggling or OS sandbox escapes (`INV-11`, `INV-12`):** Bypassing `ShellGuard` on supported shell smuggling vectors, leaking scrubbed environment variables into sandboxed children, falsely reporting `KernelEnforced` capabilities, or memory-safety bugs in `agentwall-sandbox` FFI (`unsafe`) blocks.

### Explicit Non-Goals & Out-of-Scope Reports

Per [THREAT_MODEL.md §5](THREAT_MODEL.md#5-explicit-non-goals--residual-risks) and [docs/ARCHITECTURE.md §5](docs/ARCHITECTURE.md#5-honest-cross-platform-support-matrix), the following are **explicitly documented boundaries** rather than qualifying vulnerabilities:

1. **Root / Administrator / Local Privilege Escalation:** A local attacker who already holds root/Administrator privileges or write access to the `agentwall` binary and `agentwall.toml` is outside the trust boundary.
2. **OS Kernel or Hardware Side Channels:** Linux/macOS/Windows kernel vulnerabilities and CPU side channels.
3. **Windows Non-MAC Filesystem & Network Isolation:** The Windows backend intentionally uses Win32 Job Objects (`process_containment = KernelEnforced`) + restricted token / environment scrubbing (`env_scrubbing = BestEffortWrapper`) and **honestly reports `filesystem_isolation = Unsupported` and `network_isolation = Unsupported`**. Reports pointing out that a child process on native Windows can read user-accessible files or open sockets when `require_kernel_isolation = false` describe documented behavior (use WSL2/Linux or `require_kernel_isolation = true`).
4. **macOS `sandbox-exec` Apple Deprecation:** Apple's formal deprecation of `/usr/bin/sandbox-exec` is explicitly disclosed and gated by `acknowledge_apple_deprecation`.
5. **Semantic / Natural-Language Prompt Injection Evasion:** `[injection_guard]` is a deterministic linear-time heuristic defense-in-depth layer, **not** a 100% NLP oracle. Novel natural-language phrasing that evades regex heuristics without bypassing downstream policy/redaction/sandbox enforcement is treated as a heuristic improvement issue, not a critical vulnerability.
6. **Covert Semantic Exfiltration & Custom Encoding by Allowed Tools:** If a policy `ALLOW`s reading a non-secret file and calling an external endpoint, semantic paraphrasing or custom encoding (e.g., character reversal or multi-call splitting) is a documented residual risk.
7. **Unanchored Local Tail Truncation of SQLite:** Deleting trailing rows of `audit.db` without `--checkpoint` / HMAC verification is a fundamental property of local hash chains and is mitigated specifically by external checkpoints (`agentwall audit verify --checkpoint <path>`).
8. **Allowed Child Network Egress:** When `[sandbox] allow_network = true` is explicitly configured, `agentwall` does not perform TLS MITM inspection on child sockets.
