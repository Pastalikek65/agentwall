#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Reusable libFuzzer harness implementations for `agentwall` security-critical parsers,
//! matchers, redactors, MCP framing/inspection, and shell AST guards.
//!
//! Factoring harness logic into this library crate allows both `cargo-fuzz` binaries under
//! `fuzz/fuzz_targets/` and host-platform unit smoke tests to exercise identical code paths.

use std::io::Cursor;
use std::sync::{Arc, OnceLock};

use agentwall_core::{Action, Direction, HeadlessDenyApprovalHandler, RequestContext, Target};
use agentwall_mcp::{McpInspector, ProxyConfig, check_raw_json_depth, read_bounded_ndjson_frame};
use agentwall_policy::{CompiledPolicy, PolicyEngine, PolicyLoader};
use agentwall_redact::{
    InjectionAnalyzer, InjectionGuardConfig, InjectionSurface, Redactor, RedactorConfig,
};
use agentwall_sandbox::ShellGuard;
use serde_json::Value;

const REFERENCE_POLICY_TOML: &str = include_str!("../../examples/agentwall.toml");

struct CachedMcpFixtures {
    runtime: tokio::runtime::Runtime,
    proxy_cfg: ProxyConfig,
    engine: Arc<PolicyEngine>,
    redactor: Arc<Redactor>,
    injection: Arc<InjectionAnalyzer>,
}

fn cached_redactor() -> &'static Redactor {
    static REDACTOR: OnceLock<Redactor> = OnceLock::new();
    REDACTOR.get_or_init(|| {
        Redactor::new(RedactorConfig::default()).expect("default redactor compiles")
    })
}

fn cached_injection_analyzer() -> &'static InjectionAnalyzer {
    static ANALYZER: OnceLock<InjectionAnalyzer> = OnceLock::new();
    ANALYZER.get_or_init(|| {
        InjectionAnalyzer::new(InjectionGuardConfig::default())
            .expect("default injection analyzer compiles")
    })
}

fn cached_shell_guard() -> &'static ShellGuard {
    static GUARD: OnceLock<ShellGuard> = OnceLock::new();
    GUARD.get_or_init(|| {
        let compiled = Arc::new(
            CompiledPolicy::from_toml_str(REFERENCE_POLICY_TOML)
                .expect("reference policy compiles"),
        );
        ShellGuard::new(Arc::new(PolicyEngine::new(compiled)))
    })
}

fn cached_mcp_fixtures() -> &'static CachedMcpFixtures {
    static FIXTURES: OnceLock<CachedMcpFixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let mut cfg =
            PolicyLoader::from_str(REFERENCE_POLICY_TOML).expect("reference policy parses");
        // Pure in-memory tool pin store for fuzzing (zero disk I/O).
        cfg.mcp.tool_pin_store_path.clear();

        let compiled = Arc::new(CompiledPolicy::compile(cfg).expect("reference policy compiles"));
        let policy_cfg = compiled.config();

        let redaction_val =
            serde_json::to_value(&policy_cfg.redaction).expect("serialize redaction config");
        let redactor_cfg: RedactorConfig =
            serde_json::from_value(redaction_val).expect("deserialize redactor config");
        let max_scan_bytes = redactor_cfg.max_scan_bytes;
        let max_regex_size_bytes = redactor_cfg.max_regex_size_bytes;
        let redactor = Arc::new(Redactor::new(redactor_cfg).expect("redactor compiles"));

        let inj_val =
            serde_json::to_value(&policy_cfg.injection_guard).expect("serialize injection config");
        let inj_cfg: InjectionGuardConfig =
            serde_json::from_value(inj_val).expect("deserialize injection config");
        let injection = Arc::new(
            InjectionAnalyzer::with_limits(inj_cfg, max_scan_bytes, max_regex_size_bytes)
                .expect("injection analyzer compiles"),
        );

        let mut proxy_cfg = ProxyConfig::from_policy(policy_cfg, "fuzz-server");
        proxy_cfg.pin_file_path = None;

        let engine = Arc::new(PolicyEngine::new(compiled));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("single-thread tokio runtime builds");

        CachedMcpFixtures {
            runtime,
            proxy_cfg,
            engine,
            redactor,
            injection,
        }
    })
}

/// Fuzz target 1: `PolicyLoader::from_str` + `CompiledPolicy::compile` + `PolicyEngine::evaluate`
/// panic-freedom on arbitrary untrusted TOML bytes.
pub fn fuzz_policy_toml(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(config) = PolicyLoader::from_str(&text) else {
        return;
    };
    let Ok(compiled) = CompiledPolicy::compile(config) else {
        return;
    };
    let engine = PolicyEngine::new(Arc::new(compiled));

    let mcp_call_ctx = RequestContext::new(
        Action::McpToolCall,
        Direction::Outbound,
        Target::mcp_tool(
            "fuzz-server",
            "read_file",
            Some(serde_json::json!({ "path": text.as_ref() })),
        ),
    );
    let _ = engine.evaluate(&mcp_call_ctx);

    let mcp_res_ctx = RequestContext::new(
        Action::McpResourceRead,
        Direction::Outbound,
        Target::mcp_resource("fuzz-server", format!("file:///{text}")),
    );
    let _ = engine.evaluate(&mcp_res_ctx);

    let shell_ctx = RequestContext::new(
        Action::ShellCommand,
        Direction::Outbound,
        Target::shell(vec!["sh".to_owned(), "-c".to_owned(), text.into_owned()]),
    );
    let _ = engine.evaluate(&shell_ctx);
}

/// Fuzz target 2: `Redactor::redact_str`, `Redactor::redact_json`, and `InjectionAnalyzer::analyze`
/// panic-freedom plus strict idempotency verification (`INV-04`) whenever redaction succeeds.
pub fn fuzz_redact_and_injection(data: &[u8]) {
    let redactor = cached_redactor();
    let analyzer = cached_injection_analyzer();

    let text = String::from_utf8_lossy(data);
    if let Ok(first) = redactor.redact_str(&text) {
        let second = redactor
            .redact_str(&first.redacted)
            .expect("idempotent second redaction pass must succeed");
        assert_eq!(
            second.redacted, first.redacted,
            "redaction output must be strictly idempotent (INV-04)"
        );
        assert!(
            second.findings.is_empty(),
            "second redaction pass must yield zero new findings (INV-04)"
        );
    }

    if check_raw_json_depth(data, 64).is_ok() {
        if let Ok(json_val) = serde_json::from_slice::<Value>(data) {
            if let Ok((redacted_val, _)) = redactor.redact_json(&json_val) {
                let (second_val, second_findings) = redactor
                    .redact_json(&redacted_val)
                    .expect("idempotent second JSON redaction pass must succeed");
                assert_eq!(
                    second_val, redacted_val,
                    "JSON redaction must be strictly idempotent (INV-04)"
                );
                assert!(
                    second_findings.is_empty(),
                    "second JSON redaction pass must yield zero new findings"
                );
            }
        }
    }

    let _ = analyzer.analyze(&text, InjectionSurface::ToolOutput);
    let _ = analyzer.analyze(&text, InjectionSurface::ToolDescription);
}

/// Fuzz target 3: `read_bounded_ndjson_frame`, `check_raw_json_depth`, and
/// `McpInspector::inspect_client_message` / `inspect_server_message` panic-freedom.
pub fn fuzz_mcp_framing_and_inspector(data: &[u8]) {
    let fixtures = cached_mcp_fixtures();
    let _ = check_raw_json_depth(data, 64);

    let inspector = McpInspector::new(
        fixtures.proxy_cfg.clone(),
        Arc::clone(&fixtures.engine),
        Arc::clone(&fixtures.redactor),
        Arc::clone(&fixtures.injection),
        Arc::new(HeadlessDenyApprovalHandler),
        None,
    )
    .expect("in-memory fuzz inspector initializes");

    fixtures.runtime.block_on(async {
        let mut cursor = Cursor::new(data);
        for _ in 0..16 {
            match read_bounded_ndjson_frame(&mut cursor, 65_536).await {
                Ok(Some(frame)) => {
                    let _ = inspector.inspect_client_message(&frame.payload).await;
                    let _ = inspector.inspect_server_message(&frame.payload).await;
                }
                Ok(None) | Err(_) => break,
            }
        }

        // Also inspect raw slice directly (covers newline-less frames and oversized boundaries).
        let _ = inspector.inspect_client_message(data).await;
        let _ = inspector.inspect_server_message(data).await;
    });
}

/// Fuzz target 4: `ShellGuard::parse_command_line` and `ShellGuard::inspect_argv`
/// panic-freedom across arbitrary byte streams and multi-byte UTF-8 sequences.
pub fn fuzz_shell_guard(data: &[u8]) {
    let guard = cached_shell_guard();
    let text = String::from_utf8_lossy(data);

    let _ = guard.parse_command_line(&text);
    let _ = guard.inspect_command_line(&text, Some("/workspace"));

    let mut parts = text.split(['\0', '\n', ' ']).filter(|s| !s.is_empty());
    if let Some(program) = parts.next() {
        let args: Vec<String> = parts.take(64).map(str::to_owned).collect();
        let _ = guard.parse_argv(program, &args);
        let _ = guard.inspect_argv(program, &args, Some("/workspace"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_harnesses_smoke_check_adversarial_inputs_without_panics() {
        let samples: &[&[u8]] = &[
            b"",
            b"\x00\xff\xfe\xfd",
            br#"version = 1
[defaults]
mcp_action = "ask"
shell_action = "ask"
"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../.ssh/id_rsa"}}}
"#,
            "echo $((a)é) && cat -é && echo $(\\é) && r'm' -rf /".as_bytes(),
        ];

        for sample in samples {
            fuzz_policy_toml(sample);
            fuzz_redact_and_injection(sample);
            fuzz_mcp_framing_and_inspector(sample);
            fuzz_shell_guard(sample);
        }
    }
}
