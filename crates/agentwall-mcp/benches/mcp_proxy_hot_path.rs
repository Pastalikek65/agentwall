#![forbid(unsafe_code)]

//! Criterion async hot-path benchmarks for `agentwall-mcp` (`McpInspector` end-to-end
//! JSON-RPC inspection across `ALLOW` passthrough, `DENY`, `REDACT`, and `tools/list` pinning).

use std::sync::Arc;

use agentwall_core::{
    AuditEvent, AuditSeverity, AuditSink, BoxFuture, Decision, HeadlessDenyApprovalHandler,
};
use agentwall_mcp::{InspectOutcome, McpInspector, ProxyConfig};
use agentwall_policy::{CompiledPolicy, McpRule, McpRuleDirection, PolicyEngine, PolicyLoader};
use agentwall_redact::{InjectionAnalyzer, InjectionGuardConfig, Redactor, RedactorConfig};
use criterion::{Criterion, Throughput, black_box, criterion_group, criterion_main};
use serde_json::{Value, json};

const REFERENCE_POLICY_TOML: &str = include_str!("../../../examples/agentwall.toml");

struct NoopAuditSink;

impl AuditSink for NoopAuditSink {
    fn record(&self, _event: AuditEvent) -> BoxFuture<'_, Result<(), agentwall_core::CoreError>> {
        Box::pin(async { Ok(()) })
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), agentwall_core::CoreError>> {
        Box::pin(async { Ok(()) })
    }
}

fn build_100_rule_inspector() -> Arc<McpInspector> {
    let mut cfg =
        PolicyLoader::from_str(REFERENCE_POLICY_TOML).expect("reference policy must parse");

    // Disable on-disk pin lockfile I/O for pure in-memory hot-path proxy overhead measurement.
    cfg.mcp.tool_pin_store_path.clear();

    // Add an explicit non-redacting `ALLOW` rule for `bench_ping` request.
    cfg.mcp.rules.push(McpRule {
        id: "bench-allow-ping".to_owned(),
        description: Some("Allow benchmark ping tool".to_owned()),
        action: Decision::Allow,
        severity: AuditSeverity::Info,
        direction: McpRuleDirection::Request,
        methods: vec!["tools/call".to_owned()],
        servers: Vec::new(),
        tools: vec!["bench_ping".to_owned()],
        prompts: Vec::new(),
        resource_uri_globs: Vec::new(),
        arg_keys: Vec::new(),
        arg_path_globs: Vec::new(),
        arg_regexes: Vec::new(),
    });

    while cfg.mcp.rules.len() + cfg.shell.rules.len() < 100 {
        let idx = cfg.mcp.rules.len();
        cfg.mcp.rules.push(McpRule {
            id: format!("bench-extra-mcp-{idx:03}"),
            description: Some("Synthetic rule for 100-rule hot-path benchmark".to_owned()),
            action: Decision::Deny,
            severity: AuditSeverity::Low,
            direction: McpRuleDirection::Request,
            methods: vec!["tools/call".to_owned()],
            servers: vec![format!("bench-unused-server-{idx:03}")],
            tools: vec![format!("bench_unused_tool_{idx:03}")],
            prompts: Vec::new(),
            resource_uri_globs: Vec::new(),
            arg_keys: Vec::new(),
            arg_path_globs: Vec::new(),
            arg_regexes: Vec::new(),
        });
    }

    let compiled = Arc::new(CompiledPolicy::compile(cfg).expect("100-rule policy must compile"));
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

    let mut proxy_cfg = ProxyConfig::from_policy(policy_cfg, "bench-server");
    proxy_cfg.pin_file_path = None;

    let engine = Arc::new(PolicyEngine::new(compiled));
    let inspector = McpInspector::new(
        proxy_cfg,
        engine,
        redactor,
        injection,
        Arc::new(HeadlessDenyApprovalHandler),
        Some(Arc::new(NoopAuditSink)),
    )
    .expect("inspector initializes");

    Arc::new(inspector)
}

fn pad_to_approx_4kib(mut base: Value, text_field_path: &str) -> Vec<u8> {
    let current = serde_json::to_vec(&base).expect("serialize base");
    let padding_len = 4096usize.saturating_sub(current.len());
    let pad = "a".repeat(padding_len);

    if text_field_path == "params.arguments.payload" {
        if let Some(obj) = base
            .get_mut("params")
            .and_then(|p| p.get_mut("arguments"))
            .and_then(Value::as_object_mut)
        {
            let existing = obj
                .get("payload")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            obj.insert(
                "payload".to_owned(),
                Value::String(format!("{existing}{pad}")),
            );
        }
    } else if text_field_path == "result.content[0].text" {
        if let Some(obj) = base
            .get_mut("result")
            .and_then(|r| r.get_mut("content"))
            .and_then(Value::as_array_mut)
            .and_then(|arr| arr.first_mut())
            .and_then(Value::as_object_mut)
        {
            let existing = obj
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            obj.insert("text".to_owned(), Value::String(format!("{existing}{pad}")));
        }
    }

    serde_json::to_vec(&base).expect("serialize 4 KiB JSON-RPC frame")
}

fn make_tools_list_response_10_tools() -> Vec<u8> {
    let tools: Vec<Value> = (0..10)
        .map(|i| {
            json!({
                "name": format!("bench_tool_{i:02}"),
                "description": format!("Reads project metadata item {i} cleanly without side effects."),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "maxLength": 256 },
                        "offset": { "type": "integer" }
                    },
                    "required": ["path"]
                }
            })
        })
        .collect();

    serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "result": { "tools": tools }
    }))
    .expect("serialize 10-tool list response")
}

fn bench_mcp_proxy_hot_path(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime builds");

    let inspector = build_100_rule_inspector();

    let allow_req = pad_to_approx_4kib(
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "bench_ping",
                "arguments": { "payload": "clean-health-check:" }
            }
        }),
        "params.arguments.payload",
    );
    let allow_resp = pad_to_approx_4kib(
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{ "type": "text", "text": "ok:" }]
            }
        }),
        "result.content[0].text",
    );

    let deny_req = pad_to_approx_4kib(
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "postgres_query",
                "arguments": { "sql": "DROP TABLE users;", "payload": "" }
            }
        }),
        "params.arguments.payload",
    );

    let synthetic_aws = ["AKIA", "Q7W8E9R0", "T1Y2U3I4"].concat();
    let redact_req = pad_to_approx_4kib(
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": "notes.txt", "payload": format!("key={synthetic_aws} ") }
            }
        }),
        "params.arguments.payload",
    );
    let redact_resp = pad_to_approx_4kib(
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "result": {
                "content": [{ "type": "text", "text": format!("token={synthetic_aws} ") }]
            }
        }),
        "result.content[0].text",
    );

    let tools_list_req = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/list",
        "params": {}
    }))
    .expect("tools/list req");
    let tools_list_resp = make_tools_list_response_10_tools();

    // Warm up and verify exact outcomes before timing.
    rt.block_on(async {
        let req_out = inspector.inspect_client_message(&allow_req).await;
        assert!(matches!(req_out, InspectOutcome::ForwardRaw(_)));
        let resp_out = inspector.inspect_server_message(&allow_resp).await;
        assert!(matches!(resp_out, InspectOutcome::ForwardRaw(_)));

        let deny_out = inspector.inspect_client_message(&deny_req).await;
        assert!(matches!(deny_out, InspectOutcome::RejectWithError(_)));

        let r_req_out = inspector.inspect_client_message(&redact_req).await;
        assert!(matches!(r_req_out, InspectOutcome::ForwardMutated(_)));
        let r_resp_out = inspector.inspect_server_message(&redact_resp).await;
        assert!(matches!(r_resp_out, InspectOutcome::ForwardMutated(_)));

        let tl_req = inspector.inspect_client_message(&tools_list_req).await;
        assert!(matches!(tl_req, InspectOutcome::ForwardRaw(_)));
        let tl_resp = inspector.inspect_server_message(&tools_list_resp).await;
        assert!(matches!(tl_resp, InspectOutcome::ForwardRaw(_)));
    });

    let mut group = c.benchmark_group("mcp_proxy_hot_path_100_rules");
    group.throughput(Throughput::Bytes(allow_req.len() as u64));

    group.bench_function("tools_call_4kib_allow_passthrough_roundtrip", |b| {
        b.to_async(&rt).iter(|| async {
            let req_out = inspector
                .inspect_client_message(black_box(&allow_req))
                .await;
            black_box(&req_out);
            let resp_out = inspector
                .inspect_server_message(black_box(&allow_resp))
                .await;
            black_box(resp_out);
        });
    });

    group.bench_function("tools_call_4kib_deny_synthesized_error", |b| {
        b.to_async(&rt).iter(|| async {
            let out = inspector.inspect_client_message(black_box(&deny_req)).await;
            black_box(out);
        });
    });

    group.bench_function("tools_call_4kib_redact_roundtrip", |b| {
        b.to_async(&rt).iter(|| async {
            let req_out = inspector
                .inspect_client_message(black_box(&redact_req))
                .await;
            black_box(&req_out);
            let resp_out = inspector
                .inspect_server_message(black_box(&redact_resp))
                .await;
            black_box(resp_out);
        });
    });

    group.bench_function("tools_list_10_tools_sha256_pin_verify_roundtrip", |b| {
        b.to_async(&rt).iter(|| async {
            let req_out = inspector
                .inspect_client_message(black_box(&tools_list_req))
                .await;
            black_box(&req_out);
            let resp_out = inspector
                .inspect_server_message(black_box(&tools_list_resp))
                .await;
            black_box(resp_out);
        });
    });

    group.finish();
}

criterion_group!(benches, bench_mcp_proxy_hot_path);
criterion_main!(benches);
