#![forbid(unsafe_code)]

//! Criterion hot-path benchmarks for `agentwall-policy` (`PolicyEngine::evaluate` across
//! a 100-rule compiled policy).

use std::sync::Arc;

use agentwall_core::{Action, Decision, Direction, RequestContext, Target};
use agentwall_policy::{CompiledPolicy, McpRule, PolicyEngine, PolicyLoader, ShellRule};
use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};

const REFERENCE_POLICY_TOML: &str = include_str!("../../../examples/agentwall.toml");

fn build_100_rule_engine() -> PolicyEngine {
    let mut cfg =
        PolicyLoader::from_str(REFERENCE_POLICY_TOML).expect("reference policy must parse");

    let current_total = cfg.mcp.rules.len() + cfg.shell.rules.len();
    let target_total = 100usize;
    let remaining = target_total.saturating_sub(current_total);

    let mcp_extra = remaining / 2;
    let shell_extra = remaining - mcp_extra;

    for idx in 0..mcp_extra {
        cfg.mcp.rules.push(McpRule {
            id: format!("bench-synthetic-mcp-{idx:03}"),
            description: Some("Synthetic benchmark MCP rule".to_owned()),
            action: Decision::Deny,
            severity: agentwall_core::AuditSeverity::Low,
            direction: agentwall_policy::McpRuleDirection::Request,
            methods: vec!["tools/call".to_owned()],
            servers: vec![format!("bench-server-{idx:03}")],
            tools: vec![format!("forbidden_bench_tool_{idx:03}")],
            prompts: Vec::new(),
            resource_uri_globs: Vec::new(),
            arg_keys: Vec::new(),
            arg_path_globs: Vec::new(),
            arg_regexes: Vec::new(),
        });
    }

    for idx in 0..shell_extra {
        cfg.shell.rules.push(ShellRule {
            id: format!("bench-synthetic-shell-{idx:03}"),
            description: Some("Synthetic benchmark shell rule".to_owned()),
            action: Decision::Deny,
            severity: agentwall_core::AuditSeverity::Low,
            executables: vec![format!("forbidden_bench_bin_{idx:03}")],
            command_regexes: Vec::new(),
            path_globs: Vec::new(),
            pipe_to_shell: false,
        });
    }

    // Ensure an explicit fast-path MCP allow rule exists for the `ALLOW` benchmark case.
    cfg.mcp.rules.push(McpRule {
        id: "bench-allow-fast-ping".to_owned(),
        description: Some("Allow benign benchmark ping tool".to_owned()),
        action: Decision::Allow,
        severity: agentwall_core::AuditSeverity::Info,
        direction: agentwall_policy::McpRuleDirection::Request,
        methods: vec!["tools/call".to_owned()],
        servers: Vec::new(),
        tools: vec!["bench_ping".to_owned()],
        prompts: Vec::new(),
        resource_uri_globs: Vec::new(),
        arg_keys: Vec::new(),
        arg_path_globs: Vec::new(),
        arg_regexes: Vec::new(),
    });

    assert!(
        cfg.mcp.rules.len() + cfg.shell.rules.len() >= 100,
        "benchmark policy must hold at least 100 rules"
    );

    let compiled = Arc::new(CompiledPolicy::compile(cfg).expect("100-rule policy must compile"));
    PolicyEngine::new(compiled)
}

fn bench_policy_eval(c: &mut Criterion) {
    let engine = build_100_rule_engine();

    let ctx_mcp_allow = RequestContext::new(
        Action::McpToolCall,
        Direction::Outbound,
        Target::mcp_tool(
            "bench-srv",
            "bench_ping",
            Some(serde_json::json!({ "query": "status", "limit": 10 })),
        ),
    );
    assert_eq!(engine.evaluate(&ctx_mcp_allow).decision, Decision::Allow);

    let ctx_mcp_deny_sql = RequestContext::new(
        Action::McpToolCall,
        Direction::Outbound,
        Target::mcp_tool(
            "postgres",
            "postgres_query",
            Some(serde_json::json!({ "sql": "DROP TABLE users;" })),
        ),
    );
    assert_eq!(engine.evaluate(&ctx_mcp_deny_sql).decision, Decision::Deny);

    let ctx_mcp_resource_deny = RequestContext::new(
        Action::McpResourceRead,
        Direction::Outbound,
        Target::mcp_resource("fs", "file:///workspace/repo/../../.ssh/id_rsa"),
    );
    assert_eq!(
        engine.evaluate(&ctx_mcp_resource_deny).decision,
        Decision::Deny
    );

    let ctx_shell_allow = RequestContext::new(
        Action::ShellCommand,
        Direction::Outbound,
        Target::shell(vec!["cargo".to_owned(), "test".to_owned()]),
    );
    assert_eq!(engine.evaluate(&ctx_shell_allow).decision, Decision::Allow);

    let ctx_shell_deny = RequestContext::new(
        Action::ShellCommand,
        Direction::Outbound,
        Target::shell(vec!["rm".to_owned(), "-rf".to_owned(), "/".to_owned()]),
    );
    assert_eq!(engine.evaluate(&ctx_shell_deny).decision, Decision::Deny);

    let mut group = c.benchmark_group("policy_eval_100_rules");
    group.bench_with_input(
        BenchmarkId::new("mcp_tools_call_allow", "100_rules"),
        &ctx_mcp_allow,
        |b, ctx| b.iter(|| black_box(engine.evaluate(black_box(ctx)))),
    );
    group.bench_with_input(
        BenchmarkId::new("mcp_tools_call_deny_sql", "100_rules"),
        &ctx_mcp_deny_sql,
        |b, ctx| b.iter(|| black_box(engine.evaluate(black_box(ctx)))),
    );
    group.bench_with_input(
        BenchmarkId::new("mcp_resource_traversal_deny", "100_rules"),
        &ctx_mcp_resource_deny,
        |b, ctx| b.iter(|| black_box(engine.evaluate(black_box(ctx)))),
    );
    group.bench_with_input(
        BenchmarkId::new("shell_command_allow", "100_rules"),
        &ctx_shell_allow,
        |b, ctx| b.iter(|| black_box(engine.evaluate(black_box(ctx)))),
    );
    group.bench_with_input(
        BenchmarkId::new("shell_command_deny", "100_rules"),
        &ctx_shell_deny,
        |b, ctx| b.iter(|| black_box(engine.evaluate(black_box(ctx)))),
    );
    group.finish();
}

criterion_group!(benches, bench_policy_eval);
criterion_main!(benches);
