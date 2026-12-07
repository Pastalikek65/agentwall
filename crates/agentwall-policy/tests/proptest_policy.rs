#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use agentwall_core::{Action, AuditSeverity, Decision, Direction, Target};
use agentwall_policy::{
    ApprovalConfig, AuditConfig, CompiledPolicy, DefaultsConfig, EvaluationContext,
    InjectionGuardConfig, McpConfig, McpRule, McpRuleDirection, POLICY_SCHEMA_VERSION,
    PolicyConfig, PolicyEngine, PolicyLoader, RedactionConfig, SandboxConfig, ShellConfig,
    ShellRule,
};
use proptest::prelude::*;
use serde_json::{Map, Value};

const REFERENCE_TOML: &str = include_str!("../../../examples/agentwall.toml");

fn reference_engine() -> &'static PolicyEngine {
    static ENGINE: OnceLock<PolicyEngine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let compiled = CompiledPolicy::from_toml_str(REFERENCE_TOML)
            .expect("reference policy must compile cleanly");
        PolicyEngine::new(Arc::new(compiled))
    })
}

fn arb_decision() -> impl Strategy<Value = Decision> {
    prop_oneof![
        Just(Decision::Allow),
        Just(Decision::Redact),
        Just(Decision::Ask),
        Just(Decision::Deny),
    ]
}

fn arb_direction() -> impl Strategy<Value = Direction> {
    prop_oneof![
        Just(Direction::Outbound),
        Just(Direction::Inbound),
        Just(Direction::Both),
    ]
}

fn arb_mcp_rule_direction() -> impl Strategy<Value = McpRuleDirection> {
    prop_oneof![
        Just(McpRuleDirection::Request),
        Just(McpRuleDirection::Response),
        Just(McpRuleDirection::Both),
    ]
}

fn arb_action() -> impl Strategy<Value = Action> {
    prop_oneof![
        Just(Action::McpToolCall),
        Just(Action::McpResourceRead),
        Just(Action::McpPromptGet),
        Just(Action::McpToolsList),
        Just(Action::ShellCommand),
        Just(Action::FileRead),
        Just(Action::FileWrite),
        Just(Action::NetworkConnect),
    ]
}

fn arb_tool_name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("read_file".to_owned()),
        Just("write_file".to_owned()),
        Just("search_files".to_owned()),
        Just("git_status".to_owned()),
        Just("git_push".to_owned()),
        Just("postgres_query".to_owned()),
        Just("unknown_tool".to_owned()),
    ]
}

fn arb_tool_glob() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("*".to_owned()),
        Just("read_*".to_owned()),
        Just("*_file".to_owned()),
        Just("git_*".to_owned()),
        Just("search_files".to_owned()),
        Just("postgres_*".to_owned()),
        Just("never_matches".to_owned()),
    ]
}

fn arb_server_name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("repo".to_owned()),
        Just("db".to_owned()),
        Just("fs".to_owned()),
        Just("external".to_owned()),
    ]
}

fn arb_mcp_rules() -> impl Strategy<Value = Vec<McpRule>> {
    prop::collection::vec(
        (
            arb_decision(),
            arb_mcp_rule_direction(),
            prop::collection::vec(arb_tool_glob(), 1..=3),
            prop::option::of(arb_server_name()),
        ),
        0..=12,
    )
    .prop_map(|specs| {
        specs
            .into_iter()
            .enumerate()
            .map(|(idx, (action, direction, tools, server))| McpRule {
                id: format!("mcp-rule-{idx}"),
                description: Some(format!("generated rule {idx}")),
                action,
                severity: AuditSeverity::Medium,
                direction,
                methods: vec!["tools/call".to_owned()],
                servers: server.into_iter().collect(),
                tools,
                prompts: Vec::new(),
                resource_uri_globs: Vec::new(),
                arg_keys: Vec::new(),
                arg_path_globs: Vec::new(),
                arg_regexes: Vec::new(),
            })
            .collect()
    })
}

fn arb_shell_exec() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("git".to_owned()),
        Just("cargo".to_owned()),
        Just("ls".to_owned()),
        Just("rm".to_owned()),
        Just("curl".to_owned()),
        Just("python3".to_owned()),
    ]
}

fn arb_shell_rules() -> impl Strategy<Value = Vec<ShellRule>> {
    prop::collection::vec(
        (
            arb_decision(),
            prop::collection::vec(
                prop_oneof![
                    arb_shell_exec(),
                    Just("*".to_owned()),
                    Just("g*".to_owned())
                ],
                1..=3,
            ),
            any::<bool>(),
        ),
        0..=12,
    )
    .prop_map(|specs| {
        specs
            .into_iter()
            .enumerate()
            .map(|(idx, (action, executables, pipe_to_shell))| ShellRule {
                id: format!("shell-rule-{idx}"),
                description: Some(format!("generated shell rule {idx}")),
                action,
                severity: AuditSeverity::Medium,
                executables,
                command_regexes: Vec::new(),
                path_globs: Vec::new(),
                pipe_to_shell,
            })
            .collect()
    })
}

fn arb_json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Number(n.into())),
        "\\PC{0,64}".prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=6).prop_map(Value::Array),
            prop::collection::vec(("\\PC{0,16}", inner), 0..=6).prop_map(|entries| {
                let mut map = Map::new();
                for (k, v) in entries {
                    map.insert(k, v);
                }
                Value::Object(map)
            }),
        ]
    })
}

fn arb_weird_string() -> impl Strategy<Value = String> {
    prop_oneof![
        "\\PC{0,128}",
        Just(String::new()),
        Just("./a/../../.ssh/id_rsa".to_owned()),
        Just(r"\\?\C:\Users\x\..\.ssh\id_rsa".to_owned()),
        Just("file:///home/u/../../.env".to_owned()),
        Just("rm\0-rf\u{202E}/".to_owned()),
        Just("\\\\server\\share\\..\\..\\secret".to_owned()),
    ]
}

fn build_mcp_config(default_mcp: Decision, rules: Vec<McpRule>) -> PolicyConfig {
    PolicyConfig {
        version: POLICY_SCHEMA_VERSION,
        defaults: DefaultsConfig {
            mcp_action: default_mcp,
            shell_action: Decision::Deny,
            headless_ask_fallback: Decision::Deny,
            on_policy_error: Decision::Deny,
        },
        approval: ApprovalConfig::default(),
        audit: AuditConfig::default(),
        mcp: McpConfig {
            rules,
            ..McpConfig::default()
        },
        shell: ShellConfig::default(),
        redaction: RedactionConfig::default(),
        injection_guard: InjectionGuardConfig::default(),
        sandbox: SandboxConfig::default(),
    }
}

fn build_shell_config(default_shell: Decision, rules: Vec<ShellRule>) -> PolicyConfig {
    PolicyConfig {
        version: POLICY_SCHEMA_VERSION,
        defaults: DefaultsConfig {
            mcp_action: Decision::Deny,
            shell_action: default_shell,
            headless_ask_fallback: Decision::Deny,
            on_policy_error: Decision::Deny,
        },
        approval: ApprovalConfig::default(),
        audit: AuditConfig::default(),
        mcp: McpConfig::default(),
        shell: ShellConfig {
            rules,
            ..ShellConfig::default()
        },
        redaction: RedactionConfig::default(),
        injection_guard: InjectionGuardConfig::default(),
        sandbox: SandboxConfig::default(),
    }
}

fn compile_engine(config: PolicyConfig) -> PolicyEngine {
    let compiled = CompiledPolicy::compile(config).expect("generated config must compile");
    PolicyEngine::new(Arc::new(compiled))
}

fn matching_mcp_rule(id: &str, action: Decision, tool: &str) -> McpRule {
    McpRule {
        id: id.to_owned(),
        description: None,
        action,
        severity: AuditSeverity::High,
        direction: McpRuleDirection::Both,
        methods: vec!["tools/call".to_owned()],
        servers: Vec::new(),
        tools: vec![tool.to_owned()],
        prompts: Vec::new(),
        resource_uri_globs: Vec::new(),
        arg_keys: Vec::new(),
        arg_path_globs: Vec::new(),
        arg_regexes: Vec::new(),
    }
}

fn matching_shell_rule(id: &str, action: Decision, executable: &str) -> ShellRule {
    ShellRule {
        id: id.to_owned(),
        description: None,
        action,
        severity: AuditSeverity::High,
        executables: vec![executable.to_owned()],
        command_regexes: Vec::new(),
        path_globs: Vec::new(),
        pipe_to_shell: false,
    }
}

fn permute<T: Clone>(items: &[T], keys: &[u64]) -> Vec<T> {
    let mut indexed: Vec<(u64, usize, T)> = items
        .iter()
        .enumerate()
        .map(|(i, item)| (keys.get(i).copied().unwrap_or(i as u64), i, item.clone()))
        .collect();
    indexed.sort_by_key(|(k, i, _)| (*k, *i));
    indexed.into_iter().map(|(_, _, item)| item).collect()
}

proptest! {
    /// For every policy P and request r, repeated evaluation and independently compiled
    /// instances return bit-for-bit identical `PolicyEvaluation` results (INV-02).
    #[test]
    fn prop_policy_determinism(
        default_mcp in arb_decision(),
        rules in arb_mcp_rules(),
        direction in arb_direction(),
        server in arb_server_name(),
        tool in arb_tool_name(),
    ) {
        let cfg = build_mcp_config(default_mcp, rules);
        let engine_a = compile_engine(cfg.clone());
        let engine_b = compile_engine(cfg);
        let ctx = EvaluationContext::new(
            Action::McpToolCall,
            direction,
            Target::mcp_tool(server, tool, None),
        );

        let first = engine_a.evaluate(&ctx);
        let second = engine_a.evaluate(&ctx);
        let from_recompiled = engine_b.evaluate(&ctx);

        prop_assert_eq!(&first, &second);
        prop_assert_eq!(&first, &from_recompiled);
    }

    /// Verifies Deny-overrides dominance, Ask/Redact monotonicity, additive `redact_payload`,
    /// and strict rule-permutation invariance across arbitrary MCP policies (INV-02).
    #[test]
    fn prop_deny_dominance_monotonicity(
        default_mcp in arb_decision(),
        rules in arb_mcp_rules(),
        perm_keys in prop::collection::vec(any::<u64>(), 0..=12),
        direction in arb_direction(),
        server in arb_server_name(),
        tool in arb_tool_name(),
    ) {
        let ctx = EvaluationContext::new(
            Action::McpToolCall,
            direction,
            Target::mcp_tool(server, tool.clone(), None),
        );

        let base_eval = compile_engine(build_mcp_config(default_mcp, rules.clone())).evaluate(&ctx);

        // 1. Structural winning-rule & redact_payload invariant.
        if base_eval.default_applied {
            prop_assert!(base_eval.matched_rules.is_empty());
            prop_assert_eq!(base_eval.winning_rule_id.as_deref(), None);
            prop_assert_eq!(base_eval.decision, default_mcp);
            prop_assert_eq!(base_eval.redact_payload, default_mcp == Decision::Redact);
        } else {
            let expected_winner = base_eval
                .matched_rules
                .iter()
                .find(|r| r.decision == base_eval.decision)
                .map(|r| r.rule_id.as_str());
            prop_assert_eq!(base_eval.winning_rule_id.as_deref(), expected_winner);
        }

        // 2. Permutation invariance: reordering rules never alters decision, redact_payload,
        //    default_applied, or the set of matched rule IDs.
        let shuffled = permute(&rules, &perm_keys);
        let perm_eval = compile_engine(build_mcp_config(default_mcp, shuffled)).evaluate(&ctx);
        prop_assert_eq!(perm_eval.decision, base_eval.decision);
        prop_assert_eq!(perm_eval.redact_payload, base_eval.redact_payload);
        prop_assert_eq!(perm_eval.default_applied, base_eval.default_applied);
        let base_ids: BTreeSet<&str> = base_eval.matched_rules.iter().map(|r| r.rule_id.as_str()).collect();
        let perm_ids: BTreeSet<&str> = perm_eval.matched_rules.iter().map(|r| r.rule_id.as_str()).collect();
        prop_assert_eq!(perm_ids, base_ids);

        // 3. Appending a matching Deny rule ALWAYS yields Deny with redact_payload = false.
        let mut with_deny = rules.clone();
        with_deny.push(matching_mcp_rule("added-deny", Decision::Deny, &tool));
        let deny_eval = compile_engine(build_mcp_config(default_mcp, with_deny)).evaluate(&ctx);
        prop_assert_eq!(deny_eval.decision, Decision::Deny);
        prop_assert!(!deny_eval.redact_payload);
        prop_assert!(!deny_eval.default_applied);

        // 4. Appending a matching Ask rule never downgrades Deny, yields Ask otherwise,
        //    and preserves redact_payload = true iff a Redact rule matched.
        let mut with_ask = rules.clone();
        with_ask.push(matching_mcp_rule("added-ask", Decision::Ask, &tool));
        let ask_eval = compile_engine(build_mcp_config(default_mcp, with_ask)).evaluate(&ctx);
        let had_redact_rule = base_eval
            .matched_rules
            .iter()
            .any(|r| r.decision == Decision::Redact);
        if !base_eval.default_applied && base_eval.decision == Decision::Deny {
            prop_assert_eq!(ask_eval.decision, Decision::Deny);
            prop_assert!(!ask_eval.redact_payload);
        } else {
            prop_assert_eq!(ask_eval.decision, Decision::Ask);
            prop_assert_eq!(ask_eval.redact_payload, had_redact_rule);
        }

        // 5. Appending a matching Redact rule upgrades Allow -> (Redact, true) and
        //    Ask -> (Ask, true), while never weakening Deny.
        let mut with_redact = rules;
        with_redact.push(matching_mcp_rule("added-redact", Decision::Redact, &tool));
        let redact_eval = compile_engine(build_mcp_config(default_mcp, with_redact)).evaluate(&ctx);
        if base_eval.default_applied {
            prop_assert_eq!(redact_eval.decision, Decision::Redact);
            prop_assert!(redact_eval.redact_payload);
        } else {
            match base_eval.decision {
                Decision::Allow | Decision::Redact => {
                    prop_assert_eq!(redact_eval.decision, Decision::Redact);
                    prop_assert!(redact_eval.redact_payload);
                }
                Decision::Ask => {
                    prop_assert_eq!(redact_eval.decision, Decision::Ask);
                    prop_assert!(redact_eval.redact_payload);
                }
                Decision::Deny => {
                    prop_assert_eq!(redact_eval.decision, Decision::Deny);
                    prop_assert!(!redact_eval.redact_payload);
                }
            }
        }
    }

    /// Mirrors permutation invariance and Deny dominance across generated shell rule sets.
    #[test]
    fn prop_shell_deny_dominance_and_permutation(
        default_shell in arb_decision(),
        rules in arb_shell_rules(),
        perm_keys in prop::collection::vec(any::<u64>(), 0..=12),
        executable in arb_shell_exec(),
        pipe_to_shell in any::<bool>(),
    ) {
        let mut target = Target::shell(vec![executable.clone(), "arg".to_owned()]);
        target.pipe_to_shell = pipe_to_shell;
        let ctx = EvaluationContext::new(Action::ShellCommand, Direction::Outbound, target);

        let base_eval = compile_engine(build_shell_config(default_shell, rules.clone())).evaluate(&ctx);
        let shuffled = permute(&rules, &perm_keys);
        let perm_eval = compile_engine(build_shell_config(default_shell, shuffled)).evaluate(&ctx);

        prop_assert_eq!(perm_eval.decision, base_eval.decision);
        prop_assert_eq!(perm_eval.redact_payload, base_eval.redact_payload);
        prop_assert_eq!(perm_eval.default_applied, base_eval.default_applied);

        let mut with_deny = rules;
        with_deny.push(matching_shell_rule("added-shell-deny", Decision::Deny, &executable));
        let deny_eval = compile_engine(build_shell_config(default_shell, with_deny)).evaluate(&ctx);
        prop_assert_eq!(deny_eval.decision, Decision::Deny);
        prop_assert!(!deny_eval.redact_payload);
    }

    /// Arbitrary contexts, adversarial UTF-8 paths, and nested JSON values NEVER panic
    /// when evaluated against the full reference `examples/agentwall.toml` engine (INV-03).
    #[test]
    fn prop_never_panics_on_arbitrary_contexts_and_paths(
        action in arb_action(),
        direction in arb_direction(),
        server in prop::option::of(arb_weird_string()),
        tool in prop::option::of(arb_weird_string()),
        resource_uri in prop::option::of(arb_weird_string()),
        prompt in prop::option::of(arb_weird_string()),
        executable in prop::option::of(arb_weird_string()),
        argv in prop::collection::vec(arb_weird_string(), 0..=8),
        command_line in prop::option::of(arb_weird_string()),
        pipe_to_shell in any::<bool>(),
        path in prop::option::of(arb_weird_string()),
        paths in prop::collection::vec(arb_weird_string(), 0..=6),
        cwd in prop::option::of(arb_weird_string()),
        arguments in prop::option::of(arb_json_value()),
    ) {
        let target = Target {
            server,
            tool,
            resource_uri,
            prompt,
            executable,
            argv,
            command_line,
            pipe_to_shell,
            path,
            paths,
            network_target: None,
            arguments,
        };
        let mut ctx = EvaluationContext::new(action, direction, target);
        ctx.cwd = cwd;

        let engine = reference_engine();
        let eval = engine.evaluate(&ctx);

        // Determinism and core output consistency hold for every arbitrary input.
        prop_assert_eq!(eval.clone(), engine.evaluate(&ctx));
        if eval.default_applied {
            prop_assert_eq!(eval.winning_rule_id, None);
            prop_assert!(eval.matched_rules.is_empty());
        } else {
            prop_assert!(eval.winning_rule_id.is_some());
            let has_redact = eval.matched_rules.iter().any(|r| r.decision == Decision::Redact);
            let expected_redact = eval.decision == Decision::Redact
                || (eval.decision == Decision::Ask && has_redact);
            prop_assert_eq!(eval.redact_payload, expected_redact);
        }
    }

    /// Arbitrary UTF-8 passed to `PolicyLoader::load_and_validate_str` fails closed cleanly
    /// and never panics (INV-01).
    #[test]
    fn prop_arbitrary_toml_loader_never_panics(raw in "\\PC{0,256}") {
        let _ = PolicyLoader::load_and_validate_str(&raw);
    }
}
