#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::sync::Arc;

use agentwall_core::Decision;
use agentwall_policy::{CompiledPolicy, EvaluationContext, PolicyEngine};
use serde::Deserialize;

const REFERENCE_TOML: &str = include_str!("../../../examples/agentwall.toml");
const GOLDEN_MATRIX_JSON: &str = include_str!("fixtures/golden_matrix.json");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldenCase {
    name: String,
    context: EvaluationContext,
    expected: ExpectedOutcome,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedOutcome {
    decision: Decision,
    redact_payload: bool,
    default_applied: bool,
    winning_rule_id: Option<String>,
    matched_rule_ids: Vec<String>,
}

#[test]
fn reference_policy_compiles_with_zero_warnings() {
    let compiled = CompiledPolicy::from_toml_str(REFERENCE_TOML)
        .expect("examples/agentwall.toml must compile cleanly");
    let report = compiled.validation_report();
    assert!(
        report.is_clean(),
        "examples/agentwall.toml must produce zero validation warnings, found: {:?}",
        report.warnings
    );
    assert_eq!(compiled.mcp_rule_count(), 10);
    assert_eq!(compiled.shell_rule_count(), 12);
}

#[test]
fn golden_decision_matrix_matches_exact_outcomes_and_covers_all_rules() {
    let compiled = Arc::new(
        CompiledPolicy::from_toml_str(REFERENCE_TOML)
            .expect("examples/agentwall.toml must compile cleanly"),
    );
    let engine = PolicyEngine::new(Arc::clone(&compiled));

    let cases: Vec<GoldenCase> =
        serde_json::from_str(GOLDEN_MATRIX_JSON).expect("parse golden_matrix.json");
    assert!(!cases.is_empty(), "golden matrix must not be empty");

    let mut seen_case_names = HashSet::new();
    let mut covered_rule_ids = HashSet::new();

    for case in &cases {
        assert!(
            seen_case_names.insert(case.name.as_str()),
            "duplicate golden case name '{}'",
            case.name
        );

        let actual = engine.evaluate(&case.context);
        let actual_ids: Vec<String> = actual
            .matched_rules
            .iter()
            .map(|r| r.rule_id.clone())
            .collect();

        for id in &actual_ids {
            covered_rule_ids.insert(id.clone());
        }

        assert_eq!(
            actual.decision, case.expected.decision,
            "case '{}': decision mismatch (reason: {})",
            case.name, actual.reason
        );
        assert_eq!(
            actual.redact_payload, case.expected.redact_payload,
            "case '{}': redact_payload mismatch",
            case.name
        );
        assert_eq!(
            actual.default_applied, case.expected.default_applied,
            "case '{}': default_applied mismatch",
            case.name
        );
        assert_eq!(
            actual.winning_rule_id, case.expected.winning_rule_id,
            "case '{}': winning_rule_id mismatch",
            case.name
        );
        assert_eq!(
            actual_ids, case.expected.matched_rule_ids,
            "case '{}': matched_rule_ids mismatch",
            case.name
        );
    }

    // Ensure every declared MCP and shell rule in examples/agentwall.toml is exercised.
    for rule in &compiled.config().mcp.rules {
        assert!(
            covered_rule_ids.contains(&rule.id),
            "MCP rule '{}' in examples/agentwall.toml is not exercised by golden_matrix.json",
            rule.id
        );
    }
    for rule in &compiled.config().shell.rules {
        assert!(
            covered_rule_ids.contains(&rule.id),
            "shell rule '{}' in examples/agentwall.toml is not exercised by golden_matrix.json",
            rule.id
        );
    }
}
