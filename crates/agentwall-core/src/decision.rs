use std::fmt;

use serde::{Deserialize, Serialize};

/// Policy enforcement decision lattice.
///
/// Variant declaration order encodes the strict fail-closed Deny-overrides
/// total order: `Allow < Redact < Ask < Deny`.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Permit execution (byte-exact passthrough if untouched by global redaction).
    Allow,
    /// Permit execution only after scrubbing matched/detected sensitive content.
    Redact,
    /// Pause for interactive operator approval via controlling TTY; fail closed on timeout/headless.
    Ask,
    /// Hard block; request or command must never execute.
    #[default]
    Deny,
}

impl Decision {
    /// Returns the canonical lowercase `snake_case` schema string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Redact => "redact",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }

    /// Returns the uppercase display badge used in TUI and reports.
    pub const fn as_badge(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Redact => "REDACT",
            Self::Ask => "ASK",
            Self::Deny => "DENY",
        }
    }

    /// Returns `true` if this decision blocks execution immediately.
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Deny)
    }

    /// Returns `true` if this decision requires interactive operator approval.
    pub const fn requires_approval(self) -> bool {
        matches!(self, Self::Ask)
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Record of an individual policy rule that matched an evaluation context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMatch {
    /// Unique identifier of the matching rule (`id` in `agentwall.toml`).
    pub rule_id: String,
    /// Decision declared by the matching rule.
    pub decision: Decision,
    /// Optional human-readable description from the rule definition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl RuleMatch {
    /// Creates a new `RuleMatch`.
    pub fn new(
        rule_id: impl Into<String>,
        decision: Decision,
        description: Option<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            decision,
            description,
        }
    }
}

/// Complete deterministic outcome of evaluating a policy against a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    /// Winning control-flow decision under `Deny > Ask > Redact > Allow`.
    pub decision: Decision,
    /// `true` whenever content redaction MUST execute if traffic proceeds
    /// (computed *after* `[defaults]` fallback resolution):
    /// `true` when `decision == Decision::Redact` (from a rule or `[defaults]` fallback),
    /// OR when `decision == Decision::Ask` and at least one matching rule specified `Redact`.
    pub redact_payload: bool,
    /// Ordered list of every rule that matched the action/target.
    pub matched_rules: Vec<RuleMatch>,
    /// Rule ID responsible for `decision` (`None` if `[defaults]` fallback applied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_rule_id: Option<String>,
    /// Human-readable deterministic explanation for TUI display and audit logs.
    pub reason: String,
    /// `true` when zero explicit rules matched and fail-closed default applied.
    pub default_applied: bool,
}

impl PolicyEvaluation {
    /// Resolves a deterministic `PolicyEvaluation` from an ordered list of matched rules
    /// and a fallback default decision, enforcing `Deny > Ask > Redact > Allow` and
    /// additive `Redact` composition.
    pub fn resolve(
        matched_rules: Vec<RuleMatch>,
        default_decision: Decision,
        default_reason: impl Into<String>,
    ) -> Self {
        if matched_rules.is_empty() {
            return Self {
                decision: default_decision,
                redact_payload: default_decision == Decision::Redact,
                matched_rules,
                winning_rule_id: None,
                reason: default_reason.into(),
                default_applied: true,
            };
        }

        // Compute the maximum decision under `Allow < Redact < Ask < Deny`,
        // selecting the first matching rule in declaration order with that decision.
        let mut winning_decision = Decision::Allow;
        for rule in &matched_rules {
            if rule.decision > winning_decision {
                winning_decision = rule.decision;
            }
        }

        let winning_rule = matched_rules
            .iter()
            .find(|r| r.decision == winning_decision);

        let has_redact_rule = matched_rules.iter().any(|r| r.decision == Decision::Redact);
        let redact_payload = winning_decision == Decision::Redact
            || (winning_decision == Decision::Ask && has_redact_rule);

        let (winning_rule_id, reason) = match winning_rule {
            Some(rule) => {
                let base_reason = match &rule.description {
                    Some(desc) if !desc.is_empty() => {
                        format!("matched rule '{}': {desc}", rule.rule_id)
                    }
                    _ => format!("matched rule '{}'", rule.rule_id),
                };
                let full_reason = if winning_decision == Decision::Ask && has_redact_rule {
                    format!("{base_reason} (with mandatory payload redaction)")
                } else {
                    base_reason
                };
                (Some(rule.rule_id.clone()), full_reason)
            }
            None => (None, default_reason.into()),
        };

        Self {
            decision: winning_decision,
            redact_payload,
            matched_rules,
            winning_rule_id,
            reason,
            default_applied: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_total_order_is_allow_lt_redact_lt_ask_lt_deny() {
        assert!(Decision::Allow < Decision::Redact);
        assert!(Decision::Redact < Decision::Ask);
        assert!(Decision::Ask < Decision::Deny);
        assert_eq!(Decision::default(), Decision::Deny);

        let mut list = [
            Decision::Deny,
            Decision::Allow,
            Decision::Ask,
            Decision::Redact,
        ];
        list.sort();
        assert_eq!(
            list,
            [
                Decision::Allow,
                Decision::Redact,
                Decision::Ask,
                Decision::Deny,
            ]
        );
    }

    #[test]
    fn decision_serde_uses_snake_case() {
        for (variant, expected) in [
            (Decision::Allow, "\"allow\""),
            (Decision::Redact, "\"redact\""),
            (Decision::Ask, "\"ask\""),
            (Decision::Deny, "\"deny\""),
        ] {
            let encoded = serde_json::to_string(&variant).expect("serialize decision");
            assert_eq!(encoded, expected);
            let decoded: Decision = serde_json::from_str(&encoded).expect("deserialize decision");
            assert_eq!(decoded, variant);
        }
    }

    #[test]
    fn evaluation_resolve_follows_truth_table() {
        // Empty matches -> fallback applied; Redact fallback sets redact_payload = true.
        let fallback_deny = PolicyEvaluation::resolve(vec![], Decision::Deny, "no rule matched");
        assert_eq!(fallback_deny.decision, Decision::Deny);
        assert!(!fallback_deny.redact_payload);
        assert!(fallback_deny.default_applied);
        assert_eq!(fallback_deny.winning_rule_id, None);

        let fallback_redact =
            PolicyEvaluation::resolve(vec![], Decision::Redact, "default redact applied");
        assert_eq!(fallback_redact.decision, Decision::Redact);
        assert!(fallback_redact.redact_payload);
        assert!(fallback_redact.default_applied);

        // Allow only
        let allow_only = PolicyEvaluation::resolve(
            vec![RuleMatch::new("r-allow", Decision::Allow, None)],
            Decision::Deny,
            "default",
        );
        assert_eq!(allow_only.decision, Decision::Allow);
        assert!(!allow_only.redact_payload);
        assert!(!allow_only.default_applied);
        assert_eq!(allow_only.winning_rule_id.as_deref(), Some("r-allow"));

        // Allow + Redact -> Redact with redact_payload = true
        let allow_redact = PolicyEvaluation::resolve(
            vec![
                RuleMatch::new("r-allow", Decision::Allow, None),
                RuleMatch::new("r-redact", Decision::Redact, Some("scrub".into())),
            ],
            Decision::Deny,
            "default",
        );
        assert_eq!(allow_redact.decision, Decision::Redact);
        assert!(allow_redact.redact_payload);
        assert_eq!(allow_redact.winning_rule_id.as_deref(), Some("r-redact"));

        // Ask + Redact + Allow -> Ask with redact_payload = true
        let ask_redact = PolicyEvaluation::resolve(
            vec![
                RuleMatch::new("r-allow", Decision::Allow, None),
                RuleMatch::new("r-redact", Decision::Redact, None),
                RuleMatch::new("r-ask", Decision::Ask, Some("confirm".into())),
            ],
            Decision::Deny,
            "default",
        );
        assert_eq!(ask_redact.decision, Decision::Ask);
        assert!(ask_redact.redact_payload);
        assert_eq!(ask_redact.winning_rule_id.as_deref(), Some("r-ask"));
        assert!(ask_redact.reason.contains("mandatory payload redaction"));

        // Ask without Redact -> Ask with redact_payload = false
        let ask_only = PolicyEvaluation::resolve(
            vec![
                RuleMatch::new("r-allow", Decision::Allow, None),
                RuleMatch::new("r-ask-1", Decision::Ask, None),
                RuleMatch::new("r-ask-2", Decision::Ask, None),
            ],
            Decision::Deny,
            "default",
        );
        assert_eq!(ask_only.decision, Decision::Ask);
        assert!(!ask_only.redact_payload);
        assert_eq!(ask_only.winning_rule_id.as_deref(), Some("r-ask-1"));

        // Deny + Ask + Redact + Allow -> Deny with redact_payload = false
        let deny_wins = PolicyEvaluation::resolve(
            vec![
                RuleMatch::new("r-allow", Decision::Allow, None),
                RuleMatch::new("r-redact", Decision::Redact, None),
                RuleMatch::new("r-ask", Decision::Ask, None),
                RuleMatch::new("r-deny-1", Decision::Deny, Some("blocked".into())),
                RuleMatch::new("r-deny-2", Decision::Deny, None),
            ],
            Decision::Allow,
            "default",
        );
        assert_eq!(deny_wins.decision, Decision::Deny);
        assert!(!deny_wins.redact_payload);
        assert_eq!(deny_wins.winning_rule_id.as_deref(), Some("r-deny-1"));
    }
}
