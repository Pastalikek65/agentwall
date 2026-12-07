use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::action::{Action, Direction};
use crate::canonical_json::canonical_json;
use crate::decision::Decision;
use crate::error::CoreError;

/// Current audit checkpoint schema version.
pub const AUDIT_SCHEMA_VERSION: u32 = 1;

/// Severity classification for policy rules, alerts, and audit events.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl AuditSeverity {
    /// Returns the canonical lowercase `snake_case` string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Returns `true` for `High` or `Critical` severities requiring extra approval friction.
    pub const fn is_high_risk(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

impl fmt::Display for AuditSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Honest OS isolation enforcement level per security dimension (`ADR-0003`, `INV-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementLevel {
    /// Enforced by an OS kernel security boundary (namespace, LSM, MACF, Job Object)
    /// that an unprivileged child process cannot bypass from userspace.
    KernelEnforced,
    /// Enforced by pre-execution setup, wrapper conventions, or partial OS limits
    /// that reduce risk without a non-bypassable kernel MAC guarantee.
    BestEffortWrapper,
    /// Not provided by the host OS backend; reported honestly with zero fallback theater.
    Unsupported,
}

/// Machine-readable OS sandbox capability disclosure reported by `SandboxBackend` (`INV-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    pub filesystem_isolation: EnforcementLevel,
    pub network_isolation: EnforcementLevel,
    pub process_containment: EnforcementLevel,
    pub env_scrubbing: EnforcementLevel,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl CapabilitySet {
    /// Returns `true` if the host backend provides kernel-enforced filesystem isolation.
    pub const fn has_kernel_filesystem_isolation(&self) -> bool {
        matches!(self.filesystem_isolation, EnforcementLevel::KernelEnforced)
    }
}

/// Pre-redacted structured audit payload serialized canonically before hashing (`INV-08`).
///
/// Callers MUST ensure all untrusted string fields have been passed through
/// `agentwall-redact` prior to constructing this payload so raw secrets never
/// enter the audit store or hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventPayload {
    /// Event category identifier (e.g., `"mcp.tools_call"`, `"shell.exec"`, `"mcp.tool_pin_mismatch"`).
    pub event_type: String,
    /// Mediated action class.
    pub action: Action,
    /// Traffic direction.
    pub direction: Direction,
    /// Effective enforcement decision.
    pub decision: Decision,
    /// Event severity.
    pub severity: AuditSeverity,
    /// Whether content redaction was required by policy evaluation.
    pub redact_payload: bool,
    /// Winning rule ID (`None` if `[defaults]` fallback applied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_rule_id: Option<String>,
    /// All matching rule IDs in declaration order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_rule_ids: Vec<String>,
    /// Human-readable deterministic explanation (already redacted).
    pub reason: String,
    /// Optional session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional request identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Redacted summary of the action target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_summary: Option<String>,
    /// Count of redacted spans scrubbed prior to persistence.
    #[serde(default)]
    pub redaction_count: usize,
    /// Distinct detector kinds triggered during redaction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redaction_kinds: Vec<String>,
    /// Active OS sandbox backend name (for `agentwall run` events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_backend: Option<String>,
    /// Exact OS sandbox `CapabilitySet` enforced for the execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_capabilities: Option<CapabilitySet>,
    /// Optional bounded, pre-redacted payload preview (only when explicitly enabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_preview: Option<String>,
    /// Additional deterministic key-value attributes (already redacted).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Persistable audit event combining a UTC RFC 3339 timestamp with a pre-redacted payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// UTC RFC 3339 timestamp (e.g., `"2026-12-07T07:38:04Z"`).
    pub timestamp_utc: String,
    /// Pre-redacted structured payload.
    pub payload: AuditEventPayload,
}

impl AuditEvent {
    /// Constructs an `AuditEvent` from a UTC timestamp and a pre-redacted `AuditEventPayload`.
    ///
    /// This constructor marks the `INV-08` redaction-before-persistence boundary:
    /// callers must scrub all untrusted strings before calling this function.
    pub fn from_redacted(timestamp_utc: impl Into<String>, payload: AuditEventPayload) -> Self {
        Self {
            timestamp_utc: timestamp_utc.into(),
            payload,
        }
    }

    /// Serializes this event's `payload` into canonical sorted-key compact JSON.
    pub fn canonical_payload_json(&self) -> Result<String, CoreError> {
        let value = serde_json::to_value(&self.payload)?;
        canonical_json(&value)
    }
}

/// External head checkpoint anchor used to detect tail truncation and full-DB rewrites (`ADR-0003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    /// Checkpoint schema version (`AUDIT_SCHEMA_VERSION == 1`).
    pub schema_version: u32,
    /// Sequence number of the anchored chain record (`>= 1`).
    pub seq: u64,
    /// Lowercase 64-character hex encoding of the 32-byte `entry_hash` at `seq`.
    pub entry_hash: String,
    /// UTC RFC 3339 timestamp of the anchored record.
    pub timestamp_utc: String,
    /// Optional lowercase hex-encoded HMAC-SHA256 authentication tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_sha256: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order_and_high_risk_classification() {
        assert!(AuditSeverity::Info < AuditSeverity::Low);
        assert!(AuditSeverity::Low < AuditSeverity::Medium);
        assert!(AuditSeverity::Medium < AuditSeverity::High);
        assert!(AuditSeverity::High < AuditSeverity::Critical);
        assert!(!AuditSeverity::Medium.is_high_risk());
        assert!(AuditSeverity::High.is_high_risk());
        assert!(AuditSeverity::Critical.is_high_risk());
    }

    #[test]
    fn capability_set_honestly_reports_kernel_fs_isolation() {
        let windows_caps = CapabilitySet {
            filesystem_isolation: EnforcementLevel::Unsupported,
            network_isolation: EnforcementLevel::Unsupported,
            process_containment: EnforcementLevel::KernelEnforced,
            env_scrubbing: EnforcementLevel::BestEffortWrapper,
            notes: vec!["Windows Job Objects do not provide kernel MAC isolation".into()],
        };
        assert!(!windows_caps.has_kernel_filesystem_isolation());

        let linux_caps = CapabilitySet {
            filesystem_isolation: EnforcementLevel::KernelEnforced,
            network_isolation: EnforcementLevel::KernelEnforced,
            process_containment: EnforcementLevel::KernelEnforced,
            env_scrubbing: EnforcementLevel::KernelEnforced,
            notes: vec![],
        };
        assert!(linux_caps.has_kernel_filesystem_isolation());
    }

    #[test]
    fn audit_event_serializes_canonically() {
        let event = AuditEvent::from_redacted(
            "2026-12-07T07:38:04Z",
            AuditEventPayload {
                event_type: "mcp.tools_call".into(),
                action: Action::McpToolCall,
                direction: Direction::Outbound,
                decision: Decision::Deny,
                severity: AuditSeverity::Critical,
                redact_payload: false,
                winning_rule_id: Some("mcp-deny-secret-file-tool-args".into()),
                matched_rule_ids: vec!["mcp-deny-secret-file-tool-args".into()],
                reason: "Blocked credential path".into(),
                session_id: Some("sess-1".into()),
                request_id: Some("42".into()),
                target_summary: Some("fs:read_file".into()),
                redaction_count: 0,
                redaction_kinds: vec![],
                sandbox_backend: None,
                sandbox_capabilities: None,
                redacted_preview: None,
                metadata: BTreeMap::new(),
            },
        );

        let canon = event
            .canonical_payload_json()
            .expect("canonical payload JSON");
        // Keys must be lexicographically sorted (`action` before `decision` before `direction`).
        let action_idx = canon.find("\"action\":").expect("action key");
        let decision_idx = canon.find("\"decision\":").expect("decision key");
        let direction_idx = canon.find("\"direction\":").expect("direction key");
        assert!(action_idx < decision_idx);
        assert!(decision_idx < direction_idx);
    }
}
