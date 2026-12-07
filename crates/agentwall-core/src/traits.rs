use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};

use crate::action::{Action, Direction, Target};
use crate::audit::{AuditEvent, AuditSeverity};
use crate::decision::PolicyEvaluation;
use crate::error::CoreError;

/// Object-safe boxed future type used across decoupled async trait boundaries.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Request presented to an [`ApprovalHandler`] when policy evaluates to `Decision::Ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// Mediated action requiring operator approval.
    pub action: Action,
    /// Traffic direction.
    pub direction: Direction,
    /// Structured target being acted upon.
    pub target: Target,
    /// Policy evaluation trace that triggered `Decision::Ask`.
    pub evaluation: PolicyEvaluation,
    /// Effective severity (used for high-risk confirmation friction).
    pub severity: AuditSeverity,
    /// Pre-redacted preview text (the TUI additionally sanitizes ANSI/control escapes).
    pub redacted_preview: String,
    /// Optional session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional JSON-RPC or trace request identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Operator response deadline in seconds (expiry fails closed).
    pub timeout_seconds: u64,
}

/// Decision returned by an [`ApprovalHandler`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOutcome {
    /// Operator approved this single call.
    ApprovedOnce,
    /// Operator approved matching calls for the current in-memory process session.
    ApprovedSession,
    /// Operator approved this single call only after mandatory payload redaction.
    ApprovedWithRedaction,
    /// Operator explicitly rejected the action.
    #[default]
    Denied,
    /// Operator did not respond before `timeout_seconds` (fail-closed).
    TimedOut,
    /// No controlling TTY was available in headless mode (fail-closed).
    HeadlessDenied,
}

impl ApprovalOutcome {
    /// Returns `true` if the action may proceed.
    pub const fn is_approved(self) -> bool {
        matches!(
            self,
            Self::ApprovedOnce | Self::ApprovedSession | Self::ApprovedWithRedaction
        )
    }

    /// Returns `true` if the operator explicitly required payload redaction upon approval.
    pub const fn requires_redaction(self) -> bool {
        matches!(self, Self::ApprovedWithRedaction)
    }
}

/// Transport-agnostic async interactive approval contract (`ADR-0002`).
///
/// Decouples `agentwall-mcp` and `agentwall-sandbox` from `ratatui` / TTY I/O in `agentwall-cli`.
pub trait ApprovalHandler: Send + Sync {
    /// Prompts the operator (or applies headless fail-closed policy) for an `Ask` decision.
    fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> BoxFuture<'_, Result<ApprovalOutcome, CoreError>>;
}

/// Fail-closed approval handler used in headless/CI mode (`tty_mode = "headless_deny"`).
#[derive(Debug, Default, Clone, Copy)]
pub struct HeadlessDenyApprovalHandler;

impl ApprovalHandler for HeadlessDenyApprovalHandler {
    fn request_approval(
        &self,
        _request: ApprovalRequest,
    ) -> BoxFuture<'_, Result<ApprovalOutcome, CoreError>> {
        Box::pin(async { Ok(ApprovalOutcome::HeadlessDenied) })
    }
}

/// Decoupled async persistence sink for pre-redacted [`AuditEvent`] records (`ADR-0003`).
///
/// Decouples `agentwall-mcp` and `agentwall-sandbox` from `rusqlite` in `agentwall-cli`.
pub trait AuditSink: Send + Sync {
    /// Enqueues or persists a pre-redacted [`AuditEvent`].
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), CoreError>>;

    /// Flushes buffered audit records to durable storage.
    fn flush(&self) -> BoxFuture<'_, Result<(), CoreError>>;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use crate::audit::AuditEventPayload;
    use crate::decision::Decision;

    use super::*;

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("test future unexpectedly returned Pending"),
        }
    }

    #[derive(Debug, Default)]
    struct MemoryAuditSink {
        events: Mutex<Vec<AuditEvent>>,
        flushed: Mutex<bool>,
    }

    impl AuditSink for MemoryAuditSink {
        fn record(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), CoreError>> {
            Box::pin(async move {
                self.events
                    .lock()
                    .map_err(|e| CoreError::AuditSink(e.to_string()))?
                    .push(event);
                Ok(())
            })
        }

        fn flush(&self) -> BoxFuture<'_, Result<(), CoreError>> {
            Box::pin(async move {
                *self
                    .flushed
                    .lock()
                    .map_err(|e| CoreError::AuditSink(e.to_string()))? = true;
                Ok(())
            })
        }
    }

    #[test]
    fn traits_are_object_safe_and_fail_closed_headless_handler_works() {
        let handler: Arc<dyn ApprovalHandler> = Arc::new(HeadlessDenyApprovalHandler);
        let req = ApprovalRequest {
            action: Action::McpToolCall,
            direction: Direction::Outbound,
            target: Target::mcp_tool("git", "git_push", None),
            evaluation: PolicyEvaluation::resolve(vec![], Decision::Ask, "default ask"),
            severity: AuditSeverity::High,
            redacted_preview: "git_push {}".into(),
            session_id: Some("s1".into()),
            request_id: Some("1".into()),
            timeout_seconds: 60,
        };

        let outcome = block_on_ready(handler.request_approval(req)).expect("headless outcome");
        assert_eq!(outcome, ApprovalOutcome::HeadlessDenied);
        assert!(!outcome.is_approved());
        assert!(ApprovalOutcome::ApprovedOnce.is_approved());
        assert!(!ApprovalOutcome::ApprovedOnce.requires_redaction());
        assert!(ApprovalOutcome::ApprovedSession.is_approved());
        assert!(!ApprovalOutcome::ApprovedSession.requires_redaction());
        assert!(ApprovalOutcome::ApprovedWithRedaction.is_approved());
        assert!(ApprovalOutcome::ApprovedWithRedaction.requires_redaction());
        assert!(!ApprovalOutcome::Denied.is_approved());
        assert!(!ApprovalOutcome::TimedOut.is_approved());

        let encoded = serde_json::to_string(&ApprovalOutcome::ApprovedWithRedaction)
            .expect("serialize approved_with_redaction");
        assert_eq!(encoded, "\"approved_with_redaction\"");
        let decoded: ApprovalOutcome =
            serde_json::from_str(&encoded).expect("deserialize approved_with_redaction");
        assert_eq!(decoded, ApprovalOutcome::ApprovedWithRedaction);

        let mem_sink = Arc::new(MemoryAuditSink::default());
        let sink: Arc<dyn AuditSink> = mem_sink.clone();
        let event = AuditEvent::from_redacted(
            "2026-12-07T07:38:04Z",
            AuditEventPayload {
                event_type: "test".into(),
                action: Action::ShellCommand,
                direction: Direction::Outbound,
                decision: Decision::Allow,
                severity: AuditSeverity::Info,
                redact_payload: false,
                winning_rule_id: None,
                matched_rule_ids: vec![],
                reason: "ok".into(),
                session_id: None,
                request_id: None,
                target_summary: None,
                redaction_count: 0,
                redaction_kinds: vec![],
                sandbox_backend: None,
                sandbox_capabilities: None,
                redacted_preview: None,
                metadata: BTreeMap::new(),
            },
        );
        block_on_ready(sink.record(event)).expect("record event");
        block_on_ready(sink.flush()).expect("flush sink");

        assert_eq!(mem_sink.events.lock().expect("lock events").len(), 1);
        assert!(*mem_sink.flushed.lock().expect("lock flushed"));
    }
}
