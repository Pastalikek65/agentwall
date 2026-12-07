//! Structured error types and JSON-RPC 2.0 error codes for `agentwall-mcp` (`ADR-0002`).

use thiserror::Error;

/// Standard JSON-RPC 2.0 parse error (`Invalid JSON was received`).
pub const ERR_PARSE: i64 = -32700;

/// Standard JSON-RPC 2.0 invalid request (`The JSON sent is not a valid Request object`).
pub const ERR_INVALID_REQUEST: i64 = -32600;

/// Standard JSON-RPC 2.0 internal error.
pub const ERR_INTERNAL: i64 = -32603;

/// Generic JSON-RPC 2.0 server/transport error (e.g., upstream frame failure or in-flight limit).
pub const ERR_SERVER_ERROR: i64 = -32000;

/// `agentwall` policy denied the request or failed closed on a policy/redaction/audit fault.
pub const ERR_POLICY_DENIED: i64 = -32001;

/// `agentwall` interactive approval was denied, timed out, or failed closed in headless mode.
pub const ERR_APPROVAL_DENIED: i64 = -32002;

/// `agentwall` detected a `tools/list` SHA-256 schema pin mismatch or unpinned tool (`INV-07`).
pub const ERR_TOOL_PIN_MISMATCH: i64 = -32003;

/// `agentwall` blocked a tool-poisoning or indirect prompt-injection payload (`TM-01` / `TM-02`).
pub const ERR_INJECTION_BLOCKED: i64 = -32004;

/// Errors produced during MCP framing, JSON-RPC validation, tool pinning, inspection, or proxying.
#[derive(Debug, Error)]
pub enum McpError {
    /// A single JSON-RPC frame exceeded the configured `max_frame_bytes` ceiling (`INV-05`).
    #[error("JSON-RPC frame exceeds max_frame_bytes limit of {max_bytes} bytes")]
    FrameTooLarge {
        /// Configured maximum frame payload length in bytes.
        max_bytes: usize,
    },

    /// JSON container nesting depth exceeded `max_json_depth` (`INV-05`).
    #[error("JSON nesting depth exceeds max_json_depth limit of {max_depth}")]
    JsonDepthExceeded {
        /// Configured maximum container nesting depth.
        max_depth: usize,
    },

    /// JSON-RPC batch array exceeded the internal element ceiling (`ADR-0002`).
    #[error("JSON-RPC batch size {actual} exceeds maximum allowed size of {max_batch_size}")]
    BatchTooLarge {
        /// Number of elements found in the batch array.
        actual: usize,
        /// Hard upper bound on batch elements.
        max_batch_size: usize,
    },

    /// Raw wire bytes were not valid UTF-8.
    #[error("invalid UTF-8 in JSON-RPC frame: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),

    /// JSON syntax or deserialization failure.
    #[error("malformed JSON-RPC payload: {0}")]
    InvalidJson(#[from] serde_json::Error),

    /// Structurally invalid JSON-RPC 2.0 envelope.
    #[error("invalid JSON-RPC 2.0 message: {0}")]
    InvalidProtocol(String),

    /// In-flight request correlation table reached `max_inflight_requests` (`INV-06`).
    #[error("in-flight JSON-RPC request table full (limit: {max_inflight})")]
    InflightLimitExceeded {
        /// Configured concurrent in-flight request ceiling.
        max_inflight: usize,
    },

    /// Duplicate active in-flight JSON-RPC request identifier (`INV-06`).
    #[error("duplicate in-flight JSON-RPC request id: {id}")]
    DuplicateRequestId {
        /// Canonical string rendering of the colliding ID.
        id: String,
    },

    /// Tool schema pin-store load, validation, or atomic persistence failure (`INV-07`).
    #[error("tool pin store error: {0}")]
    PinStore(String),

    /// Underlying `agentwall-core` error.
    #[error("core error: {0}")]
    Core(#[from] agentwall_core::CoreError),

    /// Underlying `agentwall-redact` scanning error (e.g., `InputTooLarge`).
    #[error("redaction/injection scan error: {0}")]
    Redact(#[from] agentwall_redact::RedactError),

    /// Underlying I/O error.
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid proxy or transport configuration.
    #[error("invalid MCP proxy configuration: {0}")]
    Config(String),

    /// Transport-specific runtime failure (`stdio` or `http`).
    #[error("MCP transport error: {0}")]
    Transport(String),
}
