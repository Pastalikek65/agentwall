#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Transparent byte-exact Stdio and Streamable HTTP / legacy SSE JSON-RPC 2.0
//! Model Context Protocol (MCP) security proxy (`ADR-0002`).
//!
//! All transport adapters ([`stdio`] and [`http`]) feed into the single transport-agnostic
//! [`McpInspector`] state machine so policy enforcement, bidirectional zero-ReDoS secret
//! redaction, tool-poisoning / prompt-injection heuristics, `tools/list` SHA-256 schema
//! pinning, and pre-redacted audit emission remain identical across transports.

pub mod error;
pub mod framing;
pub mod http;
pub mod inspector;
pub mod pinning;
pub mod protocol;
pub mod stdio;

pub use error::{
    ERR_APPROVAL_DENIED, ERR_INJECTION_BLOCKED, ERR_INTERNAL, ERR_INVALID_REQUEST, ERR_PARSE,
    ERR_POLICY_DENIED, ERR_SERVER_ERROR, ERR_TOOL_PIN_MISMATCH, McpError,
};
pub use framing::{
    LineEnding, RawFrame, read_bounded_ndjson_frame, write_ndjson_frame, write_raw_frame,
};
pub use http::{HttpProxy, HttpProxyConfig, RunningHttpProxy};
pub use inspector::{InspectOutcome, McpInspector, ProxyConfig};
pub use pinning::{
    PIN_STORE_SCHEMA_VERSION, PinCheckOutcome, ToolFingerprint, ToolPinMismatch, ToolPinStore,
    compute_tool_fingerprint_hash, expand_tilde, format_utc_now,
};
pub use protocol::{
    JsonRpcId, MAX_BATCH_SIZE, MessageKind, check_json_depth, check_raw_json_depth,
    classify_message, extract_raw_id, parse_json_bounded, synthesize_error_response,
};
pub use stdio::{StdioProxy, StdioProxyStats};
