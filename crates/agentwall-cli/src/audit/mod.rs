//! Tamper-evident hash-chained SQLite WAL audit store and offline verifier (`ADR-0003`, `INV-08`, `INV-09`).
//!
//! Architecture overview:
//! - [`SqliteAuditStore`] runs all `rusqlite` SQLite I/O exclusively on a dedicated OS writer
//!   thread (`"agentwall-audit-writer"`) in `WAL` + `synchronous = FULL` mode with bounded async
//!   backpressure over `tokio::sync::mpsc`.
//! - Every persisted event undergoes mandatory defense-in-depth redaction via `agentwall-redact`
//!   before canonical JSON serialization, SHA-256 hash chaining, and SQLite insertion (`INV-08`).
//! - [`verify_database`] streams records in O(1) memory, validates the domain-separated SHA-256
//!   chain and indexed SQL columns, and enforces fail-closed external checkpoint / HMAC anchoring
//!   against tail truncation and full-DB replacement (`INV-09`).
//! - [`export_database`] and [`compute_stats`] provide compliance JSON/HTML exports (zero CDN,
//!   strict HTML escaping) and WAL-snapshot forensic statistics.

pub mod error;
pub mod export;
pub mod stats;
pub mod store;
pub mod verify;

pub use error::AuditStoreError;
pub use export::{
    AUDIT_EXPORT_SCHEMA_VERSION, AuditExportDocument, ExportFilter, ExportFormat,
    ExportedAuditEvent, escape_html, export_database,
};
pub use stats::{AuditStats, ToolCount, compute_stats};
pub use store::{
    AuditStoreConfig, DEFAULT_AUDIT_DB_PATH, DEFAULT_CHANNEL_CAPACITY,
    DEFAULT_CHECKPOINT_INTERVAL_EVENTS, DEFAULT_MAX_PAYLOAD_BYTES, SqliteAuditStore,
    resolve_hmac_key_from_env,
};
pub use verify::{VerifyFailureKind, VerifyReport, verify_database};
