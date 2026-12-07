//! Error types for the tamper-evident SQLite WAL audit store, verifier, exporter, and stats engine.

use std::path::PathBuf;

use agentwall_core::CoreError;
use agentwall_redact::RedactError;
use thiserror::Error;

/// Error returned by SQLite audit store persistence, verification, export, and statistics APIs.
#[derive(Debug, Error)]
pub enum AuditStoreError {
    /// Filesystem I/O failure (directory creation, checkpoint read/write, atomic rename).
    #[error("{context}: {source}")]
    Io {
        /// Human-readable operation context (never contains secret values).
        context: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// SQLite database error returned by bundled `rusqlite`.
    #[error("{context}: {source}")]
    Sqlite {
        /// Human-readable database operation context.
        context: String,
        /// Underlying `rusqlite` error.
        #[source]
        source: rusqlite::Error,
    },

    /// Core canonical JSON or SHA-256/HMAC hash-chain error.
    #[error("audit cryptographic core error: {0}")]
    Core(#[from] CoreError),

    /// JSON serialization or deserialization failure.
    #[error("{context}: {source}")]
    Json {
        /// Human-readable JSON operation context.
        context: String,
        /// Underlying `serde_json` error.
        #[source]
        source: serde_json::Error,
    },

    /// Defense-in-depth redaction-before-audit failure (`INV-08`).
    #[error("defense-in-depth audit redaction failed: {0}")]
    Redaction(#[from] RedactError),

    /// Invalid audit store configuration or non-UTF-8 secret environment variable (fail-closed).
    #[error("invalid audit configuration: {0}")]
    Config(String),

    /// Dedicated SQLite writer thread terminated or encountered a fatal persistence error.
    #[error("audit writer unavailable: {0}")]
    WriterClosed(String),

    /// Audit database file was not found at the expected path.
    #[error("audit database not found: {}", .0.display())]
    DatabaseNotFound(PathBuf),

    /// Audit database schema or metadata is missing or unreadable.
    #[error("invalid audit database schema: {0}")]
    InvalidSchema(String),
}
