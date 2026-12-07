//! Aggregated forensic statistics over the SQLite WAL audit database (`ADR-0003`).

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{OptionalExtension as _, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::audit::error::AuditStoreError;
use crate::audit::store::open_readonly_connection;

/// Maximum number of entries returned in [`AuditStats::top_tools`].
const TOP_TOOLS_LIMIT: i64 = 10;

/// Frequency count for a single tool or shell command in [`AuditStats::top_tools`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCount {
    /// Tool name or shell command (`tool_or_cmd` column).
    pub tool_or_cmd: String,
    /// Number of recorded audit events referencing this tool or command.
    pub count: u64,
}

/// Point-in-time summary statistics computed from `audit_events` inside a read-only WAL snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditStats {
    /// Total number of records stored in `audit_events`.
    pub total_records: u64,
    /// Highest `seq` present in `audit_events` (`0` when empty).
    pub tip_seq: u64,
    /// Lowercase hex `entry_hash` of the row at `tip_seq` (`None` when empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip_entry_hash: Option<String>,
    /// Earliest `timestamp_utc` recorded in `audit_events` (`None` when empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_timestamp_utc: Option<String>,
    /// Latest `timestamp_utc` recorded in `audit_events` (`None` when empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_timestamp_utc: Option<String>,
    /// Event counts grouped by `decision` (`BTreeMap` for deterministic output order).
    pub by_decision: BTreeMap<String, u64>,
    /// Event counts grouped by `severity` (`BTreeMap` for deterministic output order).
    pub by_severity: BTreeMap<String, u64>,
    /// Sum of `redacted_count` across all recorded audit events.
    pub total_redactions: u64,
    /// Top tools/commands ordered by `(count DESC, tool_or_cmd ASC)`.
    pub top_tools: Vec<ToolCount>,
}

/// Computes aggregated forensic statistics for `db_path` inside a single read-only WAL snapshot.
pub fn compute_stats(db_path: &Path) -> Result<AuditStats, AuditStoreError> {
    let mut conn = open_readonly_connection(db_path)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to begin read-only audit stats transaction".to_owned(),
            source,
        })?;

    let (total_i64, tip_seq_i64, first_timestamp_utc, last_timestamp_utc, redactions_i64): (
        i64,
        i64,
        Option<String>,
        Option<String>,
        i64,
    ) = tx
        .query_row(
            "SELECT COUNT(*),
                    COALESCE(MAX(seq), 0),
                    MIN(timestamp_utc),
                    MAX(timestamp_utc),
                    COALESCE(SUM(redacted_count), 0)
             FROM audit_events",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to aggregate audit summary totals".to_owned(),
            source,
        })?;

    let total_records = u64::try_from(total_i64).unwrap_or(0);
    let tip_seq = u64::try_from(tip_seq_i64).unwrap_or(0);
    let total_redactions = u64::try_from(redactions_i64).unwrap_or(0);

    let tip_entry_hash: Option<String> = if total_records > 0 {
        tx.query_row(
            "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to read audit tip entry_hash".to_owned(),
            source,
        })?
    } else {
        None
    };

    let mut by_decision = BTreeMap::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT decision, COUNT(*)
                 FROM audit_events
                 GROUP BY decision
                 ORDER BY decision ASC",
            )
            .map_err(|source| AuditStoreError::Sqlite {
                context: "failed to prepare decision statistics query".to_owned(),
                source,
            })?;
        let rows = stmt
            .query_map([], |row| {
                let key: String = row.get(0)?;
                let count: i64 = row.get(1)?;
                Ok((key, u64::try_from(count).unwrap_or(0)))
            })
            .map_err(|source| AuditStoreError::Sqlite {
                context: "failed to query decision statistics".to_owned(),
                source,
            })?;
        for row in rows {
            let (key, count) = row.map_err(|source| AuditStoreError::Sqlite {
                context: "failed to read decision statistics row".to_owned(),
                source,
            })?;
            by_decision.insert(key, count);
        }
    }

    let mut by_severity = BTreeMap::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT severity, COUNT(*)
                 FROM audit_events
                 GROUP BY severity
                 ORDER BY severity ASC",
            )
            .map_err(|source| AuditStoreError::Sqlite {
                context: "failed to prepare severity statistics query".to_owned(),
                source,
            })?;
        let rows = stmt
            .query_map([], |row| {
                let key: String = row.get(0)?;
                let count: i64 = row.get(1)?;
                Ok((key, u64::try_from(count).unwrap_or(0)))
            })
            .map_err(|source| AuditStoreError::Sqlite {
                context: "failed to query severity statistics".to_owned(),
                source,
            })?;
        for row in rows {
            let (key, count) = row.map_err(|source| AuditStoreError::Sqlite {
                context: "failed to read severity statistics row".to_owned(),
                source,
            })?;
            by_severity.insert(key, count);
        }
    }

    let mut top_tools = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT tool_or_cmd, COUNT(*) AS cnt
                 FROM audit_events
                 WHERE tool_or_cmd IS NOT NULL AND tool_or_cmd != ''
                 GROUP BY tool_or_cmd
                 ORDER BY cnt DESC, tool_or_cmd ASC
                 LIMIT ?1",
            )
            .map_err(|source| AuditStoreError::Sqlite {
                context: "failed to prepare top tools statistics query".to_owned(),
                source,
            })?;
        let rows = stmt
            .query_map([TOP_TOOLS_LIMIT], |row| {
                let tool_or_cmd: String = row.get(0)?;
                let count: i64 = row.get(1)?;
                Ok(ToolCount {
                    tool_or_cmd,
                    count: u64::try_from(count).unwrap_or(0),
                })
            })
            .map_err(|source| AuditStoreError::Sqlite {
                context: "failed to query top tools statistics".to_owned(),
                source,
            })?;
        for row in rows {
            top_tools.push(row.map_err(|source| AuditStoreError::Sqlite {
                context: "failed to read top tools row".to_owned(),
                source,
            })?);
        }
    }

    Ok(AuditStats {
        total_records,
        tip_seq,
        tip_entry_hash,
        first_timestamp_utc,
        last_timestamp_utc,
        by_decision,
        by_severity,
        total_redactions,
        top_tools,
    })
}
