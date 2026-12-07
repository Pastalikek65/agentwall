//! Streaming cryptographic hash-chain and external checkpoint verification (`ADR-0003`, `INV-09`).

use std::fs;
use std::path::{Path, PathBuf};

use agentwall_core::{
    AUDIT_SCHEMA_VERSION, AuditCheckpoint, AuditEventPayload, CoreError,
    hash_chain::{
        GENESIS_HASH, compute_checkpoint_hmac, compute_entry_hash, compute_payload_hash,
        decode_hash, encode_hash,
    },
};
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::audit::error::AuditStoreError;
use crate::audit::store::{extract_indexed_columns, open_readonly_connection};

/// Advisory message attached to [`VerifyReport`] when no external checkpoint file is supplied.
const UNANCHORED_TAIL_ADVISORY_TEXT: &str = "No external checkpoint was provided. Unanchored \
hash-chain verification verifies internal chain integrity but cannot detect tail truncation or \
full database replacement by a local attacker with write access (ADR-0003). Re-run with \
--checkpoint <path> (and optional HMAC key) to anchor verification.";

/// Deterministic failure category emitted when [`verify_database`] detects tampering or mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyFailureKind {
    /// Record `seq` values were not strictly contiguous starting at `1`.
    SequenceMismatch,
    /// Stored `prev_hash`, `payload_hash`, or `entry_hash` was not valid 64-char lowercase hex.
    MalformedHash,
    /// Stored `prev_hash` did not match `GENESIS_HASH` (at `seq == 1`) or predecessor `entry_hash`.
    PrevHashMismatch,
    /// Recomputed `SHA-256(payload_json)` did not match stored `payload_hash`.
    PayloadHashMismatch,
    /// Recomputed domain-separated `entry_hash` did not match stored `entry_hash`.
    EntryHashMismatch,
    /// Indexed SQL column(s) diverged from the cryptographically authenticated `payload_json`.
    ColumnMismatch,
    /// External checkpoint file contained invalid JSON, unsupported `schema_version`, `seq == 0`,
    /// or malformed digest encoding.
    InvalidCheckpoint,
    /// External checkpoint referenced a `seq` greater than the database tip (tail truncation).
    CheckpointAheadOfChain,
    /// Database row at `checkpoint.seq` diverged from `checkpoint.entry_hash` or `timestamp_utc`.
    CheckpointHashMismatch,
    /// Checkpoint HMAC-SHA256 verification failed (wrong key or forged tag).
    CheckpointHmacMismatch,
    /// Checkpoint HMAC key/tag inconsistency (key supplied without tag, or tag present without key).
    CheckpointHmacMissing,
}

/// Complete forensic verification outcome produced by [`verify_database`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Path to the verified SQLite audit database.
    pub db_path: PathBuf,
    /// Total rows present in `audit_events`.
    pub total_records: u64,
    /// `true` iff every record in the hash chain and the optional external checkpoint verified cleanly.
    pub valid: bool,
    /// Highest `seq` present in the database (`0` when empty).
    pub tip_seq: u64,
    /// Lowercase 64-character hex `entry_hash` of the tip record (`None` when empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip_entry_hash: Option<String>,
    /// `true` when an external checkpoint was supplied and passed all anchor and HMAC checks.
    pub checkpoint_verified: bool,
    /// `true` when no external checkpoint was provided, signaling the ADR-0003 tail-truncation caveat.
    pub unanchored_tail_advisory: bool,
    /// Human-readable explanation when `unanchored_tail_advisory` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_message: Option<String>,
    /// Deterministic failure category when `valid == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<VerifyFailureKind>,
    /// Offending 1-based sequence number (or checkpoint `seq`) where verification failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_seq: Option<u64>,
    /// Human-readable explanation of the verification failure when `valid == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

struct ParsedCheckpoint {
    checkpoint: AuditCheckpoint,
    entry_hash_bytes: [u8; 32],
}

/// Streams all rows in `db_path` ordered by `seq`, recomputes `payload_hash` and `entry_hash`
/// from `GENESIS_HASH`, checks indexed SQL columns against authenticated `payload_json`, and
/// optionally verifies an external [`AuditCheckpoint`] (including fail-closed HMAC consistency).
pub fn verify_database(
    db_path: &Path,
    checkpoint_path: Option<&Path>,
    hmac_key: Option<&[u8]>,
) -> Result<VerifyReport, AuditStoreError> {
    if let Some(key) = hmac_key {
        if key.is_empty() {
            return Err(AuditStoreError::Config(
                "HMAC verification key must not be empty".to_owned(),
            ));
        }
    }

    let mut conn = open_readonly_connection(db_path)?;
    verify_with_connection(&mut conn, db_path, checkpoint_path, hmac_key)
}

pub(crate) fn verify_with_connection(
    conn: &mut Connection,
    db_path: &Path,
    checkpoint_path: Option<&Path>,
    hmac_key: Option<&[u8]>,
) -> Result<VerifyReport, AuditStoreError> {
    // Load checkpoint bytes before taking the SQLite read snapshot so I/O errors fail cleanly.
    let raw_checkpoint = match checkpoint_path {
        Some(cp_path) => {
            let text = fs::read_to_string(cp_path).map_err(|source| AuditStoreError::Io {
                context: format!("failed to read audit checkpoint '{}'", cp_path.display()),
                source,
            })?;
            Some(text)
        }
        None => None,
    };

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to begin read-only verification transaction".to_owned(),
            source,
        })?;

    let (total_records, observed_tip_seq, observed_tip_hash) = read_db_summary(&tx)?;

    let parsed_checkpoint = match raw_checkpoint.as_deref() {
        Some(raw_json) => match parse_and_authenticate_checkpoint(raw_json, hmac_key)? {
            Ok(parsed) => Some(parsed),
            Err((kind, seq, reason)) => {
                return Ok(build_failure_report(
                    db_path,
                    total_records,
                    observed_tip_seq,
                    observed_tip_hash,
                    false,
                    kind,
                    seq,
                    reason,
                ));
            }
        },
        None => None,
    };

    let mut stmt = tx
        .prepare(
            "SELECT seq, timestamp_utc, event_type, decision, severity,
                    server_name, tool_or_cmd, rule_id, redacted_count,
                    payload_json, payload_hash, prev_hash, entry_hash
             FROM audit_events
             ORDER BY seq ASC",
        )
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to prepare audit verification query".to_owned(),
            source,
        })?;

    let rows = stmt
        .query_map([], |row| {
            Ok(AuditRow {
                seq: row.get(0)?,
                timestamp_utc: row.get(1)?,
                event_type: row.get(2)?,
                decision: row.get(3)?,
                severity: row.get(4)?,
                server_name: row.get(5)?,
                tool_or_cmd: row.get(6)?,
                rule_id: row.get(7)?,
                redacted_count: row.get(8)?,
                payload_json: row.get(9)?,
                payload_hash: row.get(10)?,
                prev_hash: row.get(11)?,
                entry_hash: row.get(12)?,
            })
        })
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to execute audit verification query".to_owned(),
            source,
        })?;

    let mut expected_seq: u64 = 1;
    let mut expected_prev: [u8; 32] = GENESIS_HASH;
    let mut last_seq: u64 = 0;
    let mut last_entry_hash: Option<String> = None;
    let mut anchored_row: Option<(String, [u8; 32])> = None;
    let unanchored = parsed_checkpoint.is_none();

    for row_result in rows {
        let row = row_result.map_err(|source| AuditStoreError::Sqlite {
            context: "failed to read row during audit verification".to_owned(),
            source,
        })?;

        let seq = match u64::try_from(row.seq) {
            Ok(s) if s >= 1 => s,
            _ => {
                return Ok(build_failure_report(
                    db_path,
                    total_records,
                    observed_tip_seq,
                    observed_tip_hash,
                    unanchored,
                    VerifyFailureKind::SequenceMismatch,
                    Some(0),
                    format!(
                        "sequence number must be >= 1: expected {expected_seq}, found {}",
                        row.seq
                    ),
                ));
            }
        };

        if seq != expected_seq {
            return Ok(build_failure_report(
                db_path,
                total_records,
                observed_tip_seq,
                observed_tip_hash,
                unanchored,
                VerifyFailureKind::SequenceMismatch,
                Some(seq),
                format!(
                    "sequence number must start at 1 and be strictly contiguous: \
                     expected {expected_seq}, found {seq}"
                ),
            ));
        }

        let prev_hash = match decode_canonical_hex32(&row.prev_hash) {
            Ok(h) => h,
            Err(reason) => {
                return Ok(build_failure_report(
                    db_path,
                    total_records,
                    observed_tip_seq,
                    observed_tip_hash,
                    unanchored,
                    VerifyFailureKind::MalformedHash,
                    Some(seq),
                    format!("malformed prev_hash at seq {seq}: {reason}"),
                ));
            }
        };

        let payload_hash = match decode_canonical_hex32(&row.payload_hash) {
            Ok(h) => h,
            Err(reason) => {
                return Ok(build_failure_report(
                    db_path,
                    total_records,
                    observed_tip_seq,
                    observed_tip_hash,
                    unanchored,
                    VerifyFailureKind::MalformedHash,
                    Some(seq),
                    format!("malformed payload_hash at seq {seq}: {reason}"),
                ));
            }
        };

        let entry_hash = match decode_canonical_hex32(&row.entry_hash) {
            Ok(h) => h,
            Err(reason) => {
                return Ok(build_failure_report(
                    db_path,
                    total_records,
                    observed_tip_seq,
                    observed_tip_hash,
                    unanchored,
                    VerifyFailureKind::MalformedHash,
                    Some(seq),
                    format!("malformed entry_hash at seq {seq}: {reason}"),
                ));
            }
        };

        if prev_hash != expected_prev {
            return Ok(build_failure_report(
                db_path,
                total_records,
                observed_tip_seq,
                observed_tip_hash,
                unanchored,
                VerifyFailureKind::PrevHashMismatch,
                Some(seq),
                format!(
                    "previous hash mismatch at seq {seq}: expected {}, found {}",
                    encode_hash(&expected_prev),
                    row.prev_hash
                ),
            ));
        }

        let computed_payload_hash = compute_payload_hash(&row.payload_json);
        if payload_hash != computed_payload_hash {
            return Ok(build_failure_report(
                db_path,
                total_records,
                observed_tip_seq,
                observed_tip_hash,
                unanchored,
                VerifyFailureKind::PayloadHashMismatch,
                Some(seq),
                format!(
                    "payload hash mismatch at seq {seq}: expected {}, found {}",
                    encode_hash(&computed_payload_hash),
                    row.payload_hash
                ),
            ));
        }

        let computed_entry_hash = compute_entry_hash(seq, &prev_hash, &payload_hash);
        if entry_hash != computed_entry_hash {
            return Ok(build_failure_report(
                db_path,
                total_records,
                observed_tip_seq,
                observed_tip_hash,
                unanchored,
                VerifyFailureKind::EntryHashMismatch,
                Some(seq),
                format!(
                    "entry hash mismatch at seq {seq}: expected {}, found {}",
                    encode_hash(&computed_entry_hash),
                    row.entry_hash
                ),
            ));
        }

        // Cross-check indexed SQL columns against authenticated `payload_json` so column-only
        // SQL mutations (e.g., `UPDATE audit_events SET decision = 'allow'`) cannot bypass verify.
        if let Err(reason) = verify_indexed_columns_consistency(&row) {
            return Ok(build_failure_report(
                db_path,
                total_records,
                observed_tip_seq,
                observed_tip_hash,
                unanchored,
                VerifyFailureKind::ColumnMismatch,
                Some(seq),
                format!("indexed column mismatch at seq {seq}: {reason}"),
            ));
        }

        if let Some(ref cp) = parsed_checkpoint {
            if seq == cp.checkpoint.seq {
                anchored_row = Some((row.timestamp_utc.clone(), entry_hash));
            }
        }

        expected_prev = entry_hash;
        last_seq = seq;
        last_entry_hash = Some(row.entry_hash);
        expected_seq = expected_seq.saturating_add(1);
    }

    if let Some(cp) = parsed_checkpoint {
        if last_seq < cp.checkpoint.seq {
            return Ok(build_failure_report(
                db_path,
                total_records,
                last_seq,
                last_entry_hash,
                false,
                VerifyFailureKind::CheckpointAheadOfChain,
                Some(cp.checkpoint.seq),
                format!(
                    "checkpoint seq {} exceeds database tip seq {last_seq} \
                     (possible tail truncation or database reset)",
                    cp.checkpoint.seq
                ),
            ));
        }

        match anchored_row {
            Some((row_ts, row_hash)) => {
                if row_hash != cp.entry_hash_bytes {
                    return Ok(build_failure_report(
                        db_path,
                        total_records,
                        last_seq,
                        last_entry_hash,
                        false,
                        VerifyFailureKind::CheckpointHashMismatch,
                        Some(cp.checkpoint.seq),
                        format!(
                            "checkpoint entry_hash mismatch at seq {}: expected {}, found {} \
                             (possible database replacement or history rewrite)",
                            cp.checkpoint.seq,
                            cp.checkpoint.entry_hash,
                            encode_hash(&row_hash)
                        ),
                    ));
                }
                if row_ts != cp.checkpoint.timestamp_utc {
                    return Ok(build_failure_report(
                        db_path,
                        total_records,
                        last_seq,
                        last_entry_hash,
                        false,
                        VerifyFailureKind::CheckpointHashMismatch,
                        Some(cp.checkpoint.seq),
                        format!(
                            "checkpoint timestamp_utc mismatch at seq {}: expected '{}', found '{}'",
                            cp.checkpoint.seq, cp.checkpoint.timestamp_utc, row_ts
                        ),
                    ));
                }
            }
            None => {
                return Ok(build_failure_report(
                    db_path,
                    total_records,
                    last_seq,
                    last_entry_hash,
                    false,
                    VerifyFailureKind::CheckpointAheadOfChain,
                    Some(cp.checkpoint.seq),
                    format!(
                        "checkpoint seq {} not found in database (tip seq {last_seq})",
                        cp.checkpoint.seq
                    ),
                ));
            }
        }

        return Ok(VerifyReport {
            db_path: db_path.to_path_buf(),
            total_records,
            valid: true,
            tip_seq: last_seq,
            tip_entry_hash: last_entry_hash,
            checkpoint_verified: true,
            unanchored_tail_advisory: false,
            advisory_message: None,
            failure_kind: None,
            failure_seq: None,
            failure_reason: None,
        });
    }

    Ok(VerifyReport {
        db_path: db_path.to_path_buf(),
        total_records,
        valid: true,
        tip_seq: last_seq,
        tip_entry_hash: last_entry_hash,
        checkpoint_verified: false,
        unanchored_tail_advisory: true,
        advisory_message: Some(UNANCHORED_TAIL_ADVISORY_TEXT.to_owned()),
        failure_kind: None,
        failure_seq: None,
        failure_reason: None,
    })
}

struct AuditRow {
    seq: i64,
    timestamp_utc: String,
    event_type: String,
    decision: String,
    severity: String,
    server_name: Option<String>,
    tool_or_cmd: Option<String>,
    rule_id: Option<String>,
    redacted_count: i64,
    payload_json: String,
    payload_hash: String,
    prev_hash: String,
    entry_hash: String,
}

fn verify_indexed_columns_consistency(row: &AuditRow) -> Result<(), String> {
    let payload: AuditEventPayload = serde_json::from_str(&row.payload_json)
        .map_err(|err| format!("payload_json is not a valid AuditEventPayload: {err}"))?;
    let expected = extract_indexed_columns(&payload);

    if row.event_type != expected.event_type {
        return Err(format!(
            "event_type column '{}' does not match payload_json '{}'",
            row.event_type, expected.event_type
        ));
    }
    if row.decision != expected.decision {
        return Err(format!(
            "decision column '{}' does not match payload_json '{}'",
            row.decision, expected.decision
        ));
    }
    if row.severity != expected.severity {
        return Err(format!(
            "severity column '{}' does not match payload_json '{}'",
            row.severity, expected.severity
        ));
    }
    if row.server_name != expected.server_name {
        return Err(format!(
            "server_name column {:?} does not match payload_json {:?}",
            row.server_name, expected.server_name
        ));
    }
    if row.tool_or_cmd != expected.tool_or_cmd {
        return Err(format!(
            "tool_or_cmd column {:?} does not match payload_json {:?}",
            row.tool_or_cmd, expected.tool_or_cmd
        ));
    }
    if row.rule_id != expected.rule_id {
        return Err(format!(
            "rule_id column {:?} does not match payload_json {:?}",
            row.rule_id, expected.rule_id
        ));
    }
    let row_redacted_count = u64::try_from(row.redacted_count)
        .map_err(|_| format!("negative redacted_count {}", row.redacted_count))?;
    if row_redacted_count != expected.redacted_count {
        return Err(format!(
            "redacted_count column {row_redacted_count} does not match payload_json {}",
            expected.redacted_count
        ));
    }
    Ok(())
}

type CheckpointCheckResult = Result<ParsedCheckpoint, (VerifyFailureKind, Option<u64>, String)>;

fn parse_and_authenticate_checkpoint(
    raw_json: &str,
    hmac_key: Option<&[u8]>,
) -> Result<CheckpointCheckResult, AuditStoreError> {
    let checkpoint: AuditCheckpoint = match serde_json::from_str(raw_json) {
        Ok(cp) => cp,
        Err(err) => {
            return Ok(Err((
                VerifyFailureKind::InvalidCheckpoint,
                None,
                format!("malformed audit checkpoint JSON: {err}"),
            )));
        }
    };

    if checkpoint.schema_version != AUDIT_SCHEMA_VERSION {
        return Ok(Err((
            VerifyFailureKind::InvalidCheckpoint,
            Some(checkpoint.seq),
            format!(
                "unsupported checkpoint schema_version {} (expected {AUDIT_SCHEMA_VERSION})",
                checkpoint.schema_version
            ),
        )));
    }

    if checkpoint.seq == 0 {
        return Ok(Err((
            VerifyFailureKind::InvalidCheckpoint,
            Some(0),
            "checkpoint seq must be >= 1".to_owned(),
        )));
    }

    let entry_hash_bytes = match decode_canonical_hex32(&checkpoint.entry_hash) {
        Ok(bytes) => bytes,
        Err(reason) => {
            return Ok(Err((
                VerifyFailureKind::InvalidCheckpoint,
                Some(checkpoint.seq),
                format!("checkpoint entry_hash is invalid: {reason}"),
            )));
        }
    };

    // Enforce strict bidirectional HMAC consistency (fail closed in both directions):
    // - Key provided without HMAC tag -> fail closed.
    // - HMAC tag present without key -> fail closed.
    // - Both present -> constant-time HMAC-SHA256 verification.
    match (hmac_key, checkpoint.hmac_sha256.as_deref()) {
        (Some(_), None) => {
            return Ok(Err((
                VerifyFailureKind::CheckpointHmacMissing,
                Some(checkpoint.seq),
                format!(
                    "checkpoint at seq {} is missing hmac_sha256 tag while an HMAC key was supplied",
                    checkpoint.seq
                ),
            )));
        }
        (None, Some(_)) => {
            return Ok(Err((
                VerifyFailureKind::CheckpointHmacMissing,
                Some(checkpoint.seq),
                format!(
                    "checkpoint at seq {} is HMAC-signed, but no HMAC verification key was supplied (fail-closed)",
                    checkpoint.seq
                ),
            )));
        }
        (Some(key), Some(tag_hex)) => {
            let tag_bytes = match decode_canonical_hex32(tag_hex) {
                Ok(b) => b,
                Err(reason) => {
                    return Ok(Err((
                        VerifyFailureKind::CheckpointHmacMismatch,
                        Some(checkpoint.seq),
                        format!(
                            "checkpoint at seq {} has malformed hmac_sha256 tag: {reason}",
                            checkpoint.seq
                        ),
                    )));
                }
            };
            let expected_tag = match compute_checkpoint_hmac(
                key,
                checkpoint.schema_version,
                checkpoint.seq,
                &entry_hash_bytes,
                &checkpoint.timestamp_utc,
            ) {
                Ok(tag) => tag,
                Err(CoreError::InvalidHmacKey(msg)) => {
                    return Err(AuditStoreError::Config(msg));
                }
                Err(other) => return Err(AuditStoreError::Core(other)),
            };
            if !constant_time_eq_32(&expected_tag, &tag_bytes) {
                return Ok(Err((
                    VerifyFailureKind::CheckpointHmacMismatch,
                    Some(checkpoint.seq),
                    format!(
                        "checkpoint HMAC-SHA256 verification failed at seq {}",
                        checkpoint.seq
                    ),
                )));
            }
        }
        (None, None) => {}
    }

    Ok(Ok(ParsedCheckpoint {
        checkpoint,
        entry_hash_bytes,
    }))
}

fn read_db_summary(
    tx: &rusqlite::Transaction<'_>,
) -> Result<(u64, u64, Option<String>), AuditStoreError> {
    let total_i64: i64 = tx
        .query_row("SELECT COUNT(*) FROM audit_events", [], |row| row.get(0))
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to count rows in audit_events".to_owned(),
            source,
        })?;
    let total_records = u64::try_from(total_i64).unwrap_or(0);

    let tip: Option<(i64, String)> = tx
        .query_row(
            "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to read audit tip summary".to_owned(),
            source,
        })?;

    match tip {
        Some((seq_i64, hash)) => Ok((
            total_records,
            u64::try_from(seq_i64).unwrap_or(0),
            Some(hash),
        )),
        None => Ok((total_records, 0, None)),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_failure_report(
    db_path: &Path,
    total_records: u64,
    tip_seq: u64,
    tip_entry_hash: Option<String>,
    unanchored_tail_advisory: bool,
    kind: VerifyFailureKind,
    failure_seq: Option<u64>,
    failure_reason: String,
) -> VerifyReport {
    VerifyReport {
        db_path: db_path.to_path_buf(),
        total_records,
        valid: false,
        tip_seq,
        tip_entry_hash,
        checkpoint_verified: false,
        unanchored_tail_advisory,
        advisory_message: unanchored_tail_advisory
            .then(|| UNANCHORED_TAIL_ADVISORY_TEXT.to_owned()),
        failure_kind: Some(kind),
        failure_seq,
        failure_reason: Some(failure_reason),
    }
}

fn decode_canonical_hex32(hex_str: &str) -> Result<[u8; 32], String> {
    if hex_str.len() != 64 {
        return Err(format!(
            "expected 64 lowercase hex characters, got {} bytes",
            hex_str.len()
        ));
    }
    let decoded = decode_hash(hex_str).map_err(|err| err.to_string())?;
    if encode_hash(&decoded) != hex_str {
        return Err("hex digest must be strictly lowercase".to_owned());
    }
    Ok(decoded)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (lhs, rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}
