//! Dedicated-thread SQLite WAL tamper-evident hash-chain audit store (`ADR-0003`, `INV-08`, `INV-09`).
//!
//! All `rusqlite` operations execute exclusively on a single dedicated OS thread
//! (`"agentwall-audit-writer"`), guaranteeing zero blocking SQLite I/O or `fsync` calls on
//! Tokio worker threads and strictly serialized, gap-free monotonic `seq` assignment (`1, 2, ...`).

use std::collections::BTreeMap;
use std::env::VarError;
use std::fmt;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use agentwall_core::{
    AuditCheckpoint, AuditEvent, AuditEventPayload, AuditSink, BoxFuture, CoreError,
    HashChainRecord, canonical_json,
    hash_chain::{
        GENESIS_HASH, build_checkpoint, build_record_from_canonical, compute_payload_hash,
        decode_hash, encode_hash,
    },
};
use agentwall_mcp::expand_tilde;
use agentwall_policy::PolicyConfig;
use agentwall_redact::{Redactor, RedactorConfig};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};
use tokio::sync::{mpsc, oneshot};

use crate::audit::error::AuditStoreError;

/// Default path to the local SQLite WAL audit database (`examples/agentwall.toml`).
pub const DEFAULT_AUDIT_DB_PATH: &str = "~/.local/share/agentwall/audit.db";

/// Default bounded async channel capacity between Tokio tasks and the dedicated writer thread.
pub const DEFAULT_CHANNEL_CAPACITY: usize = 1024;

/// Default periodic external checkpoint cadence (events per checkpoint write).
pub const DEFAULT_CHECKPOINT_INTERVAL_EVENTS: u64 = 100;

/// Default upper bound in bytes per persisted canonical JSON audit payload.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 65_536;

/// SQLite busy timeout in milliseconds (`ADR-0003`).
const SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Truncation suffix appended when a single string field is shortened to fit `max_payload_bytes`.
const TRUNCATION_SUFFIX: &str = "... [truncated]";

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Runtime configuration for [`SqliteAuditStore`].
#[derive(Clone, PartialEq, Eq)]
pub struct AuditStoreConfig {
    /// Destination path to the SQLite WAL database file.
    pub db_path: PathBuf,
    /// Enable domain-separated SHA-256 hash chaining (`INV-09`).
    pub hash_chain: bool,
    /// Enforce defense-in-depth redaction before canonicalization, hashing, and persistence (`INV-08`).
    pub redact_before_write: bool,
    /// Optional external checkpoint JSON path updated periodically and on clean shutdown.
    pub checkpoint_path: Option<PathBuf>,
    /// Emit an atomic external checkpoint every `N` inserted events (`0` = shutdown only).
    pub checkpoint_interval_events: u64,
    /// Optional out-of-band HMAC-SHA256 key authenticating external checkpoints.
    pub hmac_key: Option<Vec<u8>>,
    /// Maximum persisted byte size for canonical `payload_json`.
    pub max_payload_bytes: usize,
    /// Whether to retain `AuditEventPayload::redacted_preview` (defaults to `false`).
    pub store_raw_payload_preview: bool,
    /// Capacity of the bounded `tokio::sync::mpsc` queue feeding the dedicated OS writer thread.
    pub channel_capacity: usize,
}

impl fmt::Debug for AuditStoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditStoreConfig")
            .field("db_path", &self.db_path)
            .field("hash_chain", &self.hash_chain)
            .field("redact_before_write", &self.redact_before_write)
            .field("checkpoint_path", &self.checkpoint_path)
            .field(
                "checkpoint_interval_events",
                &self.checkpoint_interval_events,
            )
            .field("hmac_key", &self.hmac_key.as_ref().map(|_| "<redacted>"))
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("store_raw_payload_preview", &self.store_raw_payload_preview)
            .field("channel_capacity", &self.channel_capacity)
            .finish()
    }
}

impl AuditStoreConfig {
    /// Creates a new [`AuditStoreConfig`] targeting `db_path` with secure defaults (`ADR-0003`).
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            hash_chain: true,
            redact_before_write: true,
            checkpoint_path: None,
            checkpoint_interval_events: DEFAULT_CHECKPOINT_INTERVAL_EVENTS,
            hmac_key: None,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            store_raw_payload_preview: false,
            channel_capacity: DEFAULT_CHANNEL_CAPACITY,
        }
    }

    /// Resolves an [`AuditStoreConfig`] from a validated [`PolicyConfig`], expanding leading `~`
    /// paths and loading the optional `hmac_key_env` environment variable fail-closed.
    pub fn from_policy(policy: &PolicyConfig) -> Result<Self, AuditStoreError> {
        let audit = &policy.audit;
        let raw_db_path = audit.db_path.trim();
        if raw_db_path.is_empty() {
            return Err(AuditStoreError::Config(
                "[audit].db_path must not be empty".to_owned(),
            ));
        }

        let checkpoint_path = audit
            .checkpoint_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_tilde);

        let hmac_key = resolve_hmac_key_from_env(audit.hmac_key_env.as_deref())?;

        let cfg = Self {
            db_path: expand_tilde(raw_db_path),
            hash_chain: audit.hash_chain,
            redact_before_write: audit.redact_before_write,
            checkpoint_path,
            checkpoint_interval_events: audit.checkpoint_interval_events,
            hmac_key,
            max_payload_bytes: audit.max_payload_bytes,
            store_raw_payload_preview: audit.store_raw_payload_preview,
            channel_capacity: DEFAULT_CHANNEL_CAPACITY,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all configuration bounds fail-closed.
    pub fn validate(&self) -> Result<(), AuditStoreError> {
        if self.db_path.as_os_str().is_empty() {
            return Err(AuditStoreError::Config(
                "db_path must not be empty".to_owned(),
            ));
        }
        if let Some(ref cp) = self.checkpoint_path {
            if cp.as_os_str().is_empty() {
                return Err(AuditStoreError::Config(
                    "checkpoint_path must not be empty when specified".to_owned(),
                ));
            }
        }
        if let Some(ref key) = self.hmac_key {
            if key.is_empty() {
                return Err(AuditStoreError::Config(
                    "hmac_key must not be empty when specified".to_owned(),
                ));
            }
        }
        if self.max_payload_bytes == 0 {
            return Err(AuditStoreError::Config(
                "max_payload_bytes must be greater than 0".to_owned(),
            ));
        }
        if self.channel_capacity == 0 {
            return Err(AuditStoreError::Config(
                "channel_capacity must be greater than 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Resolves an optional HMAC-SHA256 signing key from a named environment variable.
///
/// Unset or empty variables resolve to `Ok(None)`. Non-UTF-8 environment variables fail closed
/// without ever printing or including the raw variable value in the error message.
pub fn resolve_hmac_key_from_env(
    env_var: Option<&str>,
) -> Result<Option<Vec<u8>>, AuditStoreError> {
    let Some(var_name) = env_var.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match std::env::var(var_name) {
        Ok(val) if val.is_empty() => Ok(None),
        Ok(val) => Ok(Some(val.into_bytes())),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(AuditStoreError::Config(format!(
            "environment variable '{var_name}' configured by [audit].hmac_key_env \
             contains non-UTF-8 data (fail-closed)"
        ))),
    }
}

/// Denormalized indexed columns derived deterministically from a finalized [`AuditEventPayload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexedColumns {
    pub(crate) event_type: String,
    pub(crate) decision: String,
    pub(crate) severity: String,
    pub(crate) server_name: Option<String>,
    pub(crate) tool_or_cmd: Option<String>,
    pub(crate) rule_id: Option<String>,
    pub(crate) redacted_count: u64,
}

/// Deterministically extracts SQLite indexed columns from a finalized [`AuditEventPayload`].
///
/// Shared between [`SqliteAuditStore`] writes and [`crate::audit::verify::verify_database`] so
/// SQL-column-only tampering (e.g., `UPDATE audit_events SET decision = 'allow'`) is caught.
pub(crate) fn extract_indexed_columns(payload: &AuditEventPayload) -> IndexedColumns {
    let (derived_server, derived_tool) =
        split_target_summary(payload.target_summary.as_deref(), payload.action.is_mcp());

    let server_name = payload
        .metadata
        .get("server_name")
        .or_else(|| payload.metadata.get("server"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(derived_server);

    let tool_or_cmd = payload
        .metadata
        .get("tool_or_cmd")
        .or_else(|| payload.metadata.get("tool"))
        .or_else(|| payload.metadata.get("command"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(derived_tool);

    IndexedColumns {
        event_type: payload.event_type.clone(),
        decision: payload.decision.as_str().to_owned(),
        severity: payload.severity.as_str().to_owned(),
        server_name,
        tool_or_cmd,
        rule_id: payload.winning_rule_id.clone(),
        redacted_count: u64::try_from(payload.redaction_count).unwrap_or(u64::MAX),
    }
}

fn split_target_summary(summary: Option<&str>, is_mcp: bool) -> (Option<String>, Option<String>) {
    let Some(raw) = summary.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };

    if is_mcp && !has_uri_scheme_prefix(raw) {
        if let Some((server, rest)) = raw.split_once(':') {
            let server_trimmed = server.trim();
            let rest_trimmed = rest.trim();
            if !server_trimmed.is_empty() && !rest_trimmed.is_empty() {
                return (
                    Some(server_trimmed.to_owned()),
                    Some(rest_trimmed.to_owned()),
                );
            }
        }
    }

    (None, Some(raw.to_owned()))
}

fn has_uri_scheme_prefix(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && !rest.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[derive(Debug)]
struct PreparedEvent {
    timestamp_utc: String,
    indexed: IndexedColumns,
    canonical_payload: String,
}

#[derive(Debug)]
enum WriterMessage {
    Record(PreparedEvent),
    Flush(oneshot::Sender<Result<(), AuditStoreError>>),
}

#[derive(Debug, Clone)]
struct TipState {
    seq: u64,
    timestamp_utc: Option<String>,
    entry_hash: [u8; 32],
}

type WriterResult = Result<Option<AuditCheckpoint>, AuditStoreError>;
type WriterHandleSlot = Mutex<Option<JoinHandle<WriterResult>>>;

/// Asynchronous, thread-safe tamper-evident SQLite WAL audit store (`ADR-0003`, `INV-08`, `INV-09`).
///
/// Implements [`agentwall_core::AuditSink`] with bounded backpressure over a `tokio::sync::mpsc`
/// channel feeding a single dedicated OS writer thread (`"agentwall-audit-writer"`).
pub struct SqliteAuditStore {
    config: AuditStoreConfig,
    redactor: Arc<Redactor>,
    tx: Mutex<Option<mpsc::Sender<WriterMessage>>>,
    writer_handle: WriterHandleSlot,
    last_checkpoint: Mutex<Option<AuditCheckpoint>>,
    writer_error: Arc<Mutex<Option<String>>>,
}

impl fmt::Debug for SqliteAuditStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteAuditStore")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl SqliteAuditStore {
    /// Opens (or creates) the SQLite WAL audit database on a dedicated OS writer thread.
    ///
    /// - Creates parent directories if missing.
    /// - Configures `WAL`, `synchronous = FULL`, `busy_timeout = 5000`, `foreign_keys = ON`.
    /// - Applies owner-only permissions (`0600` on Unix).
    /// - Loads the existing chain tip `(max_seq, last_entry_hash)` so multi-session appends
    ///   extend one continuous SHA-256 hash chain from `GENESIS_HASH`.
    pub fn open(
        config: AuditStoreConfig,
        redactor: Arc<Redactor>,
    ) -> Result<Self, AuditStoreError> {
        config.validate()?;

        // Uphold `INV-08`: if `redact_before_write` is enabled but the supplied `Redactor` has
        // `enabled = false`, compile an enabled defense-in-depth redactor preserving its rules.
        let effective_redactor = if config.redact_before_write && !redactor.config().enabled {
            let mut forced_cfg: RedactorConfig = redactor.config().clone();
            forced_cfg.enabled = true;
            Arc::new(Redactor::new(forced_cfg)?)
        } else {
            redactor
        };

        let (tx, rx) = mpsc::channel::<WriterMessage>(config.channel_capacity);
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), AuditStoreError>>(1);
        let writer_error = Arc::new(Mutex::new(None));
        let writer_error_clone = Arc::clone(&writer_error);
        let writer_config = config.clone();

        let handle = thread::Builder::new()
            .name("agentwall-audit-writer".to_owned())
            .spawn(move || writer_thread_main(&writer_config, rx, &init_tx, &writer_error_clone))
            .map_err(|source| AuditStoreError::Io {
                context: "failed to spawn dedicated agentwall-audit-writer OS thread".to_owned(),
                source,
            })?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                config,
                redactor: effective_redactor,
                tx: Mutex::new(Some(tx)),
                writer_handle: Mutex::new(Some(handle)),
                last_checkpoint: Mutex::new(None),
                writer_error,
            }),
            Ok(Err(startup_err)) => {
                let _ = handle.join();
                Err(startup_err)
            }
            Err(_) => match handle.join() {
                Ok(Err(err)) => Err(err),
                Ok(Ok(_)) => Err(AuditStoreError::WriterClosed(
                    "audit writer thread exited before completing initialization".to_owned(),
                )),
                Err(_) => Err(AuditStoreError::WriterClosed(
                    "audit writer thread panicked during initialization".to_owned(),
                )),
            },
        }
    }

    /// Returns a read-only view of this store's active [`AuditStoreConfig`].
    pub const fn config(&self) -> &AuditStoreConfig {
        &self.config
    }

    /// Closes the writer channel, drains 100% of queued events to SQLite, atomically writes the
    /// final external [`AuditCheckpoint`] (when configured), and joins the dedicated writer thread.
    ///
    /// Safe to call more than once (subsequent calls return the cached final checkpoint).
    pub fn flush_and_shutdown(&self) -> Result<Option<AuditCheckpoint>, AuditStoreError> {
        {
            let mut tx_guard = self
                .tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            drop(tx_guard.take());
        }

        let handle = {
            let mut handle_guard = self
                .writer_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            handle_guard.take()
        };

        if let Some(join_handle) = handle {
            let checkpoint = match join_handle.join() {
                Ok(Ok(cp)) => cp,
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    return Err(AuditStoreError::WriterClosed(
                        "audit writer thread panicked during shutdown".to_owned(),
                    ));
                }
            };
            let mut cached = self
                .last_checkpoint
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cached.clone_from(&checkpoint);
            Ok(checkpoint)
        } else {
            if let Some(msg) = self.take_fatal_error_message() {
                return Err(AuditStoreError::WriterClosed(msg));
            }
            let cached = self
                .last_checkpoint
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(cached.clone())
        }
    }

    fn take_fatal_error_message(&self) -> Option<String> {
        let guard = self
            .writer_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    fn clone_sender(&self) -> Result<mpsc::Sender<WriterMessage>, CoreError> {
        if let Some(fatal) = self.take_fatal_error_message() {
            return Err(CoreError::AuditSink(fatal));
        }
        let guard = self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()
            .cloned()
            .ok_or_else(|| CoreError::AuditSink("audit store has already shut down".to_owned()))
    }

    /// Runs mandatory defense-in-depth redaction (`INV-08`), preview policy, `max_payload_bytes`
    /// enforcement, canonical JSON serialization, and deterministic indexed column extraction.
    fn prepare_event(&self, event: AuditEvent) -> Result<PreparedEvent, AuditStoreError> {
        let mut timestamp_utc = event.timestamp_utc;
        let mut payload = event.payload;

        if self.config.redact_before_write {
            let ts_redacted = self.redactor.redact_str(&timestamp_utc)?;
            let mut extra_findings = ts_redacted.findings;
            timestamp_utc = ts_redacted.redacted;

            let raw_value =
                serde_json::to_value(&payload).map_err(|source| AuditStoreError::Json {
                    context: "failed to serialize audit payload for redaction".to_owned(),
                    source,
                })?;
            let (redacted_value, json_findings) = self.redactor.redact_json(&raw_value)?;
            extra_findings.extend(json_findings);

            payload =
                serde_json::from_value(redacted_value).map_err(|source| AuditStoreError::Json {
                    context: "failed to reconstruct redacted audit payload".to_owned(),
                    source,
                })?;

            // Also scrub `metadata` keys (since `redact_json` intentionally preserves JSON keys).
            if !payload.metadata.is_empty() {
                let mut scrubbed_meta = BTreeMap::new();
                for (k, v) in std::mem::take(&mut payload.metadata) {
                    let key_res = self.redactor.redact_str(&k)?;
                    extra_findings.extend(key_res.findings);
                    scrubbed_meta.insert(key_res.redacted, v);
                }
                payload.metadata = scrubbed_meta;
            }

            if !extra_findings.is_empty() {
                payload.redaction_count =
                    payload.redaction_count.saturating_add(extra_findings.len());
                for finding in extra_findings {
                    let kind_label = finding.kind.as_token_kind().into_owned();
                    if !payload.redaction_kinds.contains(&kind_label) {
                        payload.redaction_kinds.push(kind_label);
                    }
                }
            }
        }

        if !self.config.store_raw_payload_preview {
            payload.redacted_preview = None;
        }

        let canonical_payload =
            enforce_max_payload_bytes(&mut payload, self.config.max_payload_bytes)?;
        let indexed = extract_indexed_columns(&payload);

        Ok(PreparedEvent {
            timestamp_utc,
            indexed,
            canonical_payload,
        })
    }
}

impl Drop for SqliteAuditStore {
    fn drop(&mut self) {
        let _ = self.flush_and_shutdown();
    }
}

impl AuditSink for SqliteAuditStore {
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            let prepared = self
                .prepare_event(event)
                .map_err(|err| CoreError::AuditSink(err.to_string()))?;
            let sender = self.clone_sender()?;
            sender
                .send(WriterMessage::Record(prepared))
                .await
                .map_err(|_| {
                    let detail = self
                        .take_fatal_error_message()
                        .unwrap_or_else(|| "audit writer channel closed".to_owned());
                    CoreError::AuditSink(detail)
                })
        })
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            let sender = self.clone_sender()?;
            let (ack_tx, ack_rx) = oneshot::channel();
            sender
                .send(WriterMessage::Flush(ack_tx))
                .await
                .map_err(|_| {
                    let detail = self
                        .take_fatal_error_message()
                        .unwrap_or_else(|| "audit writer channel closed before flush".to_owned());
                    CoreError::AuditSink(detail)
                })?;

            match ack_rx.await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => Err(CoreError::AuditSink(err.to_string())),
                Err(_) => {
                    let detail = self
                        .take_fatal_error_message()
                        .unwrap_or_else(|| "audit writer dropped flush confirmation".to_owned());
                    Err(CoreError::AuditSink(detail))
                }
            }
        })
    }
}

fn writer_thread_main(
    config: &AuditStoreConfig,
    mut rx: mpsc::Receiver<WriterMessage>,
    init_tx: &std::sync::mpsc::SyncSender<Result<(), AuditStoreError>>,
    writer_error: &Arc<Mutex<Option<String>>>,
) -> WriterResult {
    let (mut conn, mut tip) = match initialize_writer_connection(config) {
        Ok(pair) => {
            let _ = init_tx.send(Ok(()));
            pair
        }
        Err(err) => {
            record_fatal_error(writer_error, &err);
            let _ = init_tx.send(Err(err));
            return Ok(None);
        }
    };

    let mut events_since_checkpoint: u64 = 0;
    let mut last_checkpointed_seq: u64 = 0;
    let mut last_checkpoint: Option<AuditCheckpoint> = None;

    while let Some(msg) = rx.blocking_recv() {
        match msg {
            WriterMessage::Record(prepared) => {
                match insert_event(&mut conn, config, &mut tip, &prepared) {
                    Ok(record_opt) => {
                        events_since_checkpoint = events_since_checkpoint.saturating_add(1);
                        if config.checkpoint_interval_events > 0
                            && events_since_checkpoint >= config.checkpoint_interval_events
                        {
                            if let (Some(cp_path), Some(record)) =
                                (config.checkpoint_path.as_deref(), record_opt.as_ref())
                            {
                                match emit_checkpoint(cp_path, record, config.hmac_key.as_deref()) {
                                    Ok(cp) => {
                                        last_checkpointed_seq = cp.seq;
                                        last_checkpoint = Some(cp);
                                        events_since_checkpoint = 0;
                                    }
                                    Err(err) => {
                                        record_fatal_error(writer_error, &err);
                                        return Err(err);
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        record_fatal_error(writer_error, &err);
                        return Err(err);
                    }
                }
            }
            WriterMessage::Flush(ack) => {
                // Every prior `Record` message has already been committed with `synchronous = FULL`.
                let _ = ack.send(Ok(()));
            }
        }
    }

    // Channel closed: emit final checkpoint if configured and the database has at least one row.
    if config.hash_chain && tip.seq > 0 {
        if let Some(cp_path) = config.checkpoint_path.as_deref() {
            if last_checkpointed_seq < tip.seq || !cp_path.exists() {
                let ts = tip.timestamp_utc.clone().unwrap_or_default();
                let tip_record = HashChainRecord {
                    seq: tip.seq,
                    timestamp_utc: ts,
                    prev_hash: GENESIS_HASH,
                    payload_hash: GENESIS_HASH,
                    entry_hash: tip.entry_hash,
                    canonical_payload: String::new(),
                };
                match emit_checkpoint(cp_path, &tip_record, config.hmac_key.as_deref()) {
                    Ok(cp) => {
                        last_checkpoint = Some(cp);
                    }
                    Err(err) => {
                        record_fatal_error(writer_error, &err);
                        return Err(err);
                    }
                }
            }
        }
    }

    Ok(last_checkpoint)
}

fn record_fatal_error(slot: &Arc<Mutex<Option<String>>>, err: &AuditStoreError) {
    let mut guard = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some(err.to_string());
}

fn initialize_writer_connection(
    config: &AuditStoreConfig,
) -> Result<(Connection, TipState), AuditStoreError> {
    if let Some(parent) = config.db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| AuditStoreError::Io {
                context: format!(
                    "failed to create audit database directory '{}'",
                    parent.display()
                ),
                source,
            })?;
        }
    }

    let conn = Connection::open(&config.db_path).map_err(|source| AuditStoreError::Sqlite {
        context: format!(
            "failed to open SQLite audit database '{}'",
            config.db_path.display()
        ),
        source,
    })?;

    set_owner_only_permissions(&config.db_path);

    conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to configure SQLite busy_timeout".to_owned(),
            source,
        })?;

    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(|source| AuditStoreError::Sqlite {
        context: "failed to apply SQLite WAL/FULL pragmas".to_owned(),
        source,
    })?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit_events (
             seq INTEGER PRIMARY KEY CHECK (seq >= 1),
             timestamp_utc TEXT NOT NULL,
             event_type TEXT NOT NULL,
             decision TEXT NOT NULL,
             severity TEXT NOT NULL,
             server_name TEXT,
             tool_or_cmd TEXT,
             rule_id TEXT,
             redacted_count INTEGER NOT NULL CHECK (redacted_count >= 0),
             payload_json TEXT NOT NULL,
             payload_hash TEXT NOT NULL,
             prev_hash TEXT NOT NULL,
             entry_hash TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp_utc
             ON audit_events (timestamp_utc);
         CREATE INDEX IF NOT EXISTS idx_audit_events_decision
             ON audit_events (decision);
         CREATE INDEX IF NOT EXISTS idx_audit_events_severity
             ON audit_events (severity);
         CREATE INDEX IF NOT EXISTS idx_audit_events_tool_or_cmd
             ON audit_events (tool_or_cmd);",
    )
    .map_err(|source| AuditStoreError::Sqlite {
        context: "failed to initialize audit_events schema and indexes".to_owned(),
        source,
    })?;

    let tip = load_existing_tip(&conn, config.hash_chain)?;
    Ok((conn, tip))
}

fn load_existing_tip(conn: &Connection, hash_chain: bool) -> Result<TipState, AuditStoreError> {
    let tip_row: Option<(i64, String, String)> = conn
        .query_row(
            "SELECT seq, timestamp_utc, entry_hash
             FROM audit_events
             ORDER BY seq DESC
             LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to load existing audit chain tip".to_owned(),
            source,
        })?;

    match tip_row {
        None => Ok(TipState {
            seq: 0,
            timestamp_utc: None,
            entry_hash: GENESIS_HASH,
        }),
        Some((raw_seq, ts, entry_hash_hex)) => {
            let seq = u64::try_from(raw_seq).map_err(|_| {
                AuditStoreError::InvalidSchema(format!(
                    "audit_events contains invalid negative seq {raw_seq}"
                ))
            })?;
            if seq == 0 {
                return Err(AuditStoreError::InvalidSchema(
                    "audit_events contains invalid seq 0".to_owned(),
                ));
            }
            let entry_hash = if hash_chain {
                decode_hash(&entry_hash_hex)?
            } else {
                GENESIS_HASH
            };
            Ok(TipState {
                seq,
                timestamp_utc: Some(ts),
                entry_hash,
            })
        }
    }
}

fn insert_event(
    conn: &mut Connection,
    config: &AuditStoreConfig,
    tip: &mut TipState,
    prepared: &PreparedEvent,
) -> Result<Option<HashChainRecord>, AuditStoreError> {
    let next_seq = tip.seq.checked_add(1).ok_or_else(|| {
        AuditStoreError::InvalidSchema("audit sequence counter overflowed u64::MAX".to_owned())
    })?;
    let next_seq_i64 = i64::try_from(next_seq).map_err(|_| {
        AuditStoreError::InvalidSchema("audit sequence counter exceeded SQLite i64::MAX".to_owned())
    })?;
    let redacted_count_i64 = i64::try_from(prepared.indexed.redacted_count).unwrap_or(i64::MAX);

    let (record_opt, payload_hash_hex, prev_hash_hex, entry_hash_hex, new_entry_hash) =
        if config.hash_chain {
            let record = build_record_from_canonical(
                next_seq,
                prepared.timestamp_utc.clone(),
                tip.entry_hash,
                prepared.canonical_payload.clone(),
            )
            .map_err(CoreError::Chain)?;
            let p_hex = encode_hash(&record.payload_hash);
            let prev_hex = encode_hash(&record.prev_hash);
            let e_hex = encode_hash(&record.entry_hash);
            let e_bytes = record.entry_hash;
            (Some(record), p_hex, prev_hex, e_hex, e_bytes)
        } else {
            let p_hash = compute_payload_hash(&prepared.canonical_payload);
            (
                None,
                encode_hash(&p_hash),
                String::new(),
                String::new(),
                GENESIS_HASH,
            )
        };

    let tx = conn
        .transaction()
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to begin SQLite audit insert transaction".to_owned(),
            source,
        })?;

    tx.execute(
        "INSERT INTO audit_events (
             seq, timestamp_utc, event_type, decision, severity,
             server_name, tool_or_cmd, rule_id, redacted_count,
             payload_json, payload_hash, prev_hash, entry_hash
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            next_seq_i64,
            prepared.timestamp_utc,
            prepared.indexed.event_type,
            prepared.indexed.decision,
            prepared.indexed.severity,
            prepared.indexed.server_name,
            prepared.indexed.tool_or_cmd,
            prepared.indexed.rule_id,
            redacted_count_i64,
            prepared.canonical_payload,
            payload_hash_hex,
            prev_hash_hex,
            entry_hash_hex,
        ],
    )
    .map_err(|source| AuditStoreError::Sqlite {
        context: format!("failed to insert audit event at seq {next_seq}"),
        source,
    })?;

    tx.commit().map_err(|source| AuditStoreError::Sqlite {
        context: format!("failed to commit audit event at seq {next_seq}"),
        source,
    })?;

    tip.seq = next_seq;
    tip.timestamp_utc = Some(prepared.timestamp_utc.clone());
    tip.entry_hash = new_entry_hash;

    Ok(record_opt)
}

fn emit_checkpoint(
    path: &Path,
    record: &HashChainRecord,
    hmac_key: Option<&[u8]>,
) -> Result<AuditCheckpoint, AuditStoreError> {
    let checkpoint = build_checkpoint(record, hmac_key)?;
    write_checkpoint_atomically(path, &checkpoint)?;
    Ok(checkpoint)
}

fn write_checkpoint_atomically(
    target: &Path,
    checkpoint: &AuditCheckpoint,
) -> Result<(), AuditStoreError> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| AuditStoreError::Io {
                context: format!(
                    "failed to create checkpoint directory '{}'",
                    parent.display()
                ),
                source,
            })?;
        }
    }

    let encoded =
        serde_json::to_string_pretty(checkpoint).map_err(|source| AuditStoreError::Json {
            context: "failed to serialize audit checkpoint".to_owned(),
            source,
        })?;

    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let unique = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("audit.checkpoint.json");
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{unique}.tmp"));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        set_owner_only_permissions(&tmp_path);
        file.write_all(encoded.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AuditStoreError::Io {
            context: format!(
                "failed to write temporary checkpoint '{}'",
                tmp_path.display()
            ),
            source,
        });
    }

    replace_file_atomically(&tmp_path, target).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        AuditStoreError::Io {
            context: format!("failed to persist checkpoint '{}'", target.display()),
            source,
        }
    })?;

    set_owner_only_permissions(target);
    Ok(())
}

/// Replaces `target` with `tmp_path` atomically, with a Windows-safe sibling backup swap when
/// `target` already exists.
pub(crate) fn replace_file_atomically(tmp_path: &Path, target: &Path) -> std::io::Result<()> {
    match fs::rename(tmp_path, target) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if !target.exists() {
                return Err(first_err);
            }
            let parent = target.parent().unwrap_or_else(|| Path::new("."));
            let unique = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let backup = parent.join(format!(".agentwall-audit.{pid}.{unique}.bak"));
            fs::rename(target, &backup)?;
            match fs::rename(tmp_path, target) {
                Ok(()) => {
                    let _ = fs::remove_file(&backup);
                    Ok(())
                }
                Err(swap_err) => {
                    let _ = fs::rename(&backup, target);
                    Err(swap_err)
                }
            }
        }
    }
}

/// Opens an existing SQLite audit database in strictly read-only mode with WAL concurrency support.
pub(crate) fn open_readonly_connection(db_path: &Path) -> Result<Connection, AuditStoreError> {
    if !db_path.is_file() {
        return Err(AuditStoreError::DatabaseNotFound(db_path.to_path_buf()));
    }

    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|source| AuditStoreError::Sqlite {
        context: format!(
            "failed to open SQLite audit database '{}' read-only",
            db_path.display()
        ),
        source,
    })?;

    conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to set busy_timeout on read-only SQLite connection".to_owned(),
            source,
        })?;

    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to enable PRAGMA query_only on audit reader".to_owned(),
            source,
        })?;

    ensure_audit_table_exists(&conn, db_path)?;
    Ok(conn)
}

fn ensure_audit_table_exists(conn: &Connection, db_path: &Path) -> Result<(), AuditStoreError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|source| AuditStoreError::Sqlite {
            context: format!(
                "failed to inspect schema of SQLite database '{}'",
                db_path.display()
            ),
            source,
        })?;

    if exists.is_none() {
        return Err(AuditStoreError::InvalidSchema(format!(
            "table 'audit_events' does not exist in '{}'",
            db_path.display()
        )));
    }
    Ok(())
}

/// Enforces `max_payload_bytes` on canonicalized `payload_json` without splitting UTF-8 code points.
fn enforce_max_payload_bytes(
    payload: &mut AuditEventPayload,
    max_payload_bytes: usize,
) -> Result<String, AuditStoreError> {
    let canon = serialize_canonical_payload(payload)?;
    if canon.len() <= max_payload_bytes {
        return Ok(canon);
    }

    // Step 1: Trim or drop `redacted_preview` first so forensic metadata stays intact.
    if let Some(preview) = payload.redacted_preview.take() {
        let base_len = serialize_canonical_payload(payload)?.len();
        let overhead = 48usize;
        if base_len.saturating_add(overhead) < max_payload_bytes {
            let budget = max_payload_bytes - base_len - overhead;
            let trimmed = truncate_utf8_with_suffix(&preview, budget);
            if !trimmed.is_empty() {
                payload.redacted_preview = Some(trimmed);
            }
        }
        let canon = serialize_canonical_payload(payload)?;
        if canon.len() <= max_payload_bytes {
            return Ok(canon);
        }
        payload.redacted_preview = None;
    }

    // Step 2: Shrink or drop large `metadata` entries.
    if !payload.metadata.is_empty() {
        for val in payload.metadata.values_mut() {
            if val.len() > 256 {
                *val = truncate_utf8_with_suffix(val, 256);
            }
        }
        let canon = serialize_canonical_payload(payload)?;
        if canon.len() <= max_payload_bytes {
            return Ok(canon);
        }
        payload.metadata.clear();
        let canon = serialize_canonical_payload(payload)?;
        if canon.len() <= max_payload_bytes {
            return Ok(canon);
        }
    }

    // Step 3: Trim `reason` and `target_summary`.
    if payload.reason.len() > 256 {
        payload.reason = truncate_utf8_with_suffix(&payload.reason, 256);
    }
    if let Some(ref mut summary) = payload.target_summary {
        if summary.len() > 256 {
            *summary = truncate_utf8_with_suffix(summary, 256);
        }
    }
    let canon = serialize_canonical_payload(payload)?;
    if canon.len() <= max_payload_bytes {
        return Ok(canon);
    }

    // Step 4: Last-resort shrink of remaining variable fields while keeping core decision metadata.
    payload.matched_rule_ids.truncate(8);
    payload.redaction_kinds.truncate(8);
    payload.sandbox_capabilities = None;
    payload.reason = truncate_utf8_with_suffix(&payload.reason, 64);
    if let Some(ref mut summary) = payload.target_summary {
        *summary = truncate_utf8_with_suffix(summary, 64);
    }

    let final_canon = serialize_canonical_payload(payload)?;
    if final_canon.len() <= max_payload_bytes {
        Ok(final_canon)
    } else {
        Err(AuditStoreError::Config(format!(
            "audit payload ({} bytes even after truncation) exceeds max_payload_bytes ({max_payload_bytes})",
            final_canon.len()
        )))
    }
}

fn serialize_canonical_payload(payload: &AuditEventPayload) -> Result<String, AuditStoreError> {
    let val = serde_json::to_value(payload).map_err(|source| AuditStoreError::Json {
        context: "failed to serialize AuditEventPayload to JSON value".to_owned(),
        source,
    })?;
    Ok(canonical_json(&val)?)
}

/// Truncates `input` to at most `max_bytes` UTF-8 bytes without splitting any multibyte character
/// (MSRV 1.85.0 compatible).
fn truncate_utf8_with_suffix(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    if max_bytes <= TRUNCATION_SUFFIX.len() {
        let mut end = max_bytes.min(input.len());
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        return input[..end].to_owned();
    }
    let mut prefix_end = max_bytes - TRUNCATION_SUFFIX.len();
    while prefix_end > 0 && !input.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    let mut out = String::with_capacity(prefix_end + TRUNCATION_SUFFIX.len());
    out.push_str(&input[..prefix_end]);
    out.push_str(TRUNCATION_SUFFIX);
    out
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use agentwall_core::{Action, AuditSeverity, Decision, Direction};

    use super::*;

    #[test]
    fn split_target_summary_handles_mcp_uris_and_shell_commands() {
        assert_eq!(
            split_target_summary(Some("github:read_file"), true),
            (Some("github".to_owned()), Some("read_file".to_owned()))
        );
        assert_eq!(
            split_target_summary(Some("fs:file:///etc/passwd"), true),
            (Some("fs".to_owned()), Some("file:///etc/passwd".to_owned()))
        );
        assert_eq!(
            split_target_summary(Some("file:///etc/passwd"), true),
            (None, Some("file:///etc/passwd".to_owned()))
        );
        assert_eq!(
            split_target_summary(Some("git status"), false),
            (None, Some("git status".to_owned()))
        );
    }

    #[test]
    fn debug_redacts_hmac_key_and_truncation_respects_utf8_boundaries() {
        let mut cfg = AuditStoreConfig::new("audit.db");
        cfg.hmac_key = Some(b"super-secret-hmac-material".to_vec());
        let dbg_str = format!("{cfg:?}");
        assert!(dbg_str.contains("<redacted>"));
        assert!(!dbg_str.contains("super-secret-hmac-material"));

        let emoji_text = "prefix-🚀🚀🚀🚀🚀-suffix";
        let truncated = truncate_utf8_with_suffix(emoji_text, 24);
        assert!(truncated.len() <= 24);
        assert!(truncated.is_char_boundary(truncated.len()));
    }

    #[test]
    fn enforce_max_payload_bytes_bounds_large_payloads_cleanly() {
        let mut payload = AuditEventPayload {
            event_type: "mcp.tools_call".to_owned(),
            action: Action::McpToolCall,
            direction: Direction::Outbound,
            decision: Decision::Allow,
            severity: AuditSeverity::Info,
            redact_payload: false,
            winning_rule_id: None,
            matched_rule_ids: Vec::new(),
            reason: "r".repeat(2048),
            session_id: None,
            request_id: None,
            target_summary: Some("srv:tool".to_owned()),
            redaction_count: 0,
            redaction_kinds: Vec::new(),
            sandbox_backend: None,
            sandbox_capabilities: None,
            redacted_preview: Some("p".repeat(4096)),
            metadata: BTreeMap::from([("blob".to_owned(), "m".repeat(4096))]),
        };

        let bounded = enforce_max_payload_bytes(&mut payload, 1024).expect("truncate to 1024");
        assert!(bounded.len() <= 1024);
    }
}
