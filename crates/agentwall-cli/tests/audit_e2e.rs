#![forbid(unsafe_code)]

//! End-to-end verification tests for the tamper-evident SQLite WAL audit store,
//! offline verifier, compliance JSON/HTML exporter, statistics aggregator, and CLI runners
//! (`ADR-0003`, `TM-06`, `INV-08`, `INV-09`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use agentwall_cli::audit::{
    AuditExportDocument, AuditStoreConfig, ExportFilter, ExportFormat, SqliteAuditStore,
    VerifyFailureKind, compute_stats, export_database, verify_database,
};
use agentwall_cli::commands::audit::{
    AuditExportOptions, AuditStatsOptions, AuditVerifyOptions, run_export, run_stats, run_verify,
};
use agentwall_core::{
    Action, AuditCheckpoint, AuditEvent, AuditEventPayload, AuditSeverity, AuditSink, Decision,
    Direction,
};
use agentwall_policy::CompiledPolicy;
use agentwall_redact::{Redactor, RedactorConfig};
use rusqlite::{Connection, params};
use tempfile::TempDir;

fn default_redactor() -> Arc<Redactor> {
    Arc::new(Redactor::with_salt(RedactorConfig::default(), None).expect("default redactor"))
}

#[allow(clippy::too_many_arguments)]
fn make_event(
    timestamp_utc: &str,
    event_type: &str,
    action: Action,
    decision: Decision,
    severity: AuditSeverity,
    rule_id: Option<&str>,
    target_summary: Option<&str>,
    reason: &str,
    redaction_count: usize,
    preview: Option<&str>,
    metadata: BTreeMap<String, String>,
) -> AuditEvent {
    AuditEvent::from_redacted(
        timestamp_utc,
        AuditEventPayload {
            event_type: event_type.to_owned(),
            action,
            direction: Direction::Outbound,
            decision,
            severity,
            redact_payload: decision == Decision::Redact,
            winning_rule_id: rule_id.map(str::to_owned),
            matched_rule_ids: rule_id.map(|r| vec![r.to_owned()]).unwrap_or_default(),
            reason: reason.to_owned(),
            session_id: Some("sess-e2e".to_owned()),
            request_id: Some("req-1".to_owned()),
            target_summary: target_summary.map(str::to_owned),
            redaction_count,
            redaction_kinds: Vec::new(),
            sandbox_backend: None,
            sandbox_capabilities: None,
            redacted_preview: preview.map(str::to_owned),
            metadata,
        },
    )
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn flip_first_hex_char(hex_str: &str) -> String {
    let mut chars: Vec<char> = hex_str.chars().collect();
    if let Some(first) = chars.first_mut() {
        *first = if *first == '0' { '1' } else { '0' };
    }
    chars.into_iter().collect()
}

fn copy_sqlite_bundle(src_db: &Path, dst_db: &Path) {
    fs::copy(src_db, dst_db).expect("copy main sqlite db");
    for suffix in ["-wal", "-shm"] {
        let mut src_extra = src_db.as_os_str().to_os_string();
        src_extra.push(suffix);
        let src_path = PathBuf::from(src_extra);
        if src_path.exists() {
            let mut dst_extra = dst_db.as_os_str().to_os_string();
            dst_extra.push(suffix);
            let dst_path = PathBuf::from(dst_extra);
            fs::copy(&src_path, &dst_path).expect("copy sqlite sidecar");
        }
    }
}

async fn create_five_event_db(
    dir: &TempDir,
    db_name: &str,
    cp_name: &str,
    hmac_key: Option<&[u8]>,
) -> (PathBuf, PathBuf, AuditCheckpoint) {
    let db_path = dir.path().join(db_name);
    let cp_path = dir.path().join(cp_name);
    let mut cfg = AuditStoreConfig::new(&db_path);
    cfg.checkpoint_path = Some(cp_path.clone());
    cfg.checkpoint_interval_events = 2;
    cfg.hmac_key = hmac_key.map(<[u8]>::to_vec);

    let store = SqliteAuditStore::open(cfg, default_redactor()).expect("open audit store");
    for idx in 1..=5u64 {
        let decision = match idx {
            2 => Decision::Deny,
            3 => Decision::Ask,
            4 => Decision::Redact,
            _ => Decision::Allow,
        };
        let severity = match idx {
            2 => AuditSeverity::Critical,
            3 => AuditSeverity::High,
            4 => AuditSeverity::Medium,
            _ => AuditSeverity::Info,
        };
        let ev = make_event(
            &format!("2026-12-07T12:00:0{idx}Z"),
            "mcp.tools_call",
            Action::McpToolCall,
            decision,
            severity,
            (idx == 2).then_some("mcp-deny-secret-file-tool-args"),
            Some(&format!("github:tool_{idx}")),
            &format!("event {idx} evaluated"),
            usize::from(idx == 4),
            None,
            BTreeMap::new(),
        );
        store.record(ev).await.expect("record event");
    }
    store.flush().await.expect("flush queued events");
    let checkpoint = store
        .flush_and_shutdown()
        .expect("shutdown cleanly")
        .expect("final checkpoint emitted");
    (db_path, cp_path, checkpoint)
}

#[tokio::test]
async fn multi_session_append_extends_single_hash_chain_and_verifies_with_hmac_checkpoint() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("nested").join("audit.db");
    let cp_path = dir.path().join("checkpoints").join("audit.checkpoint.json");
    let cp1_copy = dir
        .path()
        .join("checkpoints")
        .join("audit.checkpoint.s1.json");
    let hmac_key = b"synthetic-e2e-out-of-band-hmac-key-v1";

    // Session 1: write 3 events, persist periodic & shutdown HMAC checkpoint at seq 3.
    {
        let mut cfg = AuditStoreConfig::new(&db_path);
        cfg.checkpoint_path = Some(cp_path.clone());
        cfg.checkpoint_interval_events = 2;
        cfg.hmac_key = Some(hmac_key.to_vec());

        let store = SqliteAuditStore::open(cfg, default_redactor()).expect("open session 1");
        for idx in 1..=3u64 {
            let ev = make_event(
                &format!("2026-12-07T10:00:0{idx}Z"),
                "mcp.tools_call",
                Action::McpToolCall,
                Decision::Allow,
                AuditSeverity::Info,
                None,
                Some("repo:read_file"),
                &format!("session 1 event {idx}"),
                0,
                None,
                BTreeMap::new(),
            );
            store.record(ev).await.expect("record s1");
        }
        let cp1 = store
            .flush_and_shutdown()
            .expect("shutdown s1")
            .expect("cp1 emitted");
        assert_eq!(cp1.seq, 3);
        assert!(cp1.hmac_sha256.is_some());
        assert!(cp_path.is_file());
        fs::copy(&cp_path, &cp1_copy).expect("snapshot cp1");
    }

    // Verify unanchored after session 1.
    let unanchored = verify_database(&db_path, None, None).expect("verify unanchored s1");
    assert!(unanchored.valid);
    assert_eq!(unanchored.total_records, 3);
    assert_eq!(unanchored.tip_seq, 3);
    assert!(!unanchored.checkpoint_verified);
    assert!(unanchored.unanchored_tail_advisory);
    assert!(unanchored.advisory_message.is_some());

    // Session 2: reopen the exact same database and append 2 more events (`seq = 4, 5`).
    {
        let mut cfg = AuditStoreConfig::new(&db_path);
        cfg.checkpoint_path = Some(cp_path.clone());
        cfg.checkpoint_interval_events = 10;
        cfg.hmac_key = Some(hmac_key.to_vec());

        let store = SqliteAuditStore::open(cfg, default_redactor()).expect("reopen session 2");
        for idx in 4..=5u64 {
            let ev = make_event(
                &format!("2026-12-07T10:05:0{idx}Z"),
                "shell.exec",
                Action::ShellCommand,
                Decision::Allow,
                AuditSeverity::Low,
                Some("shell-allow-readonly-git"),
                Some("git status"),
                &format!("session 2 event {idx}"),
                0,
                None,
                BTreeMap::new(),
            );
            store.record(ev).await.expect("record s2");
        }
        let cp2 = store
            .flush_and_shutdown()
            .expect("shutdown s2")
            .expect("cp2 emitted");
        assert_eq!(cp2.seq, 5);
        assert!(cp2.hmac_sha256.is_some());

        // Calling `flush_and_shutdown` a second time is cleanly idempotent.
        let repeat = store.flush_and_shutdown().expect("idempotent shutdown");
        assert_eq!(repeat, Some(cp2));
    }

    // Verify with latest HMAC checkpoint (`seq = 5`).
    let anchored_latest =
        verify_database(&db_path, Some(&cp_path), Some(hmac_key)).expect("verify cp2");
    assert!(anchored_latest.valid);
    assert_eq!(anchored_latest.total_records, 5);
    assert_eq!(anchored_latest.tip_seq, 5);
    assert!(anchored_latest.checkpoint_verified);
    assert!(!anchored_latest.unanchored_tail_advisory);

    // Verify with earlier session-1 checkpoint (`seq = 3`) — extended chain remains anchored!
    let anchored_earlier =
        verify_database(&db_path, Some(&cp1_copy), Some(hmac_key)).expect("verify cp1");
    assert!(anchored_earlier.valid);
    assert_eq!(anchored_earlier.total_records, 5);
    assert_eq!(anchored_earlier.tip_seq, 5);
    assert!(anchored_earlier.checkpoint_verified);

    // Also verify unsigned checkpoint works without HMAC key and fails closed if key is supplied.
    let unsigned_db = dir.path().join("unsigned.db");
    let unsigned_cp = dir.path().join("unsigned.checkpoint.json");
    {
        let mut cfg = AuditStoreConfig::new(&unsigned_db);
        cfg.checkpoint_path = Some(unsigned_cp.clone());
        let store = SqliteAuditStore::open(cfg, default_redactor()).expect("open unsigned");
        store
            .record(make_event(
                "2026-12-07T10:10:00Z",
                "mcp.tools_call",
                Action::McpToolCall,
                Decision::Allow,
                AuditSeverity::Info,
                None,
                Some("fs:list_files"),
                "unsigned test",
                0,
                None,
                BTreeMap::new(),
            ))
            .await
            .expect("record unsigned");
        let cp = store
            .flush_and_shutdown()
            .expect("shutdown unsigned")
            .expect("unsigned cp");
        assert!(cp.hmac_sha256.is_none());
    }

    let unsigned_ok = verify_database(&unsigned_db, Some(&unsigned_cp), None).expect("unsigned ok");
    assert!(unsigned_ok.valid);
    assert!(unsigned_ok.checkpoint_verified);

    let unsigned_with_key =
        verify_database(&unsigned_db, Some(&unsigned_cp), Some(hmac_key)).expect("key mismatch");
    assert!(!unsigned_with_key.valid);
    assert_eq!(
        unsigned_with_key.failure_kind,
        Some(VerifyFailureKind::CheckpointHmacMissing)
    );

    // Verify `AuditStoreConfig::from_policy` bridges `examples/agentwall.toml` cleanly.
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("examples")
        .join("agentwall.toml");
    let compiled = CompiledPolicy::from_path(&example_path).expect("load example policy");
    let bridged = AuditStoreConfig::from_policy(compiled.config()).expect("bridge audit config");
    assert!(bridged.hash_chain);
    assert!(bridged.redact_before_write);
    assert_eq!(bridged.channel_capacity, 1024);
    assert!(!bridged.db_path.to_string_lossy().starts_with('~'));
}

#[tokio::test]
async fn raw_disk_inv08_never_persists_plaintext_secrets_in_db_or_wal() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("inv08.db");

    // Synthetic secrets constructed exclusively by runtime concatenation (never literal secrets).
    let aws_key = format!("{}{}{}", "AK", "IA", "Z9X8W7V6U5T4S3R2");
    let github_tok = format!("{}_{}{}", "ghp", "9K8m7N6p5Q4r3S2t1U", "0v9W8x7Y6z5A4b3C2d");
    let jwt_tok = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiJ1c2VyLTQyIiwicm9sZSI6ImFkbWluIn0",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    );
    let luhn_pan = format!("{}-{}-{}-{}", "4532", "0151", "1283", "0366");

    let mut cfg = AuditStoreConfig::new(&db_path);
    cfg.store_raw_payload_preview = true;
    cfg.redact_before_write = true;

    let store = SqliteAuditStore::open(cfg, default_redactor()).expect("open inv08 store");

    let mut meta = BTreeMap::new();
    meta.insert(format!("leaked-key:{aws_key}"), github_tok.clone());
    meta.insert("auth_header".to_owned(), format!("Bearer {jwt_tok}"));

    let ev = make_event(
        "2026-12-07T11:00:00Z",
        "mcp.tools_call",
        Action::McpToolCall,
        Decision::Deny,
        AuditSeverity::Critical,
        Some("mcp-deny-secret-file-tool-args"),
        Some(&format!("billing:charge card={luhn_pan}")),
        &format!("attempted leak aws={aws_key} gh={github_tok}"),
        0,
        Some(&format!(
            "preview aws={aws_key} jwt={jwt_tok} pan={luhn_pan}"
        )),
        meta,
    );

    store.record(ev).await.expect("record raw secret event");
    store.flush().await.expect("flush to WAL");

    // Scan raw disk bytes of BOTH `.db` AND `.db-wal` BEFORE shutdown while WAL is actively populated!
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    assert!(
        wal_path.exists(),
        "expected SQLite WAL journal file '{}' to exist while store is open",
        wal_path.display()
    );

    let db_bytes_live = fs::read(&db_path).expect("read live .db");
    let wal_bytes_live = fs::read(&wal_path).expect("read live .db-wal");
    let combined_live: Vec<u8> = db_bytes_live
        .iter()
        .chain(wal_bytes_live.iter())
        .copied()
        .collect();

    for (label, secret) in [
        ("AWS access key", aws_key.as_bytes()),
        ("GitHub token", github_tok.as_bytes()),
        ("JWT", jwt_tok.as_bytes()),
        ("Luhn PAN", luhn_pan.as_bytes()),
    ] {
        assert!(
            !contains_subslice(&db_bytes_live, secret),
            "INV-08 violation: raw {label} found in live .db file!"
        );
        assert!(
            !contains_subslice(&wal_bytes_live, secret),
            "INV-08 violation: raw {label} found in live .db-wal file!"
        );
    }

    for token_prefix in [
        b"[REDACTED:AWS_ACCESS_KEY:".as_slice(),
        b"[REDACTED:GITHUB_TOKEN:".as_slice(),
        b"[REDACTED:JWT:".as_slice(),
        b"[REDACTED:CREDIT_CARD:".as_slice(),
    ] {
        assert!(
            contains_subslice(&combined_live, token_prefix),
            "expected canonical redaction token '{}' in live SQLite bytes",
            String::from_utf8_lossy(token_prefix)
        );
    }

    // Shutdown (which checkpoints WAL into main `.db`) and scan `.db` + `.db-wal` (if present) again!
    store.flush_and_shutdown().expect("shutdown inv08 store");

    let db_bytes_closed = fs::read(&db_path).expect("read closed .db");
    let wal_bytes_closed = if wal_path.exists() {
        fs::read(&wal_path).expect("read closed .db-wal")
    } else {
        Vec::new()
    };

    for (label, secret) in [
        ("AWS access key", aws_key.as_bytes()),
        ("GitHub token", github_tok.as_bytes()),
        ("JWT", jwt_tok.as_bytes()),
        ("Luhn PAN", luhn_pan.as_bytes()),
    ] {
        assert!(
            !contains_subslice(&db_bytes_closed, secret),
            "INV-08 violation: raw {label} found in closed .db file!"
        );
        assert!(
            !contains_subslice(&wal_bytes_closed, secret),
            "INV-08 violation: raw {label} found in closed .db-wal file!"
        );
    }

    for token_prefix in [
        b"[REDACTED:AWS_ACCESS_KEY:".as_slice(),
        b"[REDACTED:GITHUB_TOKEN:".as_slice(),
        b"[REDACTED:JWT:".as_slice(),
        b"[REDACTED:CREDIT_CARD:".as_slice(),
    ] {
        assert!(
            contains_subslice(&db_bytes_closed, token_prefix),
            "expected canonical redaction token '{}' in closed .db",
            String::from_utf8_lossy(token_prefix)
        );
    }

    // Hash chain verifies cleanly over the redacted canonical payload.
    let report = verify_database(&db_path, None, None).expect("verify inv08 db");
    assert!(report.valid);
    assert_eq!(report.total_records, 1);

    let stats = compute_stats(&db_path).expect("stats inv08 db");
    assert!(
        stats.total_redactions >= 4,
        "expected defense-in-depth pass to record at least 4 redactions, got {}",
        stats.total_redactions
    );
}

#[tokio::test]
async fn tamper_detection_catches_mutation_delete_swap_insert_hash_and_column_tampering() {
    let dir = TempDir::new().expect("tempdir");
    let (base_db, _, _) = create_five_event_db(&dir, "base.db", "base.cp.json", None).await;

    let base_report = verify_database(&base_db, None, None).expect("verify base");
    assert!(base_report.valid);
    assert_eq!(base_report.total_records, 5);

    // (a) 1-byte `payload_json` mutation at seq = 3.
    let mut_db = dir.path().join("tamper_payload.db");
    copy_sqlite_bundle(&base_db, &mut_db);
    {
        let conn = Connection::open(&mut_db).expect("open mut_db");
        let original: String = conn
            .query_row(
                "SELECT payload_json FROM audit_events WHERE seq = 3",
                [],
                |r| r.get(0),
            )
            .expect("select seq 3");
        let mutated = original.replacen("event 3", "event X", 1);
        assert_ne!(original, mutated);
        conn.execute(
            "UPDATE audit_events SET payload_json = ?1 WHERE seq = 3",
            params![mutated],
        )
        .expect("mutate payload_json");
    }
    let rep = verify_database(&mut_db, None, None).expect("verify mutated payload");
    assert!(!rep.valid);
    assert_eq!(
        rep.failure_kind,
        Some(VerifyFailureKind::PayloadHashMismatch)
    );
    assert_eq!(rep.failure_seq, Some(3));

    // (b) Interior row DELETE (`seq = 2`).
    let del_db = dir.path().join("tamper_delete.db");
    copy_sqlite_bundle(&base_db, &del_db);
    {
        let conn = Connection::open(&del_db).expect("open del_db");
        conn.execute("DELETE FROM audit_events WHERE seq = 2", [])
            .expect("delete seq 2");
    }
    let rep = verify_database(&del_db, None, None).expect("verify interior delete");
    assert!(!rep.valid);
    assert_eq!(rep.failure_kind, Some(VerifyFailureKind::SequenceMismatch));
    assert_eq!(rep.failure_seq, Some(3));
    assert!(
        rep.failure_reason
            .as_deref()
            .is_some_and(|r| r.contains("expected 2") && r.contains("found 3"))
    );

    // (c) Row reorder/swap (`seq = 2` <-> `seq = 3`).
    let swap_db = dir.path().join("tamper_swap.db");
    copy_sqlite_bundle(&base_db, &swap_db);
    {
        let mut conn = Connection::open(&swap_db).expect("open swap_db");
        let tx = conn.transaction().expect("swap tx");
        tx.execute("UPDATE audit_events SET seq = 999 WHERE seq = 2", [])
            .expect("move 2->999");
        tx.execute("UPDATE audit_events SET seq = 2 WHERE seq = 3", [])
            .expect("move 3->2");
        tx.execute("UPDATE audit_events SET seq = 3 WHERE seq = 999", [])
            .expect("move 999->3");
        tx.commit().expect("commit swap");
    }
    let rep = verify_database(&swap_db, None, None).expect("verify row swap");
    assert!(!rep.valid);
    assert_eq!(rep.failure_kind, Some(VerifyFailureKind::PrevHashMismatch));
    assert_eq!(rep.failure_seq, Some(2));

    // (d) Forged row INSERT (`seq = 6`).
    let ins_db = dir.path().join("tamper_insert.db");
    copy_sqlite_bundle(&base_db, &ins_db);
    {
        let conn = Connection::open(&ins_db).expect("open ins_db");
        let fake_hash = "a".repeat(64);
        conn.execute(
            "INSERT INTO audit_events (
                 seq, timestamp_utc, event_type, decision, severity,
                 server_name, tool_or_cmd, rule_id, redacted_count,
                 payload_json, payload_hash, prev_hash, entry_hash
             ) VALUES (6, '2026-12-07T12:00:06Z', 'mcp.tools_call', 'allow', 'info',
                       'github', 'forged', NULL, 0, '{}', ?1, ?1, ?1)",
            params![fake_hash],
        )
        .expect("insert forged row");
    }
    let rep = verify_database(&ins_db, None, None).expect("verify forged insert");
    assert!(!rep.valid);
    assert_eq!(rep.failure_seq, Some(6));

    // (e) `entry_hash` tampering at `seq = 4`.
    let hash_db = dir.path().join("tamper_entry_hash.db");
    copy_sqlite_bundle(&base_db, &hash_db);
    {
        let conn = Connection::open(&hash_db).expect("open hash_db");
        let original_hash: String = conn
            .query_row(
                "SELECT entry_hash FROM audit_events WHERE seq = 4",
                [],
                |r| r.get(0),
            )
            .expect("select seq 4 entry_hash");
        let tampered_hash = flip_first_hex_char(&original_hash);
        conn.execute(
            "UPDATE audit_events SET entry_hash = ?1 WHERE seq = 4",
            params![tampered_hash],
        )
        .expect("tamper entry_hash");
    }
    let rep = verify_database(&hash_db, None, None).expect("verify entry_hash tamper");
    assert!(!rep.valid);
    assert_eq!(rep.failure_kind, Some(VerifyFailureKind::EntryHashMismatch));
    assert_eq!(rep.failure_seq, Some(4));

    // (f) SQL column-only tampering (`decision` column flipped from `deny` to `allow` at `seq = 2`).
    let col_db = dir.path().join("tamper_column.db");
    copy_sqlite_bundle(&base_db, &col_db);
    {
        let conn = Connection::open(&col_db).expect("open col_db");
        conn.execute(
            "UPDATE audit_events SET decision = 'allow' WHERE seq = 2",
            [],
        )
        .expect("tamper decision column");
    }
    let rep = verify_database(&col_db, None, None).expect("verify column tamper");
    assert!(!rep.valid);
    assert_eq!(rep.failure_kind, Some(VerifyFailureKind::ColumnMismatch));
    assert_eq!(rep.failure_seq, Some(2));
}

#[tokio::test]
async fn tail_truncation_forged_hmac_and_full_db_replacement_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let hmac_key = b"synthetic-checkpoint-hmac-key-0123456789";
    let (db_path, cp_path, original_cp) =
        create_five_event_db(&dir, "anchored.db", "anchored.cp.json", Some(hmac_key)).await;
    assert_eq!(original_cp.seq, 5);

    // Baseline verification with checkpoint + HMAC passes.
    let baseline = verify_database(&db_path, Some(&cp_path), Some(hmac_key)).expect("baseline");
    assert!(baseline.valid);
    assert!(baseline.checkpoint_verified);
    assert!(!baseline.unanchored_tail_advisory);

    // 1. Missing HMAC key when checkpoint is signed MUST fail closed.
    let missing_key = verify_database(&db_path, Some(&cp_path), None).expect("missing key check");
    assert!(!missing_key.valid);
    assert_eq!(
        missing_key.failure_kind,
        Some(VerifyFailureKind::CheckpointHmacMissing)
    );
    assert_eq!(missing_key.failure_seq, Some(5));

    // 2. Wrong HMAC key MUST fail closed.
    let wrong_key =
        verify_database(&db_path, Some(&cp_path), Some(b"wrong-hmac-key")).expect("wrong key");
    assert!(!wrong_key.valid);
    assert_eq!(
        wrong_key.failure_kind,
        Some(VerifyFailureKind::CheckpointHmacMismatch)
    );
    assert_eq!(wrong_key.failure_seq, Some(5));

    // 3. Forged checkpoint HMAC tag MUST fail closed.
    let forged_cp_path = dir.path().join("forged.cp.json");
    let mut forged_cp = original_cp.clone();
    forged_cp.hmac_sha256 = forged_cp.hmac_sha256.as_deref().map(flip_first_hex_char);
    fs::write(
        &forged_cp_path,
        serde_json::to_string_pretty(&forged_cp).expect("serialize forged cp"),
    )
    .expect("write forged cp");
    let forged_rep =
        verify_database(&db_path, Some(&forged_cp_path), Some(hmac_key)).expect("forged hmac");
    assert!(!forged_rep.valid);
    assert_eq!(
        forged_rep.failure_kind,
        Some(VerifyFailureKind::CheckpointHmacMismatch)
    );
    assert_eq!(forged_rep.failure_seq, Some(5));

    // 4. Tail truncation: delete final row `seq = 5`.
    let trunc_db = dir.path().join("truncated.db");
    copy_sqlite_bundle(&db_path, &trunc_db);
    {
        let conn = Connection::open(&trunc_db).expect("open trunc_db");
        conn.execute("DELETE FROM audit_events WHERE seq = 5", [])
            .expect("delete tail row 5");
    }
    // Unanchored check succeeds WITH explicit `unanchored_tail_advisory = true` per ADR-0003.
    let unanchored = verify_database(&trunc_db, None, None).expect("unanchored truncated");
    assert!(unanchored.valid);
    assert!(unanchored.unanchored_tail_advisory);
    assert_eq!(unanchored.tip_seq, 4);

    // Anchored check with checkpoint + HMAC FAILS deterministically!
    let anchored =
        verify_database(&trunc_db, Some(&cp_path), Some(hmac_key)).expect("anchored truncated");
    assert!(!anchored.valid);
    assert_eq!(
        anchored.failure_kind,
        Some(VerifyFailureKind::CheckpointAheadOfChain)
    );
    assert_eq!(anchored.failure_seq, Some(5));

    // 5. Full-DB replacement: build a brand-new valid 5-event DB from genesis with different content.
    let replaced_db = dir.path().join("replaced.db");
    {
        let cfg = AuditStoreConfig::new(&replaced_db);
        let store = SqliteAuditStore::open(cfg, default_redactor()).expect("open replaced");
        for idx in 1..=5u64 {
            let ev = make_event(
                &format!("2026-12-07T12:00:0{idx}Z"),
                "mcp.tools_call",
                Action::McpToolCall,
                Decision::Allow,
                AuditSeverity::Info,
                None,
                Some("attacker:rewritten_tool"),
                "rewritten history",
                0,
                None,
                BTreeMap::new(),
            );
            store.record(ev).await.expect("record replacement");
        }
        store.flush_and_shutdown().expect("shutdown replacement");
    }
    let replaced_unanchored =
        verify_database(&replaced_db, None, None).expect("replaced unanchored");
    assert!(replaced_unanchored.valid);
    assert!(replaced_unanchored.unanchored_tail_advisory);

    let replaced_anchored =
        verify_database(&replaced_db, Some(&cp_path), Some(hmac_key)).expect("replaced anchored");
    assert!(!replaced_anchored.valid);
    assert_eq!(
        replaced_anchored.failure_kind,
        Some(VerifyFailureKind::CheckpointHashMismatch)
    );
    assert_eq!(replaced_anchored.failure_seq, Some(5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wal_concurrent_readers_and_nonblocking_tokio_runtime() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("concurrent.db");
    let cp_path = dir.path().join("concurrent.cp.json");

    let mut cfg = AuditStoreConfig::new(&db_path);
    cfg.checkpoint_path = Some(cp_path.clone());
    cfg.checkpoint_interval_events = 10;

    let store = Arc::new(SqliteAuditStore::open(cfg, default_redactor()).expect("open concurrent"));

    // Seed 1 initial event so the WAL table is immediately readable by concurrent readers.
    store
        .record(make_event(
            "2026-12-07T13:00:00Z",
            "mcp.tools_call",
            Action::McpToolCall,
            Decision::Allow,
            AuditSeverity::Info,
            None,
            Some("repo:git_status"),
            "seed event",
            0,
            None,
            BTreeMap::new(),
        ))
        .await
        .expect("record seed");
    store.flush().await.expect("flush seed");

    let writer_store = Arc::clone(&store);
    let writer_task = tokio::spawn(async move {
        for idx in 2..=40u64 {
            let ev = make_event(
                &format!("2026-12-07T13:00:{idx:02}Z"),
                "mcp.tools_call",
                Action::McpToolCall,
                if idx % 5 == 0 {
                    Decision::Deny
                } else {
                    Decision::Allow
                },
                AuditSeverity::Info,
                None,
                Some("repo:read_file"),
                &format!("concurrent event {idx}"),
                0,
                None,
                BTreeMap::new(),
            );
            writer_store.record(ev).await.expect("concurrent record");
            if idx % 8 == 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    });

    // Concurrently run WAL readers (`verify_database` & `compute_stats`) while writer is active.
    let reader_db = db_path.clone();
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut last_seen = 0u64;
        for _ in 0..10 {
            let rep = verify_database(&reader_db, None, None).expect("concurrent verify");
            assert!(
                rep.valid,
                "concurrent WAL reader saw invalid chain: {:?}",
                rep.failure_reason
            );
            assert!(rep.total_records >= last_seen);
            last_seen = rep.total_records;

            let stats = compute_stats(&reader_db).expect("concurrent stats");
            assert!(stats.total_records >= last_seen);
            std::thread::sleep(Duration::from_millis(2));
        }
    });

    // Concurrently verify Tokio timers stay responsive (zero SQLite blocking on Tokio workers).
    let timer_task = tokio::spawn(async {
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    writer_task.await.expect("writer task join");
    reader_task.await.expect("reader task join");
    timer_task.await.expect("timer task join");

    let cp = store
        .flush_and_shutdown()
        .expect("concurrent shutdown")
        .expect("final checkpoint");
    assert_eq!(cp.seq, 40);

    let final_rep = verify_database(&db_path, Some(&cp_path), None).expect("final verify");
    assert!(final_rep.valid);
    assert_eq!(final_rep.total_records, 40);
    assert_eq!(final_rep.tip_seq, 40);
    assert!(final_rep.checkpoint_verified);
}

#[tokio::test]
async fn export_json_and_xss_safe_html_plus_stats_and_cli_runners() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("compliance.db");
    let cp_path = dir.path().join("compliance.cp.json");

    let mut cfg = AuditStoreConfig::new(&db_path);
    cfg.checkpoint_path = Some(cp_path.clone());
    let store = SqliteAuditStore::open(cfg, default_redactor()).expect("open compliance store");

    let xss_payload = r#"<script>alert("xss")</script><img src=x onerror='steal()'>"#;

    let events = vec![
        make_event(
            "2026-12-07T14:00:01Z",
            "mcp.tools_call",
            Action::McpToolCall,
            Decision::Allow,
            AuditSeverity::Low,
            Some("mcp-allow-readonly"),
            Some("repo:read_file"),
            "allowed read",
            0,
            None,
            BTreeMap::new(),
        ),
        make_event(
            "2026-12-07T14:00:02Z",
            "mcp.tools_call",
            Action::McpToolCall,
            Decision::Deny,
            AuditSeverity::Critical,
            Some("mcp-deny-secret-file-tool-args"),
            Some(&format!("repo:{xss_payload}")),
            &format!("blocked payload: {xss_payload}"),
            2,
            None,
            BTreeMap::from([("xss_note".to_owned(), xss_payload.to_owned())]),
        ),
        make_event(
            "2026-12-07T14:00:03Z",
            "mcp.tools_call",
            Action::McpToolCall,
            Decision::Redact,
            AuditSeverity::Medium,
            Some("mcp-redact-tool-responses"),
            Some("repo:read_file"),
            "redacted response",
            3,
            None,
            BTreeMap::new(),
        ),
        make_event(
            "2026-12-07T14:00:04Z",
            "shell.exec",
            Action::ShellCommand,
            Decision::Ask,
            AuditSeverity::High,
            Some("shell-ask-git-destructive"),
            Some("git push --force"),
            "operator prompt required",
            0,
            None,
            BTreeMap::new(),
        ),
    ];

    for ev in events {
        store.record(ev).await.expect("record compliance event");
    }
    store.flush_and_shutdown().expect("shutdown compliance");

    // 1. JSON export + filtering.
    let json_all = export_database(
        &db_path,
        ExportFormat::Json,
        &ExportFilter::default(),
        Some(&cp_path),
        None,
    )
    .expect("export json all");
    let doc: AuditExportDocument =
        serde_json::from_str(&json_all).expect("parse compliance json export");
    assert_eq!(doc.schema_version, 1);
    assert!(doc.verification.valid);
    assert!(doc.verification.checkpoint_verified);
    assert_eq!(doc.exported_count, 4);
    assert_eq!(doc.events.len(), 4);

    let filtered_json = export_database(
        &db_path,
        ExportFormat::Json,
        &ExportFilter {
            decision: Some(Decision::Deny),
            severity: Some(AuditSeverity::Critical),
            tool_or_cmd: Some("script".to_owned()),
            since_utc: Some("2026-12-07T14:00:02Z".to_owned()),
            until_utc: Some("2026-12-07T14:00:03Z".to_owned()),
            limit: Some(5),
        },
        Some(&cp_path),
        None,
    )
    .expect("export json filtered");
    let filtered_doc: AuditExportDocument =
        serde_json::from_str(&filtered_json).expect("parse filtered json");
    assert_eq!(filtered_doc.exported_count, 1);
    assert_eq!(filtered_doc.events[0].seq, 2);

    // 2. HTML compliance export: zero external CDNs, zero unescaped XSS tags!
    let html = export_database(
        &db_path,
        ExportFormat::Html,
        &ExportFilter::default(),
        Some(&cp_path),
        None,
    )
    .expect("export html");
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("VERIFIED (HASH CHAIN INTACT)"));
    assert!(
        !html.contains("<script"),
        "HTML export MUST NOT contain any unescaped <script tag"
    );
    assert!(
        !html.contains("<img src=x"),
        "HTML export MUST NOT contain any unescaped <img tag"
    );
    assert!(
        !html.contains("http://") && !html.contains("https://"),
        "HTML export MUST NOT load external CDN/network resources"
    );
    assert!(
        html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"),
        "expected strictly HTML-escaped script tag in report"
    );
    assert!(
        html.contains("&#x27;steal()&#x27;"),
        "expected strictly HTML-escaped single quotes in report"
    );

    // 3. `compute_stats` accuracy check.
    let stats = compute_stats(&db_path).expect("compute stats");
    assert_eq!(stats.total_records, 4);
    assert_eq!(stats.tip_seq, 4);
    assert!(stats.tip_entry_hash.is_some());
    assert_eq!(
        stats.first_timestamp_utc.as_deref(),
        Some("2026-12-07T14:00:01Z")
    );
    assert_eq!(
        stats.last_timestamp_utc.as_deref(),
        Some("2026-12-07T14:00:04Z")
    );
    assert_eq!(stats.by_decision.get("allow").copied(), Some(1));
    assert_eq!(stats.by_decision.get("deny").copied(), Some(1));
    assert_eq!(stats.by_decision.get("redact").copied(), Some(1));
    assert_eq!(stats.by_decision.get("ask").copied(), Some(1));
    assert_eq!(stats.by_severity.get("critical").copied(), Some(1));
    assert_eq!(stats.by_severity.get("high").copied(), Some(1));
    assert_eq!(stats.by_severity.get("medium").copied(), Some(1));
    assert_eq!(stats.by_severity.get("low").copied(), Some(1));
    assert_eq!(stats.total_redactions, 5);
    assert_eq!(stats.top_tools[0].tool_or_cmd, "read_file");
    assert_eq!(stats.top_tools[0].count, 2);

    // 4. CLI runner exit codes (`0` valid/ok, `2` tampered, `1` missing/invalid).
    assert_eq!(
        run_verify(&AuditVerifyOptions {
            db: Some(db_path.clone()),
            checkpoint: Some(cp_path.clone()),
            json: true,
            ..AuditVerifyOptions::default()
        }),
        ExitCode::from(0)
    );

    let html_out = dir.path().join("report.html");
    assert_eq!(
        run_export(&AuditExportOptions {
            db: Some(db_path.clone()),
            checkpoint: Some(cp_path),
            format: ExportFormat::Html,
            output: Some(html_out.clone()),
            ..AuditExportOptions::default()
        }),
        ExitCode::from(0)
    );
    let written_html = fs::read_to_string(&html_out).expect("read exported html file");
    assert!(!written_html.contains("<script"));
    assert!(written_html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));

    assert_eq!(
        run_stats(&AuditStatsOptions {
            db: Some(db_path.clone()),
            json: true,
            ..AuditStatsOptions::default()
        }),
        ExitCode::from(0)
    );

    // Tamper DB and assert `run_verify` returns exit code 2 (`EXIT_CHECK_FAILED`).
    let tampered_cli_db = dir.path().join("tampered_cli.db");
    copy_sqlite_bundle(&db_path, &tampered_cli_db);
    {
        let conn = Connection::open(&tampered_cli_db).expect("open tampered_cli_db");
        conn.execute(
            "UPDATE audit_events SET payload_json = '{\"tampered\":true}' WHERE seq = 1",
            [],
        )
        .expect("tamper seq 1");
    }
    assert_eq!(
        run_verify(&AuditVerifyOptions {
            db: Some(tampered_cli_db),
            json: true,
            ..AuditVerifyOptions::default()
        }),
        ExitCode::from(2)
    );
}
