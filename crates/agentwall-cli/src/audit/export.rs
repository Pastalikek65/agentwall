//! Compliance JSON and zero-CDN, XSS-safe HTML export for the SQLite WAL audit store (`ADR-0003`).

use std::fmt::Write as _;
use std::path::Path;

use agentwall_core::{AuditSeverity, Decision};
use agentwall_mcp::format_utc_now;
use clap::ValueEnum;
use rusqlite::{Connection, TransactionBehavior, types::Value as SqlValue};
use serde::{Deserialize, Serialize};

use crate::audit::error::AuditStoreError;
use crate::audit::store::open_readonly_connection;
use crate::audit::verify::{VerifyReport, verify_with_connection};

/// Schema version for structured compliance JSON audit exports.
pub const AUDIT_EXPORT_SCHEMA_VERSION: u32 = 1;

/// Supported output formats for [`export_database`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// Pretty-printed structured compliance JSON (`verification` + `events`).
    #[default]
    Json,
    /// Self-contained, zero-external-CDN, strictly HTML-escaped compliance report.
    Html,
}

/// Optional filtering criteria applied when exporting events via [`export_database`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportFilter {
    /// Include only events matching this exact enforcement [`Decision`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
    /// Include only events matching this exact [`AuditSeverity`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<AuditSeverity>,
    /// Include only events whose `tool_or_cmd` contains this case-insensitive substring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_or_cmd: Option<String>,
    /// Include only events with `timestamp_utc >= since_utc` (RFC 3339 UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_utc: Option<String>,
    /// Include only events with `timestamp_utc <= until_utc` (RFC 3339 UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_utc: Option<String>,
    /// Maximum number of events to export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Single audit event record serialized into a compliance export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedAuditEvent {
    /// 1-based monotonic sequence number.
    pub seq: u64,
    /// UTC RFC 3339 timestamp.
    pub timestamp_utc: String,
    /// Event category identifier.
    pub event_type: String,
    /// Enforcement decision string (`allow`, `redact`, `ask`, `deny`).
    pub decision: String,
    /// Severity string (`info`, `low`, `medium`, `high`, `critical`).
    pub severity: String,
    /// Optional MCP server identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// Optional MCP tool name or shell command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_or_cmd: Option<String>,
    /// Optional winning policy rule identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Total redacted spans scrubbed prior to persistence.
    pub redacted_count: u64,
    /// Parsed JSON payload stored in `payload_json`.
    pub payload: serde_json::Value,
    /// Stored SHA-256 hex digest of canonical `payload_json`.
    pub payload_hash: String,
    /// Stored predecessor SHA-256 hex digest.
    pub prev_hash: String,
    /// Stored domain-separated SHA-256 chain link digest.
    pub entry_hash: String,
}

/// Top-level JSON document emitted by [`export_database`] when `format == ExportFormat::Json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportDocument {
    /// Compliance export schema version (`1`).
    pub schema_version: u32,
    /// UTC RFC 3339 generation timestamp.
    pub generated_at_utc: String,
    /// Cryptographic chain (and optional external checkpoint) verification summary.
    pub verification: VerifyReport,
    /// Filter criteria applied when querying `events`.
    pub filter: ExportFilter,
    /// Total number of events included in `events`.
    pub exported_count: usize,
    /// Ordered list of exported audit records.
    pub events: Vec<ExportedAuditEvent>,
}

/// Escapes `&`, `<`, `>`, `"`, and `'` for strict XSS-safe HTML text and attribute interpolation.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Exports filtered audit events and cryptographic verification metadata from `db_path` as
/// structured compliance JSON or a self-contained, strictly HTML-escaped report.
pub fn export_database(
    db_path: &Path,
    format: ExportFormat,
    filter: &ExportFilter,
    checkpoint_path: Option<&Path>,
    hmac_key: Option<&[u8]>,
) -> Result<String, AuditStoreError> {
    let (rendered, _) =
        export_database_with_report(db_path, format, filter, checkpoint_path, hmac_key)?;
    Ok(rendered)
}

/// Exports `db_path` and also returns the embedded [`VerifyReport`] so CLI callers can exit with
/// status `2` if tampering was detected while still delivering the forensic export.
pub(crate) fn export_database_with_report(
    db_path: &Path,
    format: ExportFormat,
    filter: &ExportFilter,
    checkpoint_path: Option<&Path>,
    hmac_key: Option<&[u8]>,
) -> Result<(String, VerifyReport), AuditStoreError> {
    if let Some(key) = hmac_key {
        if key.is_empty() {
            return Err(AuditStoreError::Config(
                "HMAC verification key must not be empty".to_owned(),
            ));
        }
    }

    let mut conn = open_readonly_connection(db_path)?;
    let verification = verify_with_connection(&mut conn, db_path, checkpoint_path, hmac_key)?;
    let events = query_filtered_events(&mut conn, filter)?;

    let doc = AuditExportDocument {
        schema_version: AUDIT_EXPORT_SCHEMA_VERSION,
        generated_at_utc: format_utc_now(),
        verification: verification.clone(),
        filter: filter.clone(),
        exported_count: events.len(),
        events,
    };

    let rendered = match format {
        ExportFormat::Json => {
            serde_json::to_string_pretty(&doc).map_err(|source| AuditStoreError::Json {
                context: "failed to serialize compliance JSON audit export".to_owned(),
                source,
            })?
        }
        ExportFormat::Html => render_html_report(&doc),
    };

    Ok((rendered, verification))
}

fn query_filtered_events(
    conn: &mut Connection,
    filter: &ExportFilter,
) -> Result<Vec<ExportedAuditEvent>, AuditStoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to begin read-only export transaction".to_owned(),
            source,
        })?;

    let mut sql = String::from(
        "SELECT seq, timestamp_utc, event_type, decision, severity,
                server_name, tool_or_cmd, rule_id, redacted_count,
                payload_json, payload_hash, prev_hash, entry_hash
         FROM audit_events",
    );
    let mut clauses: Vec<&'static str> = Vec::new();
    let mut bound: Vec<SqlValue> = Vec::new();

    if let Some(decision) = filter.decision {
        clauses.push("decision = ?");
        bound.push(SqlValue::Text(decision.as_str().to_owned()));
    }
    if let Some(severity) = filter.severity {
        clauses.push("severity = ?");
        bound.push(SqlValue::Text(severity.as_str().to_owned()));
    }
    if let Some(ref tool) = filter.tool_or_cmd {
        let trimmed = tool.trim();
        if !trimmed.is_empty() {
            clauses.push("INSTR(LOWER(COALESCE(tool_or_cmd, '')), LOWER(?)) > 0");
            bound.push(SqlValue::Text(trimmed.to_owned()));
        }
    }
    if let Some(ref since) = filter.since_utc {
        let trimmed = since.trim();
        if !trimmed.is_empty() {
            clauses.push("timestamp_utc >= ?");
            bound.push(SqlValue::Text(trimmed.to_owned()));
        }
    }
    if let Some(ref until) = filter.until_utc {
        let trimmed = until.trim();
        if !trimmed.is_empty() {
            clauses.push("timestamp_utc <= ?");
            bound.push(SqlValue::Text(trimmed.to_owned()));
        }
    }

    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY seq ASC");

    if let Some(limit) = filter.limit {
        sql.push_str(" LIMIT ?");
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        bound.push(SqlValue::Integer(limit_i64));
    }

    let mut stmt = tx.prepare(&sql).map_err(|source| AuditStoreError::Sqlite {
        context: "failed to prepare audit export query".to_owned(),
        source,
    })?;

    let rows = stmt
        .query_map(rusqlite::params_from_iter(bound.iter()), |row| {
            let seq_i64: i64 = row.get(0)?;
            let timestamp_utc: String = row.get(1)?;
            let event_type: String = row.get(2)?;
            let decision: String = row.get(3)?;
            let severity: String = row.get(4)?;
            let server_name: Option<String> = row.get(5)?;
            let tool_or_cmd: Option<String> = row.get(6)?;
            let rule_id: Option<String> = row.get(7)?;
            let redacted_count_i64: i64 = row.get(8)?;
            let payload_json: String = row.get(9)?;
            let payload_hash: String = row.get(10)?;
            let prev_hash: String = row.get(11)?;
            let entry_hash: String = row.get(12)?;

            let payload = serde_json::from_str::<serde_json::Value>(&payload_json)
                .unwrap_or(serde_json::Value::String(payload_json));

            Ok(ExportedAuditEvent {
                seq: u64::try_from(seq_i64).unwrap_or(0),
                timestamp_utc,
                event_type,
                decision,
                severity,
                server_name,
                tool_or_cmd,
                rule_id,
                redacted_count: u64::try_from(redacted_count_i64).unwrap_or(0),
                payload,
                payload_hash,
                prev_hash,
                entry_hash,
            })
        })
        .map_err(|source| AuditStoreError::Sqlite {
            context: "failed to execute audit export query".to_owned(),
            source,
        })?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|source| AuditStoreError::Sqlite {
            context: "failed to read exported audit row".to_owned(),
            source,
        })?);
    }

    Ok(out)
}

fn render_html_report(doc: &AuditExportDocument) -> String {
    let v = &doc.verification;
    let status_class = if v.valid {
        "status-valid"
    } else {
        "status-invalid"
    };
    let status_label = if v.valid {
        "VERIFIED (HASH CHAIN INTACT)"
    } else {
        "VERIFICATION FAILED (TAMPER DETECTED)"
    };
    let checkpoint_label = if v.checkpoint_verified {
        "Anchored & Verified"
    } else if v.unanchored_tail_advisory {
        "Unanchored (Advisory)"
    } else {
        "Failed"
    };

    let db_display = escape_html(&v.db_path.display().to_string());
    let generated_at = escape_html(&doc.generated_at_utc);
    let tip_hash = v
        .tip_entry_hash
        .as_deref()
        .map_or_else(|| "none (empty)".to_owned(), escape_html);

    let mut html = String::with_capacity(4096 + doc.events.len().saturating_mul(512));
    html.push_str(
        "<!DOCTYPE html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>agentwall Audit Compliance Report</title>\n\
<style>\n\
  :root { color-scheme: light dark; --bg: #f8fafc; --fg: #0f172a; --card: #ffffff; --border: #cbd5e1; --muted: #475569; }\n\
  @media (prefers-color-scheme: dark) {\n\
    :root { --bg: #0f172a; --fg: #e2e8f0; --card: #1e293b; --border: #334155; --muted: #94a3b8; }\n\
  }\n\
  * { box-sizing: border-box; }\n\
  body { margin: 0; padding: 24px; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.5; }\n\
  h1, h2 { margin-top: 0; }\n\
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px 20px; margin-bottom: 20px; }\n\
  .banner { padding: 12px 16px; border-radius: 6px; font-weight: 700; margin-bottom: 16px; }\n\
  .status-valid { background: #dcfce7; color: #14532d; border: 1px solid #86efac; }\n\
  .status-invalid { background: #fee2e2; color: #7f1d1d; border: 1px solid #fca5a5; }\n\
  .advisory { background: #fef9c3; color: #713f12; border: 1px solid #fde047; padding: 10px 14px; border-radius: 6px; margin-top: 12px; font-size: 0.92rem; }\n\
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }\n\
  .kv-label { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }\n\
  .kv-value { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9rem; word-break: break-all; }\n\
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }\n\
  th, td { border-bottom: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }\n\
  th { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }\n\
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; word-break: break-all; }\n\
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.76rem; font-weight: 700; text-transform: uppercase; }\n\
  .dec-allow { background: #dcfce7; color: #166534; }\n\
  .dec-redact { background: #e0f2fe; color: #075985; }\n\
  .dec-ask { background: #fef3c7; color: #92400e; }\n\
  .dec-deny { background: #fee2e2; color: #991b1b; }\n\
  .dec-unknown { background: #e2e8f0; color: #334155; }\n\
  .sev-info { background: #e2e8f0; color: #334155; }\n\
  .sev-low { background: #dcfce7; color: #166534; }\n\
  .sev-medium { background: #fef3c7; color: #92400e; }\n\
  .sev-high { background: #ffedd5; color: #9a3412; }\n\
  .sev-critical { background: #fee2e2; color: #991b1b; }\n\
  .sev-unknown { background: #e2e8f0; color: #334155; }\n\
  details summary { cursor: pointer; color: var(--muted); }\n\
  pre { white-space: pre-wrap; word-break: break-word; background: rgba(148, 163, 184, 0.12); padding: 8px; border-radius: 4px; margin: 6px 0 0; font-size: 0.8rem; }\n\
</style>\n\
</head>\n\
<body>\n",
    );

    let _ = writeln!(html, "<h1>agentwall Audit Compliance Report</h1>");
    let _ = writeln!(html, "<div class=\"card\">");
    let _ = writeln!(
        html,
        "  <div class=\"banner {status_class}\">{status_label}</div>"
    );
    let _ = writeln!(html, "  <div class=\"grid\">");
    let _ = writeln!(
        html,
        "    <div><div class=\"kv-label\">Database</div><div class=\"kv-value\">{db_display}</div></div>"
    );
    let _ = writeln!(
        html,
        "    <div><div class=\"kv-label\">Generated (UTC)</div><div class=\"kv-value\">{generated_at}</div></div>"
    );
    let _ = writeln!(
        html,
        "    <div><div class=\"kv-label\">Total / Exported</div><div class=\"kv-value\">{} / {}</div></div>",
        v.total_records, doc.exported_count
    );
    let _ = writeln!(
        html,
        "    <div><div class=\"kv-label\">Chain Tip Seq</div><div class=\"kv-value\">{}</div></div>",
        v.tip_seq
    );
    let _ = writeln!(
        html,
        "    <div><div class=\"kv-label\">Checkpoint Status</div><div class=\"kv-value\">{checkpoint_label}</div></div>"
    );
    let _ = writeln!(
        html,
        "    <div><div class=\"kv-label\">Tip Entry Hash</div><div class=\"kv-value\">{tip_hash}</div></div>"
    );
    let _ = writeln!(html, "  </div>");

    if let Some(ref reason) = v.failure_reason {
        let escaped_reason = escape_html(reason);
        let seq_note = v
            .failure_seq
            .map_or_else(String::new, |seq| format!(" (seq {seq})"));
        let _ = writeln!(
            html,
            "  <div class=\"banner status-invalid\" style=\"margin-top:12px;margin-bottom:0;\">Failure{seq_note}: {escaped_reason}</div>"
        );
    }

    if let Some(ref advisory) = v.advisory_message {
        let escaped_adv = escape_html(advisory);
        let _ = writeln!(html, "  <div class=\"advisory\">{escaped_adv}</div>");
    }
    let _ = writeln!(html, "</div>");

    let _ = writeln!(html, "<div class=\"card\">");
    let _ = writeln!(html, "  <h2>Audit Events ({})</h2>", doc.events.len());
    let _ = writeln!(
        html,
        "  <table>\n\
         <thead>\n\
           <tr>\n\
             <th>Seq</th>\n\
             <th>Timestamp (UTC)</th>\n\
             <th>Decision</th>\n\
             <th>Severity</th>\n\
             <th>Event Type</th>\n\
             <th>Server / Tool or Cmd</th>\n\
             <th>Rule ID</th>\n\
             <th>Redactions</th>\n\
             <th>Details &amp; Hash</th>\n\
           </tr>\n\
         </thead>\n\
         <tbody>"
    );

    for event in &doc.events {
        let dec_class = decision_css_class(&event.decision);
        let sev_class = severity_css_class(&event.severity);
        let ts = escape_html(&event.timestamp_utc);
        let dec = escape_html(&event.decision);
        let sev = escape_html(&event.severity);
        let etype = escape_html(&event.event_type);
        let target_text = match (&event.server_name, &event.tool_or_cmd) {
            (Some(s), Some(t)) => format!("{s}: {t}"),
            (Some(s), None) => s.clone(),
            (None, Some(t)) => t.clone(),
            (None, None) => "-".to_owned(),
        };
        let target_escaped = escape_html(&target_text);
        let rule_escaped = event
            .rule_id
            .as_deref()
            .map_or_else(|| "-".to_owned(), escape_html);
        let payload_str =
            serde_json::to_string_pretty(&event.payload).unwrap_or_else(|_| "{}".to_owned());
        let payload_escaped = escape_html(&payload_str);
        let entry_hash_escaped = escape_html(&event.entry_hash);
        let payload_hash_escaped = escape_html(&event.payload_hash);
        let prev_hash_escaped = escape_html(&event.prev_hash);

        let _ = writeln!(
            html,
            "      <tr>\n\
               <td class=\"mono\">{}</td>\n\
               <td class=\"mono\">{ts}</td>\n\
               <td><span class=\"badge {dec_class}\">{dec}</span></td>\n\
               <td><span class=\"badge {sev_class}\">{sev}</span></td>\n\
               <td class=\"mono\">{etype}</td>\n\
               <td class=\"mono\">{target_escaped}</td>\n\
               <td class=\"mono\">{rule_escaped}</td>\n\
               <td class=\"mono\">{}</td>\n\
               <td>\n\
                 <details>\n\
                   <summary class=\"mono\">{entry_hash_escaped}</summary>\n\
                   <div class=\"mono\">prev_hash: {prev_hash_escaped}</div>\n\
                   <div class=\"mono\">payload_hash: {payload_hash_escaped}</div>\n\
                   <pre>{payload_escaped}</pre>\n\
                 </details>\n\
               </td>\n\
             </tr>",
            event.seq, event.redacted_count
        );
    }

    html.push_str(
        "    </tbody>\n\
  </table>\n\
</div>\n\
</body>\n\
</html>\n",
    );

    html
}

fn decision_css_class(raw: &str) -> &'static str {
    match raw {
        "allow" => "dec-allow",
        "redact" => "dec-redact",
        "ask" => "dec-ask",
        "deny" => "dec-deny",
        _ => "dec-unknown",
    }
}

fn severity_css_class(raw: &str) -> &'static str {
    match raw {
        "info" => "sev-info",
        "low" => "sev-low",
        "medium" => "sev-medium",
        "high" => "sev-high",
        "critical" => "sev-critical",
        _ => "sev-unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_html_neutralizes_all_five_html_metacharacters() {
        let payload = r#"<script>alert("xss" & 'evil')</script>"#;
        let escaped = escape_html(payload);
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;xss&quot; &amp; &#x27;evil&#x27;)&lt;/script&gt;"
        );
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
    }
}
