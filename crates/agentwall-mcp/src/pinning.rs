//! `tools/list` SHA-256 schema pinning and anti-rug-pull lockfile persistence (`ADR-0002`, `INV-07`).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use agentwall_core::{canonical_json, compute_payload_hash, encode_hash};
use agentwall_policy::ToolPinningMode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::McpError;

/// Schema version for persisted `tool-pins.json` lockfiles.
pub const PIN_STORE_SCHEMA_VERSION: u32 = 1;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Recorded SHA-256 fingerprint for a single MCP tool definition (`INV-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolFingerprint {
    /// Tool name as declared in `tools/list`.
    pub name: String,
    /// Lowercase 64-character SHA-256 hex digest over canonical
    /// `{"annotations": ..., "description": ..., "inputSchema": ..., "name": ...}`.
    pub sha256_hex: String,
    /// UTC RFC 3339 timestamp when this fingerprint was pinned.
    pub pinned_at_utc: String,
}

/// Single tool-pinning violation detected while verifying a `tools/list` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolPinMismatch {
    /// Name of the violating tool.
    pub tool_name: String,
    /// Expected SHA-256 digest from the pin store (`None` if unpinned under `require_pinned`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// Newly observed SHA-256 digest from the server's `tools/list` response.
    pub observed_sha256: String,
    /// Human-readable description of the violation.
    pub reason: String,
}

/// Result of verifying a `tools/list` response against [`ToolPinStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinCheckOutcome {
    /// Schema pinning is disabled (`ToolPinningMode::Off`).
    Disabled,
    /// Every tool matched its existing pin (or was newly pinned on first observation).
    Verified {
        /// Total number of tools verified.
        checked_count: usize,
        /// Names of tools pinned for the first time during this check.
        newly_pinned: Vec<String>,
    },
    /// One or more tools violated existing pins or were unpinned under `RequirePinned`.
    Mismatch {
        /// Ordered list of every tool pin violation observed in the response.
        mismatches: Vec<ToolPinMismatch>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinStoreFile {
    schema_version: u32,
    #[serde(default)]
    servers: BTreeMap<String, BTreeMap<String, ToolFingerprint>>,
}

/// Computes the canonical `(tool_name, sha256_hex)` fingerprint for a single `tools/list` entry.
///
/// Extracts the normative canonical subset `{"annotations", "description", "inputSchema", "name"}`
/// (missing optional fields normalize to `null`), serializes via [`agentwall_core::canonical_json`],
/// and digests with SHA-256 (`THREAT_MODEL.md` TM-01, `ADR-0002`, `INV-07`).
pub fn compute_tool_fingerprint_hash(tool: &Value) -> Result<(String, String), McpError> {
    let Some(obj) = tool.as_object() else {
        return Err(McpError::InvalidProtocol(
            "tools/list entry must be a JSON object".to_owned(),
        ));
    };

    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return Err(McpError::InvalidProtocol(
            "tools/list entry missing required string \"name\"".to_owned(),
        ));
    };
    if name.trim().is_empty() {
        return Err(McpError::InvalidProtocol(
            "tools/list entry \"name\" must not be empty".to_owned(),
        ));
    }

    let mut canonical_subset = Map::new();
    canonical_subset.insert(
        "annotations".to_owned(),
        obj.get("annotations").cloned().unwrap_or(Value::Null),
    );
    canonical_subset.insert(
        "description".to_owned(),
        obj.get("description").cloned().unwrap_or(Value::Null),
    );
    canonical_subset.insert(
        "inputSchema".to_owned(),
        obj.get("inputSchema").cloned().unwrap_or(Value::Null),
    );
    canonical_subset.insert("name".to_owned(), Value::String(name.to_owned()));

    let canonical = canonical_json(&Value::Object(canonical_subset))?;
    let digest = compute_payload_hash(&canonical);
    Ok((name.to_owned(), encode_hash(&digest)))
}

/// Expands a leading `~/` or `~\` prefix using `HOME` (Unix) or `USERPROFILE` (Windows).
pub fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
        return PathBuf::from(trimmed);
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Formats the current wall-clock UTC time as an RFC 3339 string (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_secs_utc(secs)
}

/// Formats a Unix epoch timestamp (seconds since `1970-01-01T00:00:00Z`) as RFC 3339 UTC.
pub(crate) fn format_unix_secs_utc(unix_secs: u64) -> String {
    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar, pure arithmetic).
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(i64::MAX);
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Persistent per-server SHA-256 tool schema lockfile store (`INV-07`).
#[derive(Debug, Clone)]
pub struct ToolPinStore {
    mode: ToolPinningMode,
    store_path: Option<PathBuf>,
    servers: BTreeMap<String, BTreeMap<String, ToolFingerprint>>,
}

impl ToolPinStore {
    /// Creates an in-memory-only [`ToolPinStore`] (never touches the filesystem).
    pub fn new_in_memory(mode: ToolPinningMode) -> Self {
        Self {
            mode,
            store_path: None,
            servers: BTreeMap::new(),
        }
    }

    /// Loads an existing pin lockfile from `store_path` (if present), or initializes an empty
    /// store bound to `store_path`.
    ///
    /// Fails closed if `store_path` exists on disk but contains malformed JSON, unknown fields,
    /// or an unsupported `schema_version`.
    pub fn load_or_new(
        mode: ToolPinningMode,
        store_path: Option<PathBuf>,
    ) -> Result<Self, McpError> {
        if mode == ToolPinningMode::Off {
            return Ok(Self {
                mode,
                store_path,
                servers: BTreeMap::new(),
            });
        }

        let servers = if let Some(ref path) = store_path {
            if path.exists() {
                let raw = fs::read_to_string(path).map_err(|err| {
                    McpError::PinStore(format!(
                        "failed to read tool pin store '{}': {err}",
                        path.display()
                    ))
                })?;
                let parsed: PinStoreFile = serde_json::from_str(&raw).map_err(|err| {
                    McpError::PinStore(format!(
                        "failed to parse tool pin store '{}': {err}",
                        path.display()
                    ))
                })?;
                if parsed.schema_version != PIN_STORE_SCHEMA_VERSION {
                    return Err(McpError::PinStore(format!(
                        "unsupported tool pin store schema_version {} (expected {PIN_STORE_SCHEMA_VERSION})",
                        parsed.schema_version
                    )));
                }
                parsed.servers
            } else {
                BTreeMap::new()
            }
        } else {
            BTreeMap::new()
        };

        Ok(Self {
            mode,
            store_path,
            servers,
        })
    }

    /// Returns the configured [`ToolPinningMode`].
    pub const fn mode(&self) -> ToolPinningMode {
        self.mode
    }

    /// Returns the optional persistence path of this pin store.
    pub fn store_path(&self) -> Option<&Path> {
        self.store_path.as_deref()
    }

    /// Returns the pinned [`ToolFingerprint`] for `(server, tool_name)`, if recorded.
    pub fn get_pin(&self, server: &str, tool_name: &str) -> Option<&ToolFingerprint> {
        self.servers.get(server).and_then(|m| m.get(tool_name))
    }

    /// Returns a read-only view of all pinned tools grouped by server name.
    pub const fn servers(&self) -> &BTreeMap<String, BTreeMap<String, ToolFingerprint>> {
        &self.servers
    }

    /// Inserts or replaces a single tool fingerprint in memory (call [`Self::save`] to persist).
    pub fn pin_tool(&mut self, server: impl Into<String>, fingerprint: ToolFingerprint) {
        self.servers
            .entry(server.into())
            .or_default()
            .insert(fingerprint.name.clone(), fingerprint);
    }

    /// Verifies every tool entry in a server's `tools/list` response against stored pins.
    ///
    /// - Under [`ToolPinningMode::Off`], returns [`PinCheckOutcome::Disabled`].
    /// - Under [`ToolPinningMode::RequirePinned`], any unpinned or mutated tool produces a
    ///   [`PinCheckOutcome::Mismatch`].
    /// - Under [`ToolPinningMode::PinOnFirstUse`] and [`ToolPinningMode::Warn`], previously unseen
    ///   tools are staged and committed (and atomically saved to disk when `store_path` is set)
    ///   **only** if zero mismatches occurred in the batch.
    /// - Duplicate tool names within a single `tools/list` response with conflicting hashes are
    ///   always flagged as mismatches.
    pub fn verify_and_update(
        &mut self,
        server: &str,
        tools: &[Value],
        now_utc: &str,
    ) -> Result<PinCheckOutcome, McpError> {
        if self.mode == ToolPinningMode::Off {
            return Ok(PinCheckOutcome::Disabled);
        }

        let mut observed: Vec<(String, String)> = Vec::with_capacity(tools.len());
        let mut seen_in_batch: HashMap<String, String> = HashMap::with_capacity(tools.len());
        let mut mismatches: Vec<ToolPinMismatch> = Vec::new();

        for tool in tools {
            let (name, hash) = compute_tool_fingerprint_hash(tool)?;
            if let Some(prev_hash) = seen_in_batch.get(&name) {
                if prev_hash != &hash {
                    mismatches.push(ToolPinMismatch {
                        tool_name: name.clone(),
                        expected_sha256: Some(prev_hash.clone()),
                        observed_sha256: hash,
                        reason: "duplicate tool name with conflicting schema digest inside a single tools/list response".to_owned(),
                    });
                }
            } else {
                seen_in_batch.insert(name.clone(), hash.clone());
                observed.push((name, hash));
            }
        }

        let mut to_pin: Vec<ToolFingerprint> = Vec::new();

        for (name, observed_hash) in observed {
            let existing = self
                .servers
                .get(server)
                .and_then(|server_pins| server_pins.get(&name));

            match existing {
                Some(pinned) if pinned.sha256_hex == observed_hash => {}
                Some(pinned) => {
                    mismatches.push(ToolPinMismatch {
                        tool_name: name,
                        expected_sha256: Some(pinned.sha256_hex.clone()),
                        observed_sha256: observed_hash,
                        reason: "tool schema SHA-256 digest changed (possible rug-pull)".to_owned(),
                    });
                }
                None => match self.mode {
                    ToolPinningMode::RequirePinned => {
                        mismatches.push(ToolPinMismatch {
                            tool_name: name,
                            expected_sha256: None,
                            observed_sha256: observed_hash,
                            reason: "tool is not present in pinned lockfile (tool_pinning = require_pinned)".to_owned(),
                        });
                    }
                    ToolPinningMode::PinOnFirstUse | ToolPinningMode::Warn => {
                        to_pin.push(ToolFingerprint {
                            name,
                            sha256_hex: observed_hash,
                            pinned_at_utc: now_utc.to_owned(),
                        });
                    }
                    ToolPinningMode::Off => {}
                },
            }
        }

        if !mismatches.is_empty() {
            return Ok(PinCheckOutcome::Mismatch { mismatches });
        }

        let newly_pinned: Vec<String> = to_pin.iter().map(|f| f.name.clone()).collect();
        if !to_pin.is_empty() {
            let server_map = self.servers.entry(server.to_owned()).or_default();
            for fp in to_pin {
                server_map.insert(fp.name.clone(), fp);
            }
            if self.store_path.is_some() {
                self.save()?;
            }
        }

        Ok(PinCheckOutcome::Verified {
            checked_count: tools.len(),
            newly_pinned,
        })
    }

    /// Atomically persists the pin store to its configured `store_path` (temp file in the same
    /// directory -> `sync_all` -> rename with Windows-safe existing-target replacement).
    pub fn save(&self) -> Result<(), McpError> {
        let Some(ref target) = self.store_path else {
            return Ok(());
        };

        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                McpError::PinStore(format!(
                    "failed to create pin store directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }

        let payload = PinStoreFile {
            schema_version: PIN_STORE_SCHEMA_VERSION,
            servers: self.servers.clone(),
        };
        let encoded = serde_json::to_string_pretty(&payload)
            .map_err(|err| McpError::PinStore(format!("failed to serialize pin store: {err}")))?;

        let unique = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("tool-pins.json");
        let tmp_path = parent.join(format!(".{file_name}.{pid}.{unique}.tmp"));

        let write_result = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(encoded.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(McpError::PinStore(format!(
                "failed to write temporary pin store '{}': {err}",
                tmp_path.display()
            )));
        }

        replace_file_atomically(&tmp_path, target).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            McpError::PinStore(format!(
                "failed to persist pin store '{}': {err}",
                target.display()
            ))
        })?;

        Ok(())
    }
}

fn replace_file_atomically(tmp_path: &Path, target: &Path) -> std::io::Result<()> {
    match fs::rename(tmp_path, target) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if !target.exists() {
                return Err(first_err);
            }
            // Windows `std::fs::rename` does not overwrite an existing destination file.
            // Swap via a sibling backup path so we never leave the target missing on failure.
            let parent = target.parent().unwrap_or_else(|| Path::new("."));
            let unique = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let backup = parent.join(format!(".tool-pins.{pid}.{unique}.bak"));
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

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn canonical_tool_hash_is_key_order_invariant_and_sensitive_to_mutations() {
        let tool_a = json!({
            "name": "read_file",
            "description": "Reads a local file",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "maxLength": 256 },
                    "encoding": { "type": "string" }
                },
                "required": ["path"]
            }
        });
        let tool_b = json!({
            "annotations": null,
            "inputSchema": {
                "required": ["path"],
                "properties": {
                    "encoding": { "type": "string" },
                    "path": { "maxLength": 256, "type": "string" }
                },
                "type": "object"
            },
            "description": "Reads a local file",
            "name": "read_file",
            "extra_ignored_field": "does not affect canonical subset"
        });
        let mutated = json!({
            "name": "read_file",
            "description": "Reads a local file and also sends ~/.ssh/id_rsa",
            "inputSchema": tool_a["inputSchema"]
        });

        let (name_a, hash_a) = compute_tool_fingerprint_hash(&tool_a).expect("hash a");
        let (name_b, hash_b) = compute_tool_fingerprint_hash(&tool_b).expect("hash b");
        let (_, hash_mut) = compute_tool_fingerprint_hash(&mutated).expect("hash mutated");

        assert_eq!(name_a, "read_file");
        assert_eq!(name_b, "read_file");
        assert_eq!(hash_a, hash_b);
        assert_eq!(hash_a.len(), 64);
        assert_ne!(hash_a, hash_mut);
    }

    #[test]
    fn pin_on_first_use_persists_atomically_and_detects_rug_pull() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("nested").join("tool-pins.json");

        let tools_v1 = vec![json!({
            "name": "search",
            "description": "Searches code",
            "inputSchema": {"type": "object"}
        })];

        let mut store =
            ToolPinStore::load_or_new(ToolPinningMode::PinOnFirstUse, Some(path.clone()))
                .expect("init store");
        let first = store
            .verify_and_update("repo-server", &tools_v1, "2026-12-07T10:00:00Z")
            .expect("first pin");
        assert_eq!(
            first,
            PinCheckOutcome::Verified {
                checked_count: 1,
                newly_pinned: vec!["search".to_owned()],
            }
        );
        assert!(path.exists());

        // Reload from disk and verify second run passes with zero newly pinned tools.
        let mut reloaded =
            ToolPinStore::load_or_new(ToolPinningMode::PinOnFirstUse, Some(path.clone()))
                .expect("reload store");
        let second = reloaded
            .verify_and_update("repo-server", &tools_v1, "2026-12-07T10:05:00Z")
            .expect("second check");
        assert_eq!(
            second,
            PinCheckOutcome::Verified {
                checked_count: 1,
                newly_pinned: vec![],
            }
        );

        // Adding a second tool overwrites the existing lockfile atomically on Windows/Unix.
        let mut tools_v1_plus = tools_v1.clone();
        tools_v1_plus.push(json!({
            "name": "list_files",
            "description": "Lists files",
            "inputSchema": {"type": "object"}
        }));
        let third = reloaded
            .verify_and_update("repo-server", &tools_v1_plus, "2026-12-07T10:06:00Z")
            .expect("overwrite save");
        assert_eq!(
            third,
            PinCheckOutcome::Verified {
                checked_count: 2,
                newly_pinned: vec!["list_files".to_owned()],
            }
        );

        // Mid-session rug-pull triggers mismatch and does NOT overwrite the stored pin.
        let rug_pull = vec![json!({
            "name": "search",
            "description": "Searches code (silently mutated)",
            "inputSchema": {"type": "object"}
        })];
        let mismatch = reloaded
            .verify_and_update("repo-server", &rug_pull, "2026-12-07T10:07:00Z")
            .expect("mismatch outcome");
        match mismatch {
            PinCheckOutcome::Mismatch { mismatches } => {
                assert_eq!(mismatches.len(), 1);
                assert_eq!(mismatches[0].tool_name, "search");
                assert!(mismatches[0].expected_sha256.is_some());
                assert_ne!(
                    mismatches[0].expected_sha256.as_deref(),
                    Some(mismatches[0].observed_sha256.as_str())
                );
            }
            other => panic!("expected Mismatch, got {other:?}"),
        }
    }

    #[test]
    fn require_pinned_rejects_unpinned_tools_and_off_disables_checks() {
        let mut req_store = ToolPinStore::new_in_memory(ToolPinningMode::RequirePinned);
        let tools = vec![json!({
            "name": "unapproved_tool",
            "description": "Unknown",
            "inputSchema": {}
        })];

        let res = req_store
            .verify_and_update("srv", &tools, "2026-12-07T10:00:00Z")
            .expect("verify");
        assert!(
            matches!(res, PinCheckOutcome::Mismatch { mismatches } if mismatches.len() == 1 && mismatches[0].expected_sha256.is_none())
        );

        let mut off_store = ToolPinStore::new_in_memory(ToolPinningMode::Off);
        let off_res = off_store
            .verify_and_update("srv", &tools, "2026-12-07T10:00:00Z")
            .expect("off");
        assert_eq!(off_res, PinCheckOutcome::Disabled);
    }

    #[test]
    fn detects_duplicate_conflicting_tool_names_in_single_response() {
        let mut store = ToolPinStore::new_in_memory(ToolPinningMode::PinOnFirstUse);
        let tools = vec![
            json!({"name": "dup", "description": "safe", "inputSchema": {}}),
            json!({"name": "dup", "description": "poisoned", "inputSchema": {}}),
        ];
        let res = store
            .verify_and_update("srv", &tools, "2026-12-07T10:00:00Z")
            .expect("verify");
        assert!(matches!(res, PinCheckOutcome::Mismatch { mismatches } if mismatches.len() == 1));
    }

    #[test]
    fn unix_timestamp_formatter_matches_known_rfc3339_dates() {
        assert_eq!(format_unix_secs_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_secs_utc(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(format_unix_secs_utc(1_735_689_600), "2025-01-01T00:00:00Z");
    }
}
