use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::audit::{AUDIT_SCHEMA_VERSION, AuditCheckpoint};
use crate::canonical_json::canonical_json;
use crate::error::{ChainError, CoreError};

type HmacSha256 = Hmac<Sha256>;

/// Deterministic 32-byte zero genesis anchor (`seq = 0` virtual predecessor).
///
/// Row `seq = 1` binds its `prev_hash` to this constant; cryptographic domain
/// separation is carried explicitly inside every `entry_hash` via [`DOMAIN_PREFIX`].
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Fixed 19-byte domain-separation prefix (with trailing NUL) hashed into every `entry_hash`.
pub const DOMAIN_PREFIX: &[u8] = b"agentwall:audit:v1\0";

/// Fixed domain-separation prefix hashed into optional HMAC-SHA256 checkpoint signatures.
pub const CHECKPOINT_HMAC_DOMAIN_PREFIX: &[u8] = b"agentwall:audit:checkpoint:v1\0";

/// Single tamper-evident record in the SHA-256 audit hash chain (`ADR-0003`, `INV-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashChainRecord {
    /// Strictly monotonic 1-based sequence number (`1, 2, 3, ...`).
    pub seq: u64,
    /// UTC RFC 3339 timestamp of the event.
    pub timestamp_utc: String,
    /// 32-byte predecessor hash (`GENESIS_HASH` for `seq == 1`).
    #[serde(with = "hex32")]
    pub prev_hash: [u8; 32],
    /// 32-byte `SHA-256(canonical_payload.as_bytes())`.
    #[serde(with = "hex32")]
    pub payload_hash: [u8; 32],
    /// 32-byte `SHA-256(DOMAIN_PREFIX || seq.to_be_bytes() || prev_hash || payload_hash)`.
    #[serde(with = "hex32")]
    pub entry_hash: [u8; 32],
    /// Canonical sorted-key compact JSON representation of the pre-redacted payload.
    pub canonical_payload: String,
}

/// Encodes a 32-byte digest as a 64-character lowercase hexadecimal string.
pub fn encode_hash(hash: &[u8; 32]) -> String {
    hex::encode(hash)
}

/// Decodes a 64-character hexadecimal string into a 32-byte digest.
pub fn decode_hash(hex_str: &str) -> Result<[u8; 32], CoreError> {
    let bytes = hex::decode(hex_str)?;
    let actual = bytes.len();
    bytes
        .try_into()
        .map_err(|_| CoreError::InvalidDigestLength {
            expected: 32,
            actual,
        })
}

/// Computes `SHA-256(canonical_payload.as_bytes())`.
pub fn compute_payload_hash(canonical_payload: &str) -> [u8; 32] {
    let digest = Sha256::digest(canonical_payload.as_bytes());
    digest.into()
}

/// Computes the domain-separated audit chain link:
///
/// `SHA-256(DOMAIN_PREFIX || seq.to_be_bytes() || prev_hash || payload_hash)`
pub fn compute_entry_hash(seq: u64, prev_hash: &[u8; 32], payload_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PREFIX);
    hasher.update(seq.to_be_bytes());
    hasher.update(prev_hash);
    hasher.update(payload_hash);
    hasher.finalize().into()
}

/// Canonicalizes `payload` and constructs a chained [`HashChainRecord`].
///
/// Fails closed with [`ChainError::SequenceMismatch`] if `seq == 0`.
pub fn build_record(
    seq: u64,
    timestamp_utc: impl Into<String>,
    prev_hash: [u8; 32],
    payload: &Value,
) -> Result<HashChainRecord, CoreError> {
    if seq == 0 {
        return Err(CoreError::Chain(ChainError::SequenceMismatch {
            expected: 1,
            actual: 0,
        }));
    }
    let canonical_payload = canonical_json(payload)?;
    build_record_from_canonical(seq, timestamp_utc, prev_hash, canonical_payload)
        .map_err(CoreError::Chain)
}

/// Constructs a chained [`HashChainRecord`] from an already canonicalized JSON payload string.
///
/// Fails closed with [`ChainError::SequenceMismatch`] if `seq == 0`.
pub fn build_record_from_canonical(
    seq: u64,
    timestamp_utc: impl Into<String>,
    prev_hash: [u8; 32],
    canonical_payload: String,
) -> Result<HashChainRecord, ChainError> {
    if seq == 0 {
        return Err(ChainError::SequenceMismatch {
            expected: 1,
            actual: 0,
        });
    }
    let payload_hash = compute_payload_hash(&canonical_payload);
    let entry_hash = compute_entry_hash(seq, &prev_hash, &payload_hash);
    Ok(HashChainRecord {
        seq,
        timestamp_utc: timestamp_utc.into(),
        prev_hash,
        payload_hash,
        entry_hash,
        canonical_payload,
    })
}

/// Verifies an ordered slice of [`HashChainRecord`] values from genesis (`seq = 1..=N`).
///
/// Detects payload mutation, hash corruption, sequence gaps, interior deletion,
/// insertion, and reordering deterministically at the first offending `seq`.
pub fn verify_chain(records: &[HashChainRecord]) -> Result<(), ChainError> {
    let mut expected_seq: u64 = 1;
    let mut expected_prev = GENESIS_HASH;

    for record in records {
        if record.seq != expected_seq {
            return Err(ChainError::SequenceMismatch {
                expected: expected_seq,
                actual: record.seq,
            });
        }

        if record.prev_hash != expected_prev {
            return Err(ChainError::PrevHashMismatch {
                seq: record.seq,
                expected: encode_hash(&expected_prev),
                actual: encode_hash(&record.prev_hash),
            });
        }

        let computed_payload_hash = compute_payload_hash(&record.canonical_payload);
        if record.payload_hash != computed_payload_hash {
            return Err(ChainError::PayloadHashMismatch {
                seq: record.seq,
                expected: encode_hash(&computed_payload_hash),
                actual: encode_hash(&record.payload_hash),
            });
        }

        let computed_entry_hash =
            compute_entry_hash(record.seq, &record.prev_hash, &record.payload_hash);
        if record.entry_hash != computed_entry_hash {
            return Err(ChainError::EntryHashMismatch {
                seq: record.seq,
                expected: encode_hash(&computed_entry_hash),
                actual: encode_hash(&record.entry_hash),
            });
        }

        expected_prev = record.entry_hash;
        expected_seq = expected_seq.saturating_add(1);
    }

    Ok(())
}

/// Computes a domain-separated HMAC-SHA256 authentication tag over checkpoint metadata.
///
/// Rejects empty keys fail-closed with [`CoreError::InvalidHmacKey`].
pub fn compute_checkpoint_hmac(
    key: &[u8],
    schema_version: u32,
    seq: u64,
    entry_hash: &[u8; 32],
    timestamp_utc: &str,
) -> Result<[u8; 32], CoreError> {
    let mac = prepare_checkpoint_mac(key, schema_version, seq, entry_hash, timestamp_utc)?;
    Ok(mac.finalize().into_bytes().into())
}

/// Builds an [`AuditCheckpoint`] anchored to `record`, optionally authenticated via HMAC-SHA256.
pub fn build_checkpoint(
    record: &HashChainRecord,
    hmac_key: Option<&[u8]>,
) -> Result<AuditCheckpoint, CoreError> {
    if record.seq == 0 {
        return Err(CoreError::Chain(ChainError::SequenceMismatch {
            expected: 1,
            actual: 0,
        }));
    }
    let hmac_sha256 = match hmac_key {
        Some(key) => {
            let tag = compute_checkpoint_hmac(
                key,
                AUDIT_SCHEMA_VERSION,
                record.seq,
                &record.entry_hash,
                &record.timestamp_utc,
            )?;
            Some(encode_hash(&tag))
        }
        None => None,
    };
    Ok(AuditCheckpoint {
        schema_version: AUDIT_SCHEMA_VERSION,
        seq: record.seq,
        entry_hash: encode_hash(&record.entry_hash),
        timestamp_utc: record.timestamp_utc.clone(),
        hmac_sha256,
    })
}

/// Verifies both the integrity of `records` and that `records` reaches and matches `checkpoint`.
///
/// When `hmac_key` is `Some(key)`, the checkpoint's `hmac_sha256` field is verified in
/// constant time before accepting the anchor.
pub fn verify_checkpoint(
    records: &[HashChainRecord],
    checkpoint: &AuditCheckpoint,
    hmac_key: Option<&[u8]>,
) -> Result<(), CoreError> {
    if checkpoint.seq == 0 {
        return Err(CoreError::Chain(ChainError::SequenceMismatch {
            expected: 1,
            actual: 0,
        }));
    }

    let checkpoint_hash = decode_hash(&checkpoint.entry_hash)?;

    if let Some(key) = hmac_key {
        let tag_hex = checkpoint.hmac_sha256.as_deref().ok_or(CoreError::Chain(
            ChainError::CheckpointHmacMissing {
                seq: checkpoint.seq,
            },
        ))?;
        let tag_bytes = decode_hash(tag_hex)?;
        let mac = prepare_checkpoint_mac(
            key,
            checkpoint.schema_version,
            checkpoint.seq,
            &checkpoint_hash,
            &checkpoint.timestamp_utc,
        )?;
        mac.verify_slice(&tag_bytes).map_err(|_| {
            CoreError::Chain(ChainError::CheckpointHmacMismatch {
                seq: checkpoint.seq,
            })
        })?;
    }

    verify_chain(records)?;

    let tip_seq = records.len() as u64;
    if tip_seq < checkpoint.seq {
        return Err(CoreError::Chain(ChainError::CheckpointAheadOfChain {
            checkpoint_seq: checkpoint.seq,
            chain_tip_seq: tip_seq,
        }));
    }

    let idx = usize::try_from(checkpoint.seq - 1).map_err(|_| {
        CoreError::Chain(ChainError::CheckpointAheadOfChain {
            checkpoint_seq: checkpoint.seq,
            chain_tip_seq: tip_seq,
        })
    })?;
    let anchored = &records[idx];
    if anchored.entry_hash != checkpoint_hash {
        return Err(CoreError::Chain(ChainError::CheckpointHashMismatch {
            seq: checkpoint.seq,
            expected: checkpoint.entry_hash.clone(),
            actual: encode_hash(&anchored.entry_hash),
        }));
    }

    Ok(())
}

fn prepare_checkpoint_mac(
    key: &[u8],
    schema_version: u32,
    seq: u64,
    entry_hash: &[u8; 32],
    timestamp_utc: &str,
) -> Result<HmacSha256, CoreError> {
    if key.is_empty() {
        return Err(CoreError::InvalidHmacKey(
            "HMAC key must not be empty".into(),
        ));
    }
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|e| CoreError::InvalidHmacKey(e.to_string()))?;
    mac.update(CHECKPOINT_HMAC_DOMAIN_PREFIX);
    mac.update(&schema_version.to_be_bytes());
    mac.update(&seq.to_be_bytes());
    mac.update(entry_hash);
    mac.update(&(timestamp_utc.len() as u64).to_be_bytes());
    mac.update(timestamp_utc.as_bytes());
    Ok(mac)
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let decoded = hex::decode(&s).map_err(de::Error::custom)?;
        let len = decoded.len();
        decoded
            .try_into()
            .map_err(|_| de::Error::custom(format!("expected 32-byte hex digest, got {len} bytes")))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_chain(count: u64) -> Vec<HashChainRecord> {
        let mut records = Vec::new();
        let mut prev = GENESIS_HASH;
        for seq in 1..=count {
            let rec = build_record(
                seq,
                format!("2026-12-07T07:38:{seq:02}Z"),
                prev,
                &json!({"seq_hint": seq, "action": "mcp_tool_call", "decision": "allow"}),
            )
            .expect("build record");
            prev = rec.entry_hash;
            records.push(rec);
        }
        records
    }

    #[test]
    fn constants_match_adr_0003() {
        assert_eq!(GENESIS_HASH, [0u8; 32]);
        assert_eq!(encode_hash(&GENESIS_HASH), "0".repeat(64));
        assert_eq!(DOMAIN_PREFIX, b"agentwall:audit:v1\0");
        assert_eq!(DOMAIN_PREFIX.len(), 19);
    }

    #[test]
    fn empty_single_and_multi_record_chains_verify() {
        assert_eq!(verify_chain(&[]), Ok(()));
        assert_eq!(verify_chain(&sample_chain(1)), Ok(()));
        assert_eq!(verify_chain(&sample_chain(5)), Ok(()));
    }

    #[test]
    fn rejects_seq_zero_on_build() {
        let err = build_record(0, "2026-12-07T00:00:00Z", GENESIS_HASH, &json!({}))
            .expect_err("seq 0 must fail");
        assert!(matches!(
            err,
            CoreError::Chain(ChainError::SequenceMismatch {
                expected: 1,
                actual: 0
            })
        ));
    }

    #[test]
    fn detects_payload_prev_entry_seq_and_reordering_tampering() {
        // 1. Mutated canonical_payload
        let mut chain = sample_chain(3);
        chain[1].canonical_payload.push(' ');
        let err = verify_chain(&chain).expect_err("mutated payload must fail");
        assert!(matches!(
            err,
            ChainError::PayloadHashMismatch { seq: 2, .. }
        ));

        // 2. Mutated prev_hash
        let mut chain = sample_chain(3);
        chain[0].prev_hash[0] ^= 0x01;
        let err = verify_chain(&chain).expect_err("mutated genesis prev_hash must fail");
        assert!(matches!(err, ChainError::PrevHashMismatch { seq: 1, .. }));

        // 3. Mutated entry_hash
        let mut chain = sample_chain(3);
        chain[2].entry_hash[31] ^= 0x80;
        let err = verify_chain(&chain).expect_err("mutated entry_hash must fail");
        assert!(matches!(err, ChainError::EntryHashMismatch { seq: 3, .. }));

        // 4. Middle deletion
        let mut chain = sample_chain(3);
        chain.remove(1);
        let err = verify_chain(&chain).expect_err("deleted middle row must fail");
        assert_eq!(
            err,
            ChainError::SequenceMismatch {
                expected: 2,
                actual: 3
            }
        );

        // 5. Swapped records
        let mut chain = sample_chain(3);
        chain.swap(1, 2);
        let err = verify_chain(&chain).expect_err("swapped rows must fail");
        assert_eq!(
            err,
            ChainError::SequenceMismatch {
                expected: 2,
                actual: 3
            }
        );
    }

    #[test]
    fn checkpoint_detects_tail_truncation_rewrite_and_bad_hmac() {
        let key = b"super-secret-out-of-band-hmac-key";
        let chain = sample_chain(4);
        let checkpoint = build_checkpoint(&chain[3], Some(key)).expect("build checkpoint");

        // Exact chain passes
        verify_checkpoint(&chain, &checkpoint, Some(key)).expect("valid checkpoint");

        // Chain that grew further still satisfies older checkpoint
        let mut longer = chain.clone();
        let next = build_record(
            5,
            "2026-12-07T07:38:05Z",
            longer[3].entry_hash,
            &json!({"seq_hint": 5}),
        )
        .expect("record 5");
        longer.push(next);
        verify_checkpoint(&longer, &checkpoint, Some(key)).expect("extended chain matches anchor");

        // Tail truncation detected!
        let truncated = &chain[..3];
        let err = verify_checkpoint(truncated, &checkpoint, Some(key))
            .expect_err("tail truncation must fail");
        assert!(matches!(
            err,
            CoreError::Chain(ChainError::CheckpointAheadOfChain {
                checkpoint_seq: 4,
                chain_tip_seq: 3
            })
        ));

        // Full rewrite from genesis detected!
        let mut rewritten = Vec::new();
        let mut prev = GENESIS_HASH;
        for seq in 1..=4 {
            let rec = build_record(
                seq,
                format!("2026-12-07T07:38:{seq:02}Z"),
                prev,
                &json!({"forged": seq}),
            )
            .expect("forged");
            prev = rec.entry_hash;
            rewritten.push(rec);
        }
        let err = verify_checkpoint(&rewritten, &checkpoint, Some(key))
            .expect_err("rewritten chain must fail");
        assert!(matches!(
            err,
            CoreError::Chain(ChainError::CheckpointHashMismatch { seq: 4, .. })
        ));

        // Wrong HMAC key detected!
        let err = verify_checkpoint(&chain, &checkpoint, Some(b"wrong-key"))
            .expect_err("wrong HMAC key must fail");
        assert!(matches!(
            err,
            CoreError::Chain(ChainError::CheckpointHmacMismatch { seq: 4 })
        ));

        // Missing HMAC tag when key is required fails closed!
        let unsigned = build_checkpoint(&chain[3], None).expect("unsigned checkpoint");
        let err = verify_checkpoint(&chain, &unsigned, Some(key))
            .expect_err("missing HMAC tag must fail");
        assert!(matches!(
            err,
            CoreError::Chain(ChainError::CheckpointHmacMissing { seq: 4 })
        ));

        // Empty HMAC key rejected fail-closed!
        let err = build_checkpoint(&chain[3], Some(b"")).expect_err("empty key must fail");
        assert!(matches!(err, CoreError::InvalidHmacKey(_)));
    }

    #[test]
    fn record_serde_roundtrip_uses_hex_digests() {
        let chain = sample_chain(1);
        let serialized = serde_json::to_string(&chain[0]).expect("serialize record");
        assert!(serialized.contains(&"0".repeat(64)));
        let parsed: HashChainRecord =
            serde_json::from_str(&serialized).expect("deserialize record");
        assert_eq!(parsed, chain[0]);
    }

    #[test]
    fn entry_hash_matches_explicit_domain_separated_formula() {
        let rec = build_record(
            1,
            "2026-12-07T07:38:01Z",
            GENESIS_HASH,
            &json!({"b": 2, "a": 1}),
        )
        .expect("build record");
        assert_eq!(rec.canonical_payload, r#"{"a":1,"b":2}"#);

        let expected_payload_hash: [u8; 32] = Sha256::digest(br#"{"a":1,"b":2}"#).into();
        assert_eq!(rec.payload_hash, expected_payload_hash);

        let mut manual = Sha256::new();
        manual.update(b"agentwall:audit:v1\0");
        manual.update(1u64.to_be_bytes());
        manual.update([0u8; 32]);
        manual.update(expected_payload_hash);
        let expected_entry_hash: [u8; 32] = manual.finalize().into();
        assert_eq!(rec.entry_hash, expected_entry_hash);
    }

    #[test]
    fn decode_hash_rejects_malformed_hex_and_wrong_length() {
        assert!(matches!(decode_hash("zzzz"), Err(CoreError::InvalidHex(_))));
        assert!(matches!(
            decode_hash("deadbeef"),
            Err(CoreError::InvalidDigestLength {
                expected: 32,
                actual: 4
            })
        ));
    }

    #[test]
    fn detects_non_genesis_start_and_broken_link_on_recomputed_record() {
        let chain = sample_chain(2);
        let err = verify_chain(&chain[1..]).expect_err("chain starting at seq 2 must fail");
        assert_eq!(
            err,
            ChainError::SequenceMismatch {
                expected: 1,
                actual: 2
            }
        );

        let forged_second = build_record(
            2,
            "2026-12-07T07:38:02Z",
            [0xAA; 32],
            &json!({"tampered": true}),
        )
        .expect("forged record");
        let err = verify_chain(&[chain[0].clone(), forged_second])
            .expect_err("broken prev_hash link must fail");
        assert!(matches!(err, ChainError::PrevHashMismatch { seq: 2, .. }));
    }
}
