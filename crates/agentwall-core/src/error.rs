use thiserror::Error;

/// Top-level error type returned by `agentwall-core` operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Non-finite IEEE 754 floating-point values (`NaN`, `+inf`, `-inf`) cannot be
    /// encoded in canonical JSON.
    #[error("non-finite floating-point value cannot be represented in canonical JSON")]
    NonFiniteFloat,

    /// JSON serialization or deserialization failure.
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),

    /// Hex decoding failure when parsing digest or MAC strings.
    #[error("invalid hex encoding: {0}")]
    InvalidHex(#[from] hex::FromHexError),

    /// Decoded digest byte slice did not match the expected fixed length.
    #[error("invalid digest length: expected {expected} bytes, got {actual}")]
    InvalidDigestLength { expected: usize, actual: usize },

    /// Supplied HMAC key was invalid (for example, empty).
    #[error("invalid HMAC key: {0}")]
    InvalidHmacKey(String),

    /// Hash-chain or checkpoint verification failure.
    #[error("hash chain verification failed: {0}")]
    Chain(#[from] ChainError),

    /// Interactive or headless approval handler failure.
    #[error("approval handler error: {0}")]
    Approval(String),

    /// Audit sink persistence or flush failure.
    #[error("audit sink error: {0}")]
    AuditSink(String),
}

/// Deterministic failure categories emitted during audit hash-chain and checkpoint verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ChainError {
    /// Record sequence numbers were not strictly contiguous starting at `1`.
    #[error(
        "sequence number must start at 1 and be strictly contiguous: expected {expected}, found {actual}"
    )]
    SequenceMismatch { expected: u64, actual: u64 },

    /// Record `prev_hash` did not match `GENESIS_HASH` (at `seq == 1`) or the predecessor's `entry_hash`.
    #[error("previous hash mismatch at seq {seq}: expected {expected}, found {actual}")]
    PrevHashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },

    /// Recomputed `SHA-256(canonical_payload)` did not match the stored `payload_hash`.
    #[error("payload hash mismatch at seq {seq}: expected {expected}, found {actual}")]
    PayloadHashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },

    /// Recomputed domain-separated `entry_hash` did not match the stored `entry_hash`.
    #[error("entry hash mismatch at seq {seq}: expected {expected}, found {actual}")]
    EntryHashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },

    /// External checkpoint references a sequence number beyond the chain tip (tail truncation).
    #[error(
        "checkpoint seq {checkpoint_seq} exceeds chain tip seq {chain_tip_seq} (possible tail truncation)"
    )]
    CheckpointAheadOfChain {
        checkpoint_seq: u64,
        chain_tip_seq: u64,
    },

    /// Record `entry_hash` at `checkpoint.seq` diverged from the checkpoint digest (chain rewrite).
    #[error("checkpoint hash mismatch at seq {seq}: expected {expected}, found {actual}")]
    CheckpointHashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },

    /// Checkpoint HMAC-SHA256 tag did not match the computed MAC.
    #[error("checkpoint HMAC signature mismatch at seq {seq}")]
    CheckpointHmacMismatch { seq: u64 },

    /// An HMAC verification key was provided, but the checkpoint omitted `hmac_sha256`.
    #[error("checkpoint missing HMAC signature when HMAC key was supplied at seq {seq}")]
    CheckpointHmacMissing { seq: u64 },
}

impl ChainError {
    /// Returns the sequence number associated with this verification failure.
    pub fn offending_seq(&self) -> u64 {
        match self {
            Self::SequenceMismatch { actual, .. } => *actual,
            Self::PrevHashMismatch { seq, .. }
            | Self::PayloadHashMismatch { seq, .. }
            | Self::EntryHashMismatch { seq, .. }
            | Self::CheckpointHashMismatch { seq, .. }
            | Self::CheckpointHmacMismatch { seq }
            | Self::CheckpointHmacMissing { seq } => *seq,
            Self::CheckpointAheadOfChain { checkpoint_seq, .. } => *checkpoint_seq,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_error_reports_offending_seq() {
        let err = ChainError::PayloadHashMismatch {
            seq: 7,
            expected: "aa".into(),
            actual: "bb".into(),
        };
        assert_eq!(err.offending_seq(), 7);
        assert!(err.to_string().contains("seq 7"));

        let trunc = ChainError::CheckpointAheadOfChain {
            checkpoint_seq: 12,
            chain_tip_seq: 9,
        };
        assert_eq!(trunc.offending_seq(), 12);
        assert!(trunc.to_string().contains("tail truncation"));
    }

    #[test]
    fn core_error_wraps_chain_error() {
        let core_err: CoreError = ChainError::SequenceMismatch {
            expected: 1,
            actual: 0,
        }
        .into();
        assert!(matches!(
            core_err,
            CoreError::Chain(ChainError::SequenceMismatch {
                expected: 1,
                actual: 0
            })
        ));
    }
}
