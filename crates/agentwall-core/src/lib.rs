#![forbid(unsafe_code)]

//! Core domain types, canonical JSON serializer, SHA-256 hash-chain primitives,
//! lexical normalizers, and decoupled async trait contracts for `agentwall`.

pub mod action;
pub mod audit;
pub mod canonical_json;
pub mod decision;
pub mod error;
pub mod hash_chain;
pub mod normalize;
pub mod traits;

pub use action::{Action, Direction, RequestContext, Target};
pub use audit::{
    AUDIT_SCHEMA_VERSION, AuditCheckpoint, AuditEvent, AuditEventPayload, AuditSeverity,
    CapabilitySet, EnforcementLevel,
};
pub use canonical_json::{canonical_json, canonical_json_bytes};
pub use decision::{Decision, PolicyEvaluation, RuleMatch};
pub use error::{ChainError, CoreError};
pub use hash_chain::{
    CHECKPOINT_HMAC_DOMAIN_PREFIX, DOMAIN_PREFIX, GENESIS_HASH, HashChainRecord, build_checkpoint,
    build_record, build_record_from_canonical, compute_checkpoint_hmac, compute_entry_hash,
    compute_payload_hash, decode_hash, encode_hash, verify_chain, verify_checkpoint,
};
pub use normalize::{normalize_command_name, normalize_file_uri, normalize_path};
pub use traits::{
    ApprovalHandler, ApprovalOutcome, ApprovalRequest, AuditSink, BoxFuture,
    HeadlessDenyApprovalHandler,
};
