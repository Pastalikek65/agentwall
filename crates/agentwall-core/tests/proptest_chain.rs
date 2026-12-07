//! Property-based invariant suites for `agentwall-core` (`PHASE1_PLAN.md` §4.4):
//!
//! - `prop_hash_chain_tamper_sensitivity` (`INV-09`)
//! - `prop_canonical_json_key_order_invariance` (`INV-07`, `INV-09`)
//! - `prop_utf8_panic_freedom` (`INV-03`)
//! - `prop_normalize_path_idempotency`

use agentwall_core::{
    ChainError, CoreError, GENESIS_HASH, HashChainRecord, build_checkpoint, build_record,
    canonical_json, compute_payload_hash, decode_hash, encode_hash, normalize_command_name,
    normalize_file_uri, normalize_path, verify_chain, verify_checkpoint,
};
use proptest::prelude::*;
use serde_json::{Map, Number, Value};

/// Recursive JSON value model supporting independent forward vs. reversed/shuffled object
/// insertion orders at every nesting level.
#[derive(Debug, Clone)]
enum JsonTree {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Array(Vec<JsonTree>),
    Object(Vec<(String, JsonTree)>),
}

impl JsonTree {
    fn into_value(self, reverse_keys: bool) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(b),
            Self::Int(n) => Value::Number(Number::from(n)),
            Self::UInt(n) => Value::Number(Number::from(n)),
            Self::Float(f) => Number::from_f64(f).map_or(Value::Null, Value::Number),
            Self::Str(s) => Value::String(s),
            Self::Array(items) => Value::Array(
                items
                    .into_iter()
                    .map(|item| item.into_value(reverse_keys))
                    .collect(),
            ),
            Self::Object(mut pairs) => {
                if reverse_keys {
                    pairs.reverse();
                }
                let mut map = Map::new();
                for (k, v) in pairs {
                    map.insert(k, v.into_value(reverse_keys));
                }
                Value::Object(map)
            }
        }
    }
}

/// Generates recursive JSON trees with unique object keys per level and finite numbers.
fn arb_json_tree(include_floats: bool) -> impl Strategy<Value = JsonTree> {
    let leaf = if include_floats {
        prop_oneof![
            Just(JsonTree::Null),
            any::<bool>().prop_map(JsonTree::Bool),
            any::<i64>().prop_map(JsonTree::Int),
            any::<u64>().prop_map(JsonTree::UInt),
            any::<f64>()
                .prop_filter("finite float", |f| f.is_finite())
                .prop_map(JsonTree::Float),
            any::<String>().prop_map(JsonTree::Str),
        ]
        .boxed()
    } else {
        prop_oneof![
            Just(JsonTree::Null),
            any::<bool>().prop_map(JsonTree::Bool),
            any::<i64>().prop_map(JsonTree::Int),
            any::<u64>().prop_map(JsonTree::UInt),
            any::<String>().prop_map(JsonTree::Str),
        ]
        .boxed()
    };

    leaf.prop_recursive(
        4,  // max nesting depth
        32, // desired total nodes
        6,  // items per collection
        |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(JsonTree::Array),
                // Deduplicate keys via BTreeMap first, then shuffle insertion order.
                prop::collection::btree_map(any::<String>(), inner, 0..6)
                    .prop_map(|m| m.into_iter().collect::<Vec<_>>())
                    .prop_shuffle()
                    .prop_map(JsonTree::Object),
            ]
        },
    )
}

fn arb_json_value() -> impl Strategy<Value = Value> {
    arb_json_tree(true).prop_map(|tree| tree.into_value(false))
}

/// Generates adversarial UTF-8 strings containing NULs, `BiDi` overrides, zero-width controls,
/// Unicode tag characters, combining marks, Windows/Unix path prefixes, and 4-byte emoji.
fn arb_adversarial_utf8() -> impl Strategy<Value = String> {
    let token = prop_oneof![
        Just("/".to_owned()),
        Just("\\".to_owned()),
        Just(".".to_owned()),
        Just("..".to_owned()),
        Just("C:".to_owned()),
        Just("c:\\".to_owned()),
        Just("\\\\?\\".to_owned()),
        Just("\\\\?\\UNC\\".to_owned()),
        Just("file://".to_owned()),
        Just("file:///".to_owned()),
        Just("\0".to_owned()),
        Just("\u{200B}".to_owned()),
        Just("\u{200F}".to_owned()),
        Just("\u{202E}".to_owned()),
        Just("\u{2066}".to_owned()),
        Just("\u{2069}".to_owned()),
        Just("\u{E0001}".to_owned()),
        Just("\u{E0041}".to_owned()),
        Just("e\u{0301}".to_owned()),
        Just("🚀".to_owned()),
        Just("中文".to_owned()),
        Just(".exe".to_owned()),
        Just(".CMD".to_owned()),
        Just("\"".to_owned()),
        Just("'".to_owned()),
        Just(".ssh".to_owned()),
        Just("server".to_owned()),
        Just("share".to_owned()),
        any::<String>(),
    ];
    prop::collection::vec(token, 0..16).prop_map(|parts| parts.concat())
}

fn build_valid_chain(payloads: &[Value]) -> Vec<HashChainRecord> {
    let mut records = Vec::with_capacity(payloads.len());
    let mut prev = GENESIS_HASH;
    for (idx, payload) in payloads.iter().enumerate() {
        let seq = (idx + 1) as u64;
        let ts = format!("2026-12-07T09:00:{:02}Z", idx % 60);
        let rec = build_record(seq, ts, prev, payload).expect("valid payload must build record");
        prev = rec.entry_hash;
        records.push(rec);
    }
    records
}

fn flip_one_bit(digest: &mut [u8; 32], byte_idx: usize, bit_idx: u8) {
    digest[byte_idx % 32] ^= 1u8 << (bit_idx % 8);
}

fn mutate_utf8_payload(original: &str, pos_seed: usize) -> String {
    let mut chars: Vec<char> = original.chars().collect();
    if chars.is_empty() {
        return "x".to_owned();
    }
    let idx = pos_seed % chars.len();
    chars[idx] = if chars[idx] == 'x' { 'y' } else { 'x' };
    chars.into_iter().collect()
}

proptest! {
    /// `INV-09`: Any valid chain verifies; flipping any bit in `canonical_payload`, `payload_hash`,
    /// `prev_hash`, or `entry_hash` fails at the exact mutated `seq`; interior deletions and swaps
    /// fail deterministically; signed checkpoints detect tail truncation, chain rewrites, and
    /// forged HMAC tags.
    #[test]
    fn prop_hash_chain_tamper_sensitivity(
        payloads in prop::collection::vec(arb_json_value(), 1..12),
        target_seed in any::<usize>(),
        swap_seed in any::<usize>(),
        byte_idx in 0usize..32,
        bit_idx in 0u8..8,
        hmac_key in prop::collection::vec(any::<u8>(), 1..64),
        trunc_seed in any::<usize>(),
    ) {
        let chain = build_valid_chain(&payloads);
        let n = chain.len();
        prop_assert_eq!(verify_chain(&chain), Ok(()));

        let k = target_seed % n;
        let expected_seq = (k + 1) as u64;

        // (a) Mutating canonical_payload breaks PayloadHashMismatch at exact seq.
        let mut mutated_payload = chain.clone();
        mutated_payload[k].canonical_payload =
            mutate_utf8_payload(&mutated_payload[k].canonical_payload, byte_idx);
        let err = verify_chain(&mutated_payload).expect_err("mutated payload must fail");
        prop_assert!(
            matches!(err, ChainError::PayloadHashMismatch { seq, .. } if seq == expected_seq),
            "expected PayloadHashMismatch at seq {expected_seq}, got {err:?}"
        );

        // (b) Flipping any bit in payload_hash fails at exact seq.
        let mut mutated_ph = chain.clone();
        flip_one_bit(&mut mutated_ph[k].payload_hash, byte_idx, bit_idx);
        let err = verify_chain(&mutated_ph).expect_err("mutated payload_hash must fail");
        prop_assert!(
            matches!(err, ChainError::PayloadHashMismatch { seq, .. } if seq == expected_seq),
            "expected PayloadHashMismatch at seq {expected_seq}, got {err:?}"
        );

        // (c) Flipping any bit in prev_hash fails at exact seq.
        let mut mutated_prev = chain.clone();
        flip_one_bit(&mut mutated_prev[k].prev_hash, byte_idx, bit_idx);
        let err = verify_chain(&mutated_prev).expect_err("mutated prev_hash must fail");
        prop_assert!(
            matches!(err, ChainError::PrevHashMismatch { seq, .. } if seq == expected_seq),
            "expected PrevHashMismatch at seq {expected_seq}, got {err:?}"
        );

        // (d) Flipping any bit in entry_hash fails at exact seq.
        let mut mutated_entry = chain.clone();
        flip_one_bit(&mut mutated_entry[k].entry_hash, byte_idx, bit_idx);
        let err = verify_chain(&mutated_entry).expect_err("mutated entry_hash must fail");
        prop_assert!(
            matches!(err, ChainError::EntryHashMismatch { seq, .. } if seq == expected_seq),
            "expected EntryHashMismatch at seq {expected_seq}, got {err:?}"
        );

        // (e) Interior deletion and pair swap fail deterministically when n >= 2.
        if n >= 2 {
            let del_idx = target_seed % (n - 1);
            let mut deleted = chain.clone();
            deleted.remove(del_idx);
            let err = verify_chain(&deleted).expect_err("interior deletion must fail");
            prop_assert_eq!(
                err,
                ChainError::SequenceMismatch {
                    expected: (del_idx + 1) as u64,
                    actual: (del_idx + 2) as u64,
                }
            );

            let i = target_seed % n;
            let mut j = swap_seed % (n - 1);
            if j >= i {
                j += 1;
            }
            let (lo, hi) = if i < j { (i, j) } else { (j, i) };
            let mut swapped = chain.clone();
            swapped.swap(lo, hi);
            let err = verify_chain(&swapped).expect_err("swapped records must fail");
            prop_assert_eq!(
                err,
                ChainError::SequenceMismatch {
                    expected: (lo + 1) as u64,
                    actual: (hi + 1) as u64,
                }
            );
        }

        // (f) Signed external checkpoint verifies full chain, catches tail truncation,
        // catches full chain rewrite, and catches forged HMAC tags.
        let tip = &chain[n - 1];
        let checkpoint = build_checkpoint(tip, Some(&hmac_key)).expect("build signed checkpoint");
        prop_assert!(verify_checkpoint(&chain, &checkpoint, Some(&hmac_key)).is_ok());

        let trunc_len = trunc_seed % n; // strictly < n
        let err = verify_checkpoint(&chain[..trunc_len], &checkpoint, Some(&hmac_key))
            .expect_err("tail truncation must fail checkpoint verification");
        prop_assert!(
            matches!(
                err,
                CoreError::Chain(ChainError::CheckpointAheadOfChain {
                    checkpoint_seq,
                    chain_tip_seq,
                }) if checkpoint_seq == n as u64 && chain_tip_seq == trunc_len as u64
            ),
            "expected CheckpointAheadOfChain, got {err:?}"
        );

        // Flipping one bit in the checkpoint HMAC tag fails verification.
        let mut forged_cp = checkpoint.clone();
        let mut tag = decode_hash(
            forged_cp
                .hmac_sha256
                .as_deref()
                .expect("signed checkpoint has HMAC"),
        )
        .expect("valid hex HMAC");
        flip_one_bit(&mut tag, byte_idx, bit_idx);
        forged_cp.hmac_sha256 = Some(encode_hash(&tag));
        let err = verify_checkpoint(&chain, &forged_cp, Some(&hmac_key))
            .expect_err("forged HMAC tag must fail");
        prop_assert!(
            matches!(
                err,
                CoreError::Chain(ChainError::CheckpointHmacMismatch { seq }) if seq == n as u64
            ),
            "expected CheckpointHmacMismatch, got {err:?}"
        );

        // Replacing the chain with a distinct self-consistent chain fails CheckpointHashMismatch.
        let mut rewritten_payloads = payloads.clone();
        rewritten_payloads[n - 1] = Value::Array(vec![
            Value::String("__agentwall_rewritten__".to_owned()),
            rewritten_payloads[n - 1].clone(),
        ]);
        let rewritten_chain = build_valid_chain(&rewritten_payloads);
        let err = verify_checkpoint(&rewritten_chain, &checkpoint, Some(&hmac_key))
            .expect_err("rewritten chain must fail checkpoint verification");
        prop_assert!(
            matches!(
                err,
                CoreError::Chain(ChainError::CheckpointHashMismatch { seq, .. }) if seq == n as u64
            ),
            "expected CheckpointHashMismatch, got {err:?}"
        );
    }

    /// `INV-07` / `INV-09`: Permuting JSON object key insertion order recursively yields
    /// bit-for-bit identical `canonical_json` bytes and identical `compute_payload_hash` digests,
    /// produces valid JSON, preserves exact IEEE-754 finite floats (with `-0.0 -> 0.0`), and
    /// round-trips idempotently on exact integer/string/boolean/null structures.
    #[test]
    fn prop_canonical_json_key_order_invariance(
        tree in arb_json_tree(true),
        exact_tree in arb_json_tree(false),
        finite_float in any::<f64>().prop_filter("finite float", |f| f.is_finite()),
    ) {
        let val_fwd = tree.clone().into_value(false);
        let val_rev = tree.into_value(true);

        let canon_fwd = canonical_json(&val_fwd).expect("canonical forward");
        let canon_rev = canonical_json(&val_rev).expect("canonical reversed");
        prop_assert_eq!(&canon_fwd, &canon_rev);
        prop_assert_eq!(
            compute_payload_hash(&canon_fwd),
            compute_payload_hash(&canon_rev)
        );
        // Output is always syntactically valid JSON.
        prop_assert!(serde_json::from_str::<Value>(&canon_fwd).is_ok());

        // Exact integer/string/bool/null JSON trees round-trip idempotently via serde_json.
        let exact_val = exact_tree.into_value(false);
        let canon_exact = canonical_json(&exact_val).expect("canonical exact");
        let reparsed: Value = serde_json::from_str(&canon_exact).expect("valid exact JSON");
        let canon_again = canonical_json(&reparsed).expect("canonical reparsed");
        prop_assert_eq!(canon_exact, canon_again);

        // Exact IEEE-754 bit round-trip via std Eisel-Lemire `f64::from_str` (`-0.0` -> `0.0`).
        let num = Number::from_f64(finite_float).expect("finite f64 creates Number");
        let encoded_float = canonical_json(&Value::Number(num)).expect("canonical float");
        let parsed_float: f64 = encoded_float.parse().expect("valid decimal float");
        let expected_bits = if finite_float == 0.0 {
            0.0_f64.to_bits()
        } else {
            finite_float.to_bits()
        };
        prop_assert_eq!(parsed_float.to_bits(), expected_bits);
    }

    /// `INV-03`: Arbitrary and adversarial UTF-8 strings never panic in path, URI, command
    /// normalizers, or `canonical_json(&Value::String(s))`, and string JSON encoding round-trips.
    #[test]
    fn prop_utf8_panic_freedom(
        arbitrary in any::<String>(),
        adversarial in arb_adversarial_utf8(),
    ) {
        for s in [&arbitrary, &adversarial] {
            let norm_path = normalize_path(s);
            prop_assert!(!norm_path.contains('\\'), "backslash leaked: {norm_path:?}");

            let _norm_uri = normalize_file_uri(s);

            let norm_cmd = normalize_command_name(s);
            prop_assert!(!norm_cmd.contains('/'), "slash leaked in command: {norm_cmd:?}");
            prop_assert!(!norm_cmd.contains('\\'), "backslash leaked in command: {norm_cmd:?}");

            let encoded = canonical_json(&Value::String(s.clone())).expect("encode UTF-8 string");
            let decoded: Value = serde_json::from_str(&encoded).expect("valid JSON string");
            prop_assert_eq!(decoded, Value::String(s.clone()));
        }
    }

    /// `normalize_path` is strictly idempotent across arbitrary and adversarial UTF-8 inputs
    /// and never emits redundant `\` separators.
    #[test]
    fn prop_normalize_path_idempotency(s in prop_oneof![any::<String>(), arb_adversarial_utf8()]) {
        let once = normalize_path(&s);
        let twice = normalize_path(&once);
        prop_assert_eq!(once, twice);
    }
}
