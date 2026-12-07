//! JSON-RPC 2.0 protocol helpers, bounded depth checks, typed request IDs,
//! and single-line error synthesis (`ADR-0002`, `INV-05`, `INV-06`).

use std::fmt;

use serde_json::{Map, Value};

use crate::error::McpError;

/// Maximum number of elements accepted in a single JSON-RPC 2.0 batch array (`ADR-0002`).
pub const MAX_BATCH_SIZE: usize = 64;

/// Static fallback error response used only if `serde_json` unexpectedly fails to serialize.
const FALLBACK_INTERNAL_ERROR: &[u8] =
    br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal serialization error"}}"#;

/// Canonical hashable JSON-RPC 2.0 identifier (`INV-06`).
///
/// Distinguishes integers from strings and `null` so `"1"`, `1`, and `null` can never
/// collide inside the in-flight correlation map.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum JsonRpcId {
    /// Signed 64-bit integer identifier (covers all JSON integers in `i64::MIN..=i64::MAX`).
    Int(i64),
    /// Unsigned 64-bit integer identifier strictly above `i64::MAX`.
    Uint(u64),
    /// String identifier (e.g., `"req-1"`, `"1"`).
    Str(String),
    /// Explicit JSON `null` identifier (permitted in JSON-RPC error responses).
    Null,
}

impl JsonRpcId {
    /// Constructs a canonical [`JsonRpcId`] from a `u64`, normalizing values within
    /// `0..=i64::MAX` to [`JsonRpcId::Int`] so integer representations never diverge.
    pub fn from_u64(val: u64) -> Self {
        match i64::try_from(val) {
            Ok(i) => Self::Int(i),
            Err(_) => Self::Uint(val),
        }
    }

    /// Parses a JSON-RPC `id` field value into a typed [`JsonRpcId`].
    ///
    /// Rejects booleans, arrays, objects, and non-integer floating-point numbers fail-closed.
    pub fn from_value(value: &Value) -> Result<Self, McpError> {
        match value {
            Value::Null => Ok(Self::Null),
            Value::String(s) => Ok(Self::Str(s.clone())),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Self::Int(i))
                } else if let Some(u) = n.as_u64() {
                    Ok(Self::Uint(u))
                } else {
                    Err(McpError::InvalidProtocol(
                        "JSON-RPC id must be an integer, string, or null (fractional numbers are unsupported)".to_owned(),
                    ))
                }
            }
            _ => Err(McpError::InvalidProtocol(
                "JSON-RPC id must be an integer, string, or null".to_owned(),
            )),
        }
    }

    /// Converts this typed identifier back to its exact [`serde_json::Value`] wire form.
    pub fn to_value(&self) -> Value {
        match self {
            Self::Int(i) => Value::Number(serde_json::Number::from(*i)),
            Self::Uint(u) => Value::Number(serde_json::Number::from(*u)),
            Self::Str(s) => Value::String(s.clone()),
            Self::Null => Value::Null,
        }
    }

    /// Returns `true` if this identifier is JSON `null`.
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

impl fmt::Display for JsonRpcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(i) => write!(f, "{i}"),
            Self::Uint(u) => write!(f, "{u}"),
            Self::Str(s) => write!(f, "\"{s}\""),
            Self::Null => f.write_str("null"),
        }
    }
}

/// High-level structural classification of a parsed JSON-RPC 2.0 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKind {
    /// Request carrying `"method"` and a non-null `"id"`.
    Request,
    /// Unidirectional notification carrying `"method"` and no `"id"`.
    Notification,
    /// Successful response carrying `"id"` and `"result"`.
    Response,
    /// Error response carrying `"id"` and `"error"`.
    ErrorResponse,
    /// JSON-RPC 2.0 batch array (`[...]`, bounded by [`MAX_BATCH_SIZE`]).
    Batch,
}

/// Fast single-pass linear pre-check of JSON container nesting depth (`{`, `[`) over raw bytes.
///
/// Runs **before** `serde_json::from_slice` so deeply nested adversarial inputs (e.g., 10,000
/// nested `[` tokens) fail closed immediately without touching the parser stack (`INV-05`).
pub fn check_raw_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), McpError> {
    let mut in_string = false;
    let mut escaped = false;
    let mut depth: usize = 0;

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth = depth.saturating_add(1);
                    if depth > max_depth {
                        return Err(McpError::JsonDepthExceeded { max_depth });
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }

    Ok(())
}

/// Iteratively verifies that `value`'s container nesting depth does not exceed `max_depth`.
///
/// Uses an explicit heap stack rather than call-stack recursion so deeply nested values can
/// never trigger a stack overflow (`INV-05`).
pub fn check_json_depth(value: &Value, max_depth: usize) -> Result<(), McpError> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];

    while let Some((node, parent_depth)) = stack.pop() {
        match node {
            Value::Array(items) => {
                let next_depth = parent_depth.saturating_add(1);
                if next_depth > max_depth {
                    return Err(McpError::JsonDepthExceeded { max_depth });
                }
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(map) => {
                let next_depth = parent_depth.saturating_add(1);
                if next_depth > max_depth {
                    return Err(McpError::JsonDepthExceeded { max_depth });
                }
                for val in map.values() {
                    stack.push((val, next_depth));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }

    Ok(())
}

/// Validates raw UTF-8 and JSON depth before parsing `raw` into a [`serde_json::Value`].
pub fn parse_json_bounded(raw: &[u8], max_depth: usize) -> Result<Value, McpError> {
    let _ = std::str::from_utf8(raw)?;
    check_raw_json_depth(raw, max_depth)?;
    let value: Value = serde_json::from_slice(raw)?;
    check_json_depth(&value, max_depth)?;
    Ok(value)
}

/// Validates and classifies a parsed JSON-RPC 2.0 message envelope.
pub fn classify_message(value: &Value) -> Result<MessageKind, McpError> {
    match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Err(McpError::InvalidProtocol(
                    "empty JSON-RPC batch array is invalid".to_owned(),
                ));
            }
            if items.len() > MAX_BATCH_SIZE {
                return Err(McpError::BatchTooLarge {
                    actual: items.len(),
                    max_batch_size: MAX_BATCH_SIZE,
                });
            }
            Ok(MessageKind::Batch)
        }
        Value::Object(map) => classify_object_message(map),
        _ => Err(McpError::InvalidProtocol(
            "JSON-RPC message must be a JSON object or non-empty batch array".to_owned(),
        )),
    }
}

fn classify_object_message(map: &Map<String, Value>) -> Result<MessageKind, McpError> {
    match map.get("jsonrpc").and_then(Value::as_str) {
        Some("2.0") => {}
        _ => {
            return Err(McpError::InvalidProtocol(
                "missing or unsupported \"jsonrpc\" version (expected \"2.0\")".to_owned(),
            ));
        }
    }

    let has_method = map.contains_key("method");
    let has_id = map.contains_key("id");
    let has_result = map.contains_key("result");
    let has_error = map.contains_key("error");

    if has_method {
        let Some(method) = map.get("method").and_then(Value::as_str) else {
            return Err(McpError::InvalidProtocol(
                "JSON-RPC \"method\" must be a string".to_owned(),
            ));
        };
        if method.is_empty() {
            return Err(McpError::InvalidProtocol(
                "JSON-RPC \"method\" must not be empty".to_owned(),
            ));
        }
        if has_result || has_error {
            return Err(McpError::InvalidProtocol(
                "JSON-RPC request/notification must not contain \"result\" or \"error\"".to_owned(),
            ));
        }
        if has_id {
            let id = JsonRpcId::from_value(&map["id"])?;
            if id.is_null() {
                return Err(McpError::InvalidProtocol(
                    "JSON-RPC request \"id\" must not be null".to_owned(),
                ));
            }
            Ok(MessageKind::Request)
        } else {
            Ok(MessageKind::Notification)
        }
    } else {
        if !has_id {
            return Err(McpError::InvalidProtocol(
                "JSON-RPC response must contain an \"id\" field".to_owned(),
            ));
        }
        let _ = JsonRpcId::from_value(&map["id"])?;
        match (has_result, has_error) {
            (true, false) => Ok(MessageKind::Response),
            (false, true) => {
                if !map.get("error").is_some_and(Value::is_object) {
                    return Err(McpError::InvalidProtocol(
                        "JSON-RPC \"error\" field must be an object".to_owned(),
                    ));
                }
                Ok(MessageKind::ErrorResponse)
            }
            (true, true) => Err(McpError::InvalidProtocol(
                "JSON-RPC response must not contain both \"result\" and \"error\"".to_owned(),
            )),
            (false, false) => Err(McpError::InvalidProtocol(
                "JSON-RPC response must contain either \"result\" or \"error\"".to_owned(),
            )),
        }
    }
}

/// Extracts the raw `"id"` JSON value from a JSON object if present.
pub fn extract_raw_id(value: &Value) -> Option<&Value> {
    value.as_object().and_then(|obj| obj.get("id"))
}

/// Synthesizes a compact, single-line UTF-8 JSON-RPC 2.0 error response (`ADR-0002`, `INV-06`).
///
/// Preserves the exact wire representation of `id` (integer vs. string, or `null` when absent).
/// Never contains unescaped `\n` or `\r` bytes so NDJSON framing invariants always hold.
pub fn synthesize_error_response(
    id: Option<&Value>,
    code: i64,
    message: &str,
    data: Option<Value>,
) -> Vec<u8> {
    let id_val = match id {
        Some(v) if JsonRpcId::from_value(v).is_ok() => v.clone(),
        _ => Value::Null,
    };

    let mut err_obj = Map::new();
    err_obj.insert("code".to_owned(), Value::Number(code.into()));
    err_obj.insert("message".to_owned(), Value::String(message.to_owned()));
    if let Some(d) = data {
        err_obj.insert("data".to_owned(), d);
    }

    let mut root = Map::new();
    root.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    root.insert("id".to_owned(), id_val);
    root.insert("error".to_owned(), Value::Object(err_obj));

    serde_json::to_vec(&Value::Object(root)).unwrap_or_else(|_| FALLBACK_INTERNAL_ERROR.to_vec())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::json;

    use super::*;

    #[test]
    fn json_rpc_id_distinguishes_int_string_uint_and_null() {
        let int_id = JsonRpcId::from_value(&json!(1)).expect("int id");
        let str_id = JsonRpcId::from_value(&json!("1")).expect("string id");
        let big_u64 = u64::MAX;
        let uint_id = JsonRpcId::from_value(&json!(big_u64)).expect("uint id");
        let null_id = JsonRpcId::from_value(&Value::Null).expect("null id");

        assert_ne!(int_id, str_id);
        assert_eq!(int_id.to_value(), json!(1));
        assert_eq!(str_id.to_value(), json!("1"));
        assert_eq!(uint_id.to_value(), json!(big_u64));
        assert!(null_id.is_null());

        let mut set = HashSet::new();
        set.insert(int_id);
        set.insert(str_id);
        set.insert(uint_id);
        set.insert(null_id);
        assert_eq!(set.len(), 4);

        // Fractional float and boolean IDs are rejected fail-closed.
        assert!(JsonRpcId::from_value(&json!(1.5)).is_err());
        assert!(JsonRpcId::from_value(&json!(true)).is_err());
    }

    #[test]
    fn raw_and_iterative_depth_checkers_match_and_defeat_nesting_dos() {
        let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert!(matches!(
            parse_json_bounded(deep.as_bytes(), 64),
            Err(McpError::JsonDepthExceeded { max_depth: 64 })
        ));

        // Brackets inside string literals must NOT increase depth.
        let escaped_str = br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"s":"[[[[[[[[[[{\"a\":\"\\\"[[[\""}}"#;
        assert!(check_raw_json_depth(escaped_str, 2).is_ok());
        let parsed = parse_json_bounded(escaped_str, 2).expect("depth 2 passes");
        assert!(check_json_depth(&parsed, 2).is_ok());
        assert!(matches!(
            check_json_depth(&parsed, 1),
            Err(McpError::JsonDepthExceeded { max_depth: 1 })
        ));

        // Exact boundary check: depth == max_depth passes, max_depth + 1 fails.
        let exact_64 = format!("{}{}", "[".repeat(64), "]".repeat(64));
        assert!(parse_json_bounded(exact_64.as_bytes(), 64).is_ok());
        let over_65 = format!("{}{}", "[".repeat(65), "]".repeat(65));
        assert!(matches!(
            parse_json_bounded(over_65.as_bytes(), 64),
            Err(McpError::JsonDepthExceeded { max_depth: 64 })
        ));
    }

    #[test]
    fn classifies_all_message_kinds_and_rejects_malformed_envelopes() {
        assert_eq!(
            classify_message(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).unwrap(),
            MessageKind::Request
        );
        assert_eq!(
            classify_message(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
                .unwrap(),
            MessageKind::Notification
        );
        assert_eq!(
            classify_message(&json!({"jsonrpc":"2.0","id":"abc","result":{}})).unwrap(),
            MessageKind::Response
        );
        assert_eq!(
            classify_message(
                &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse"}})
            )
            .unwrap(),
            MessageKind::ErrorResponse
        );
        assert_eq!(
            classify_message(&json!([{"jsonrpc":"2.0","id":1,"method":"ping"}])).unwrap(),
            MessageKind::Batch
        );

        // Reject null ID on requests, missing jsonrpc, empty batch, oversized batch, result+error.
        assert!(classify_message(&json!({"jsonrpc":"2.0","id":null,"method":"ping"})).is_err());
        assert!(classify_message(&json!({"jsonrpc":"1.0","id":1,"method":"ping"})).is_err());
        assert!(classify_message(&json!([])).is_err());
        let too_big: Vec<Value> = (0..=MAX_BATCH_SIZE)
            .map(|i| json!({"jsonrpc":"2.0","id":i,"method":"ping"}))
            .collect();
        assert!(matches!(
            classify_message(&Value::Array(too_big)),
            Err(McpError::BatchTooLarge { .. })
        ));
        assert!(
            classify_message(
                &json!({"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}})
            )
            .is_err()
        );
    }

    #[test]
    fn synthesize_error_response_preserves_id_type_and_is_single_line() {
        let int_err = synthesize_error_response(
            Some(&json!(42)),
            crate::error::ERR_POLICY_DENIED,
            "Blocked\nwith newline",
            Some(json!({"rule_id": "r1"})),
        );
        assert!(!int_err.contains(&b'\n'));
        assert!(!int_err.contains(&b'\r'));
        let parsed: Value = serde_json::from_slice(&int_err).expect("valid json");
        assert_eq!(parsed["id"], json!(42));
        assert_eq!(parsed["error"]["code"], json!(-32001));
        assert_eq!(parsed["error"]["data"]["rule_id"], json!("r1"));

        let str_err = synthesize_error_response(Some(&json!("42")), -32002, "Denied", None);
        let parsed_str: Value = serde_json::from_slice(&str_err).expect("valid json");
        assert_eq!(parsed_str["id"], json!("42"));

        let null_err = synthesize_error_response(None, -32700, "Parse error", None);
        let parsed_null: Value = serde_json::from_slice(&null_err).expect("valid json");
        assert_eq!(parsed_null["id"], Value::Null);
    }
}
