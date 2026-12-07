use std::fmt::Write as _;

use serde_json::Value;

use crate::error::CoreError;

/// Serializes a `serde_json::Value` into RFC 8785-inspired deterministic canonical JSON:
///
/// - Strict UTF-8 compact encoding with no insignificant whitespace.
/// - Every JSON object has its keys recursively sorted lexicographically by Unicode code point.
/// - Non-finite floating-point numbers (`NaN`, `+inf`, `-inf`) are rejected with
///   [`CoreError::NonFiniteFloat`], and `-0.0` is normalized to `0.0`.
pub fn canonical_json(value: &Value) -> Result<String, CoreError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

/// Convenience wrapper returning the UTF-8 bytes of [`canonical_json`].
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, CoreError> {
    canonical_json(value).map(String::into_bytes)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), CoreError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(u) = num.as_u64() {
                let _ = write!(out, "{u}");
            } else {
                let f = num.as_f64().ok_or(CoreError::NonFiniteFloat)?;
                if !f.is_finite() {
                    return Err(CoreError::NonFiniteFloat);
                }
                let normalized = if f == 0.0 { 0.0 } else { f };
                let encoded = serde_json::to_string(&normalized)?;
                out.push_str(&encoded);
            }
        }
        Value::String(s) => {
            let encoded = serde_json::to_string(s)?;
            out.push_str(&encoded);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            // Rust `str::cmp` orders strings lexicographically by Unicode scalar value.
            entries.sort_unstable_by_key(|(a, _)| *a);

            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(key)?;
                out.push_str(&encoded_key);
                out.push(':');
                write_canonical(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, json};

    use super::*;

    #[test]
    fn sorts_keys_recursively_and_strips_whitespace() {
        let mut inner_a = Map::new();
        inner_a.insert("z".into(), json!(1));
        inner_a.insert("a".into(), json!(2));

        let mut outer_a = Map::new();
        outer_a.insert("b".into(), Value::Object(inner_a));
        outer_a.insert("a".into(), json!([{"y": true, "x": null}, "hi"]));

        let mut inner_b = Map::new();
        inner_b.insert("a".into(), json!(2));
        inner_b.insert("z".into(), json!(1));

        let mut outer_b = Map::new();
        outer_b.insert("a".into(), json!([{"x": null, "y": true}, "hi"]));
        outer_b.insert("b".into(), Value::Object(inner_b));

        let ca = canonical_json(&Value::Object(outer_a)).expect("canonical a");
        let cb = canonical_json(&Value::Object(outer_b)).expect("canonical b");

        assert_eq!(ca, cb);
        assert_eq!(ca, r#"{"a":[{"x":null,"y":true},"hi"],"b":{"a":2,"z":1}}"#);
    }

    #[test]
    fn preserves_unicode_and_escapes_control_characters() {
        let val = json!({
            "emoji": "🚀",
            "ctrl": "line1\nline2\t\"quoted\"\\\u{0000}",
            "café": "naïve"
        });
        let canon = canonical_json(&val).expect("canonical unicode");
        assert_eq!(
            canon,
            "{\"café\":\"naïve\",\"ctrl\":\"line1\\nline2\\t\\\"quoted\\\"\\\\\\u0000\",\"emoji\":\"🚀\"}"
        );
    }

    #[test]
    fn handles_integers_and_normalizes_negative_zero() {
        let val = json!({
            "neg": -42,
            "big_u64": u64::MAX,
            "neg_zero": serde_json::Number::from_f64(-0.0).expect("-0.0"),
            "pi": 3.5
        });
        let canon = canonical_json(&val).expect("canonical numbers");
        assert_eq!(
            canon,
            format!(
                "{{\"big_u64\":{},\"neg\":-42,\"neg_zero\":0.0,\"pi\":3.5}}",
                u64::MAX
            )
        );
    }

    #[test]
    fn serde_json_number_rejects_nan_and_infinity() {
        assert!(serde_json::Number::from_f64(f64::NAN).is_none());
        assert!(serde_json::Number::from_f64(f64::INFINITY).is_none());
        assert!(serde_json::Number::from_f64(f64::NEG_INFINITY).is_none());
    }
}
