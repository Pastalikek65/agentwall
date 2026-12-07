//! Property-based invariant suite for `agentwall-redact` (`ADR-0001`, `INV-03`, `INV-04`).
//!
//! Verifies:
//! - `prop_redaction_idempotency` (`INV-04`)
//! - `prop_utf8_panic_freedom` (`INV-03`)
//! - `prop_zero_plaintext_leak_for_generated_secrets` (`INV-04`, `INV-08`)
//! - `prop_luhn_and_entropy_bounds`

use std::sync::LazyLock;

use agentwall_redact::entropy::shannon_entropy;
use agentwall_redact::luhn;
use agentwall_redact::{
    CustomRedactionRule, InjectionAnalyzer, InjectionGuardConfig, InjectionSurface, Redactor,
    RedactorConfig, is_redaction_token, normalize_for_scan, strip_invisible_unicode,
};
use proptest::prelude::*;
use serde_json::Value;

static DEFAULT_REDACTOR: LazyLock<Redactor> = LazyLock::new(|| {
    let mut cfg = RedactorConfig {
        hash_salt_env: None,
        ..RedactorConfig::default()
    };
    cfg.detectors.ssn_us = true;
    Redactor::with_salt(cfg, None).expect("compile default redactor")
});

static CUSTOM_REDACTOR: LazyLock<Redactor> = LazyLock::new(|| {
    let mut cfg = RedactorConfig {
        hash_salt_env: None,
        ..RedactorConfig::default()
    };
    cfg.detectors.ssn_us = true;
    cfg.custom_rules.push(CustomRedactionRule {
        id: "prop-custom-acme".to_owned(),
        kind: "ACME_PROP_TOKEN".to_owned(),
        regex: r"\bacme_live_[A-Za-z0-9]{24}\b".to_owned(),
        prefilter_literals: vec!["acme_live_".to_owned()],
        min_entropy: Some(3.0),
    });
    Redactor::with_salt(cfg, None).expect("compile custom redactor")
});

static ANALYZER: LazyLock<InjectionAnalyzer> = LazyLock::new(|| {
    InjectionAnalyzer::new(InjectionGuardConfig::default()).expect("compile analyzer")
});

fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

fn finish_luhn_pan(mut prefix_digits: Vec<u8>) -> String {
    prefix_digits.push(0);
    for check in 0..=9u8 {
        if let Some(last) = prefix_digits.last_mut() {
            *last = check;
        }
        if luhn::luhn_checksum_valid(&prefix_digits) {
            break;
        }
    }
    prefix_digits.iter().map(|&d| (b'0' + d) as char).collect()
}

/// Strategy emitting arbitrary UTF-8 mixed with control chars, `BiDi` overrides,
/// zero-width chars, and astral-plane Unicode Tag characters (`U+E0000..=U+E007F`).
fn hostile_utf8_string() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            4 => any::<char>(),
            1 => prop::sample::select(vec![
                '\0', '\r', '\n', '\t', '[', ']', ':', '=', '"', '\'', '-', '.', '/',
                '\u{200B}', '\u{200D}', '\u{2060}', '\u{FEFF}',
                '\u{202E}', '\u{2066}', '\u{2069}',
                '\u{0301}', '\u{0456}', '\u{043E}', '\u{FF33}',
                '\u{E0001}', '\u{E0069}', '\u{E0067}', '\u{E007F}',
                '🔒', '日', 'é',
            ]),
        ],
        0..256,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

/// Strategy producing adversarial strings combining real-shaped synthetic secrets,
/// context cues, pre-existing `[REDACTED:...]` tokens, and arbitrary UTF-8 fragments
/// to stress-test overlap resolution and idempotency boundaries.
fn secret_soup_strategy() -> impl Strategy<Value = String> {
    let fragment = prop_oneof![
        hostile_utf8_string(),
        "[A-Z0-9]{16}".prop_map(|tail| format!("AK{}{tail}", "IA")),
        "[A-Za-z0-9]{36}".prop_map(|tail| format!("gh{}{tail}", "p_")),
        "[A-Za-z0-9_-]{24}".prop_map(|tail| format!("sk-proj-{tail}")),
        "[A-Za-z0-9_-]{24}".prop_map(|tail| format!("sk-ant-api03-{tail}")),
        "[0-9A-Za-z]{24}".prop_map(|tail| format!("acme_live_{tail}")),
        "[0-9a-f]{8}".prop_map(|h| format!("[REDACTED:AWS_ACCESS_KEY:{h}]")),
        "[0-9a-f]{8}".prop_map(|h| format!("[REDACTED:HIGH_ENTROPY_SECRET:{h}]")),
        Just("password=".to_owned()),
        Just("api_key: ".to_owned()),
        Just("aws_secret_access_key=".to_owned()),
        Just("Authorization: Bearer ".to_owned()),
        Just("postgres://u:secretPass123@host:5432/db".to_owned()),
        Just("4111-1111-1111-1111".to_owned()),
        Just("123-45-6789".to_owned()),
        Just(" ".to_owned()),
        Just("\n".to_owned()),
        Just("-".to_owned()),
        Just("=".to_owned()),
    ];
    prop::collection::vec(fragment, 0..12).prop_map(|parts| parts.concat())
}

/// Strategy generating synthetic valid secrets that MUST be redacted when placed
/// between non-identifier separator characters. Returns `(embedded_text, secret_substring)`.
fn generated_secret_strategy() -> impl Strategy<Value = (String, String)> {
    let aws_access = "[A-Z0-9]{16}"
        .prop_filter("skip allowlisted AWS doc fixture", |t| {
            t != "IOSFODNN7EXAMPLE"
        })
        .prop_map(|tail| {
            let s = format!("AK{}{tail}", "IA");
            (s.clone(), s)
        });

    let gcp = "[0-9A-Za-z_-]{35}".prop_map(|tail| {
        let s = format!("AI{}{tail}", "za");
        (s.clone(), s)
    });

    let github = (
        prop::sample::select(vec!["p_", "o_", "u_", "s_", "r_"]),
        "[A-Za-z0-9]{36}".prop_filter("skip allowlisted all-zeros ghp_", |t| {
            !t.bytes().all(|b| b == b'0')
        }),
    )
        .prop_map(|(kind, tail)| {
            let s = format!("gh{kind}{tail}");
            (s.clone(), s)
        });

    let openai = "[A-Za-z0-9]{24}"
        .prop_filter("meet entropy floor", |t| {
            shannon_entropy(t.as_bytes()) >= 3.2
        })
        .prop_map(|tail| {
            let s = format!("sk-proj-{tail}");
            (s.clone(), s)
        });

    let anthropic = "[A-Za-z0-9]{24}"
        .prop_filter("meet entropy floor", |t| {
            shannon_entropy(t.as_bytes()) >= 3.0
        })
        .prop_map(|tail| {
            let s = format!("sk-ant-api03-{tail}");
            (s.clone(), s)
        });

    let slack = (
        "[0-9]{8}",
        "[A-Za-z0-9]{12}".prop_filter("meet entropy floor", |t| {
            shannon_entropy(t.as_bytes()) >= 2.5
        }),
    )
        .prop_map(|(num, tail)| {
            let s = format!("xo{}b-{num}-{tail}", "x");
            (s.clone(), s)
        });

    let stripe = "[0-9A-Za-z]{24}"
        .prop_filter("meet entropy floor", |t| {
            shannon_entropy(t.as_bytes()) >= 3.2
        })
        .prop_map(|tail| {
            let s = format!("sk_{}{tail}", "live_");
            (s.clone(), s)
        });

    let jwt = ("[a-z0-9]{4,16}", "[A-Za-z0-9_-]{12,24}").prop_map(|(sub, sig)| {
        let hdr = b64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pay = b64url_encode(format!(r#"{{"sub":"{sub}"}}"#).as_bytes());
        let s = format!("{hdr}.{pay}.{sig}");
        (s.clone(), s)
    });

    let pem = "[A-Za-z0-9+/]{32,64}".prop_map(|body| {
        let s = format!(
            "-----BEGIN {}-----\n{body}\n-----END {}-----",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        (s.clone(), s)
    });

    let db_url = "[A-Za-z0-9]{8,20}".prop_map(|pass| {
        let embedded = format!("postgres://svc:{pass}@db.example.internal:5432/app");
        (embedded, pass)
    });

    let visa_pan = prop::collection::vec(0u8..=9, 14)
        .prop_filter("not all 4s", |rest| !rest.iter().all(|&d| d == 4))
        .prop_map(|mut rest| {
            let mut digits = Vec::with_capacity(16);
            digits.push(4);
            digits.append(&mut rest);
            let pan = finish_luhn_pan(digits);
            (pan.clone(), pan)
        });

    prop_oneof![
        aws_access, gcp, github, openai, anthropic, slack, stripe, jwt, pem, db_url, visa_pan,
    ]
}

fn surface_strategy() -> impl Strategy<Value = InjectionSurface> {
    prop::sample::select(vec![
        InjectionSurface::ToolDescription,
        InjectionSurface::ToolOutput,
        InjectionSurface::ResourceContent,
        InjectionSurface::PromptContent,
    ])
}

proptest! {
    #[test]
    fn prop_redaction_idempotency(input in secret_soup_strategy()) {
        let r1 = DEFAULT_REDACTOR.redact_str(&input).expect("pass 1");
        let r2 = DEFAULT_REDACTOR.redact_str(&r1.redacted).expect("pass 2");
        prop_assert_eq!(&r2.redacted, &r1.redacted);
        prop_assert!(!r2.was_modified);
        prop_assert!(r2.findings.is_empty());

        let c1 = CUSTOM_REDACTOR.redact_str(&input).expect("custom pass 1");
        let c2 = CUSTOM_REDACTOR.redact_str(&c1.redacted).expect("custom pass 2");
        prop_assert_eq!(&c2.redacted, &c1.redacted);
        prop_assert!(!c2.was_modified);
        prop_assert!(c2.findings.is_empty());
    }

    #[test]
    fn prop_utf8_panic_freedom(
        input in hostile_utf8_string(),
        surface in surface_strategy(),
    ) {
        let red = DEFAULT_REDACTOR.redact_str(&input).expect("redact_str");
        for f in &red.findings {
            prop_assert!(f.span.start <= f.span.end);
            prop_assert!(f.span.end <= input.len());
            prop_assert!(input.is_char_boundary(f.span.start));
            prop_assert!(input.is_char_boundary(f.span.end));
            prop_assert!(is_redaction_token(&f.replacement));
        }

        let json_in = Value::String(input.clone());
        let (json_out, _) = DEFAULT_REDACTOR.redact_json(&json_in).expect("redact_json");
        let reserialized = serde_json::to_string(&json_out).expect("valid json");
        prop_assert!(serde_json::from_str::<Value>(&reserialized).is_ok());

        let norm = normalize_for_scan(&input, true);
        let (stripped, _) = strip_invisible_unicode(&input);
        prop_assert!(norm.text.len() <= input.len() * 18 + 16);
        prop_assert!(stripped.len() <= input.len());

        let report = ANALYZER.analyze(&input, surface).expect("analyze");
        for sig in &report.signals {
            prop_assert!(sig.span.start <= sig.span.end);
            prop_assert!(sig.span.end <= input.len());
            prop_assert!(input.is_char_boundary(sig.span.start));
            prop_assert!(input.is_char_boundary(sig.span.end));
        }
        let _sanitized = ANALYZER.sanitize(&input, &report);

        let _ = luhn::is_valid_pan(&input);
        let _ = luhn::is_known_iin_pan(&input);
    }

    #[test]
    fn prop_zero_plaintext_leak_for_generated_secrets(
        prefix in "[\\x20\\t\\n,;:(){}]*",
        suffix in "[\\x20\\t\\n,;:(){}]*",
        (embedded, secret_substr) in generated_secret_strategy(),
    ) {
        let doc = format!("{prefix} {embedded} {suffix}");
        let res = DEFAULT_REDACTOR.redact_str(&doc).expect("redact");
        prop_assert!(res.was_modified, "expected secret to be redacted");
        prop_assert!(
            !res.redacted.contains(&secret_substr),
            "plaintext secret survived in redacted text"
        );
        for f in &res.findings {
            prop_assert!(is_redaction_token(&f.replacement));
            let serialized_finding = serde_json::to_string(f).expect("serialize finding");
            prop_assert!(!serialized_finding.contains(&secret_substr));
        }

        // Verify JSON-escaped `\u00XX` first character is decoded and redacted cleanly.
        let mut chars = embedded.chars();
        if let Some(first) = chars.next() {
            let escaped_rest = serde_json::to_string(chars.as_str()).expect("escape rest");
            let inner_rest = &escaped_rest[1..escaped_rest.len() - 1];
            let wire = format!(r#"{{"payload":"\u{:04x}{inner_rest}"}}"#, first as u32);
            let val: Value = serde_json::from_str(&wire).expect("parse escaped json");
            let (red_val, json_findings) = DEFAULT_REDACTOR.redact_json(&val).expect("redact json");
            prop_assert!(!json_findings.is_empty());
            let out_wire = serde_json::to_string(&red_val).expect("re-serialize");
            prop_assert!(!out_wire.contains(&secret_substr));
        }
    }

    #[test]
    fn prop_luhn_and_entropy_bounds(
        raw in prop::collection::vec(any::<u8>(), 0..512),
        digit in 0u8..=9,
        len in 13usize..=19,
    ) {
        let h = shannon_entropy(&raw);
        prop_assert!((0.0..=8.0 + 1e-9).contains(&h));
        let repeated: String = std::iter::repeat_n((b'0' + digit) as char, len).collect();
        prop_assert!(!luhn::is_valid_pan(&repeated));
        prop_assert!(!luhn::is_known_iin_pan(&repeated));
    }
}
