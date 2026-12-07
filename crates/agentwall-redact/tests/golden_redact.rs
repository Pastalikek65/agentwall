//! Deterministic golden tests for `agentwall-redact` (`PHASE1_PLAN.md` §4.2).
//!
//! All synthetic secret inputs are assembled at runtime via string concatenation so
//! no literal token in the repository ever triggers secret-scanning push protection.

use agentwall_core::Decision;
use agentwall_redact::{
    CustomRedactionRule, InjectionAnalyzer, InjectionCategory, InjectionGuardConfig,
    InjectionSensitivity, InjectionSurface, Redactor, RedactorConfig, SecretKind,
    format_redaction_token, is_redaction_token,
};
use serde::Deserialize;
use serde_json::{Value, json};

const MIXED_TEMPLATE: &str = include_str!("fixtures/mixed_secrets.template.txt");
const MIXED_EXPECTED: &str = include_str!("fixtures/mixed_secrets.expected.txt");
const BENIGN_CODE: &str = include_str!("fixtures/benign_code.txt");
const INJECTION_CASES_JSON: &str = include_str!("fixtures/mcp_injection_cases.json");

fn normalize_lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

struct SyntheticSecrets {
    aws_key: String,
    aws_secret: String,
    github_pat: String,
    github_fg: String,
    openai_key: String,
    anthropic_key: String,
    gcp_key: String,
    slack_token: String,
    stripe_key: String,
    jwt: String,
    bearer: String,
    db_pass: String,
    pan: String,
    ssn: String,
    high_entropy: String,
    acme_custom: String,
    pem_block: String,
}

impl SyntheticSecrets {
    fn build() -> Self {
        Self {
            aws_key: ["AK", "IA", "Q7W8E9R0", "T1Y2U3I4"].concat(),
            aws_secret: ["mN8bV7cX", "6zL5kJ4h", "G3fD2sA1", "+qW9eR8t", "/yU7iO6p"].concat(),
            github_pat: ["gh", "p_", "Zx9Cv8Bn7Mm6", "Lk5Jh4Gf3Ds2", "Ap1Qw0Er9Ty8"].concat(),
            github_fg: [
                "github_",
                "pat_",
                "22ZYXWVUTS9876543210ab",
                "_",
                "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefghijklmnoPQRSTUVW",
            ]
            .concat(),
            openai_key: ["sk", "-proj-", "Mn12Op34Qr56", "St78Uv90WxYz", "AbCd"].concat(),
            anthropic_key: [
                "sk",
                "-ant-",
                "api03-",
                "Pq91Rs82Tu73",
                "Vw64Xy55Za46",
                "BcDe",
            ]
            .concat(),
            gcp_key: ["AI", "za", "SyK1j2H3g4F5d6S7a8P9o0I1u2Y3t4R5e6W"].concat(),
            slack_token: [
                "xo",
                "xb-",
                "9876543210",
                "-1234567890",
                "-QwErTyUiOpAsDfGhJkLzXcVb",
            ]
            .concat(),
            stripe_key: ["sk_", "live_", "4mN6pQ8rS0tU2vW4xY6zA8bC0dE"].concat(),
            // Header: {"alg":"HS256","typ":"JWT"}, Payload: {"sub":"golden-1","scope":"read"}
            jwt: [
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                "eyJzdWIiOiJnb2xkZW4tMSIsInNjb3BlIjoicmVhZCJ9",
                "goldenSyntheticSig_9876543210fedcba",
            ]
            .join("."),
            bearer: ["hJ8kL2mN9pQ4", "rS6tU1vW7xY3", "zA5bC"].concat(),
            db_pass: ["GoldenDb", "_P4ss!42"].concat(),
            pan: ["4111", "1111", "1111", "1111"].join("-"),
            ssn: ["123", "45", "6789"].join("-"),
            high_entropy: ["7kM3nP9qR2sT5uV8wX1yZ4aB6cD0eF3g"].concat(),
            acme_custom: ["acme_", "live_", "Qw1Er2Ty3Ui4Op5As6Df7Gh8Jk9Lz0Xc"].concat(),
            pem_block: [
                "-----BEGIN ",
                "PRIVATE KEY-----\n",
                "MIIEvgIBADANBgSyntheticGoldenFixtureLine0123456789+/\n",
                "ZYXWVUTSRQPONMLKJIHGFEDCBA9876543210abcdefghijkl==\n",
                "-----END ",
                "PRIVATE KEY-----",
            ]
            .concat(),
        }
    }

    fn render_template(&self, template: &str) -> String {
        normalize_lf(template)
            .replace("{{AWS_KEY}}", &self.aws_key)
            .replace("{{AWS_SECRET}}", &self.aws_secret)
            .replace("{{GITHUB_PAT}}", &self.github_pat)
            .replace("{{GITHUB_FG}}", &self.github_fg)
            .replace("{{OPENAI_KEY}}", &self.openai_key)
            .replace("{{ANTHROPIC_KEY}}", &self.anthropic_key)
            .replace("{{GCP_KEY}}", &self.gcp_key)
            .replace("{{SLACK_TOKEN}}", &self.slack_token)
            .replace("{{STRIPE_KEY}}", &self.stripe_key)
            .replace("{{JWT}}", &self.jwt)
            .replace("{{BEARER}}", &self.bearer)
            .replace("{{DB_PASS}}", &self.db_pass)
            .replace("{{PAN}}", &self.pan)
            .replace("{{SSN}}", &self.ssn)
            .replace("{{HIGH_ENTROPY}}", &self.high_entropy)
            .replace("{{ACME_CUSTOM}}", &self.acme_custom)
            .replace("{{PEM_BLOCK}}", &self.pem_block)
    }

    fn all_raw(&self) -> Vec<&str> {
        vec![
            &self.aws_key,
            &self.aws_secret,
            &self.github_pat,
            &self.github_fg,
            &self.openai_key,
            &self.anthropic_key,
            &self.gcp_key,
            &self.slack_token,
            &self.stripe_key,
            &self.jwt,
            &self.bearer,
            &self.db_pass,
            &self.pan,
            &self.ssn,
            &self.high_entropy,
            &self.acme_custom,
            &self.pem_block,
        ]
    }
}

fn golden_config() -> RedactorConfig {
    let mut cfg = RedactorConfig {
        hash_salt_env: None,
        ..RedactorConfig::default()
    };
    cfg.detectors.ssn_us = true;
    cfg.custom_rules.push(CustomRedactionRule {
        id: "custom-acme-internal-token".to_owned(),
        kind: "ACME_INTERNAL_TOKEN".to_owned(),
        regex: r"\bacme_live_[A-Za-z0-9]{32}\b".to_owned(),
        prefilter_literals: vec!["acme_live_".to_owned()],
        min_entropy: Some(3.5),
    });
    cfg
}

#[test]
fn golden_mixed_secrets_matches_committed_expected_byte_for_byte() {
    let secrets = SyntheticSecrets::build();
    let input = secrets.render_template(MIXED_TEMPLATE);
    let expected = normalize_lf(MIXED_EXPECTED);

    let redactor = Redactor::with_salt(golden_config(), None).expect("compile redactor");
    let res = redactor.redact_str(&input).expect("redact");

    assert!(res.was_modified);
    assert_eq!(res.redacted, expected);
    // 17 distinct secret entries + 2 repeated AWS key occurrences = 19 total findings.
    assert_eq!(res.findings.len(), 19);

    for raw in secrets.all_raw() {
        assert!(
            !res.redacted.contains(raw),
            "secret leaked: len={}",
            raw.len()
        );
    }
    for f in &res.findings {
        assert!(is_redaction_token(&f.replacement));
        assert!(input.is_char_boundary(f.span.start));
        assert!(input.is_char_boundary(f.span.end));
    }

    // Correlation invariant: repeated AWS key produces identical token all 3 times.
    let expected_aws_tok =
        format_redaction_token(&SecretKind::AwsAccessKey, secrets.aws_key.as_bytes(), None);
    let aws_matches: Vec<&str> = res
        .findings
        .iter()
        .filter(|f| f.kind == SecretKind::AwsAccessKey)
        .map(|f| f.replacement.as_str())
        .collect();
    assert_eq!(aws_matches.len(), 3);
    assert!(aws_matches.iter().all(|&t| t == expected_aws_tok));

    // Strict idempotency on second pass (`INV-04`).
    let pass2 = redactor.redact_str(&res.redacted).expect("second pass");
    assert!(!pass2.was_modified);
    assert_eq!(pass2.findings, []);
    assert_eq!(pass2.redacted, res.redacted);
}

#[test]
fn golden_salted_redaction_rotates_all_digest_prefixes() {
    let secrets = SyntheticSecrets::build();
    let input = secrets.render_template(MIXED_TEMPLATE);

    let unsalted = Redactor::with_salt(golden_config(), None)
        .expect("unsalted")
        .redact_str(&input)
        .expect("redact");
    let salted = Redactor::with_salt(golden_config(), Some(b"golden-test-salt-v1".to_vec()))
        .expect("salted")
        .redact_str(&input)
        .expect("redact");

    assert_eq!(unsalted.findings.len(), salted.findings.len());
    for (u, s) in unsalted.findings.iter().zip(salted.findings.iter()) {
        assert_eq!(u.kind, s.kind);
        assert_eq!(u.span, s.span);
        assert!(is_redaction_token(&s.replacement));
        assert_ne!(u.replacement, s.replacement);
    }
}

#[test]
fn golden_benign_code_passes_through_unmodified() {
    let redactor = Redactor::with_salt(RedactorConfig::default(), None).expect("compile");
    let input = normalize_lf(BENIGN_CODE);
    let res = redactor.redact_str(&input).expect("redact");
    assert!(!res.was_modified);
    assert_eq!(res.findings, []);
    assert_eq!(res.redacted, input);
}

#[test]
fn golden_json_unicode_escape_evasion_and_pointer_escaping() {
    let redactor = Redactor::with_salt(RedactorConfig::default(), None).expect("compile");
    let gh_tail = "Zx9Cv8Bn7Mm6Lk5Jh4Gf3Ds2Ap1Qw0Er9Ty8";
    let aws_key_name = ["AK", "IA", "Q7W8E9R0T1Y2U3I4"].concat();
    // JSON `\u0041` -> `A` (AWS) and `\u0067` -> `g` (GitHub PAT).
    let wire = format!(
        r#"{{"jsonrpc":"2.0","id":7,"params":{{"arguments":{{"a/b~c":"\u0041KIAQ7W8E9R0T1Y2U3I4","items":["ok","\u0067hp_{gh_tail}"],"api_key":"7kM3nP9qR2sT5uV8wX1yZ4aB6cD0eF3g","{aws_key_name}":"leaf-only-key-untouched"}}}}}}"#
    );
    let parsed: Value = serde_json::from_str(&wire).expect("parse json");
    let (redacted, findings) = redactor.redact_json(&parsed).expect("redact json");

    // Object key itself is documented as NOT redacted (leaves only).
    let args = &redacted["params"]["arguments"];
    assert_eq!(
        args.get(["AK", "IA", "Q7W8E9R0T1Y2U3I4"].concat())
            .and_then(Value::as_str),
        Some("leaf-only-key-untouched")
    );

    let paths: Vec<&str> = findings
        .iter()
        .filter_map(|f| f.json_path.as_deref())
        .collect();
    assert_eq!(
        paths,
        vec![
            "/params/arguments/a~1b~0c",
            "/params/arguments/api_key",
            "/params/arguments/items/1",
        ]
    );
    assert_eq!(findings[0].kind, SecretKind::AwsAccessKey);
    assert_eq!(findings[1].kind, SecretKind::HighEntropySecret);
    assert_eq!(findings[2].kind, SecretKind::GitHubToken);

    // Re-run on redacted JSON value is strictly idempotent.
    let (again, findings2) = redactor.redact_json(&redacted).expect("idempotent json");
    assert_eq!(findings2, []);
    assert_eq!(again, redacted);
}

#[test]
fn golden_overlap_resolution_merges_partial_overlaps_without_leaking_tail() {
    let mut cfg = RedactorConfig::default();
    cfg.detectors.high_entropy = false;
    cfg.custom_rules = vec![
        CustomRedactionRule {
            id: "rule-left".to_owned(),
            kind: "LEFT_PART".to_owned(),
            regex: r"sec_[0-9]{4}_mid".to_owned(),
            prefilter_literals: vec!["sec_".to_owned()],
            min_entropy: None,
        },
        CustomRedactionRule {
            id: "rule-right".to_owned(),
            kind: "RIGHT_PART".to_owned(),
            regex: r"mid_[0-9]{4}_end".to_owned(),
            prefilter_literals: vec!["mid_".to_owned()],
            min_entropy: None,
        },
    ];
    let redactor = Redactor::with_salt(cfg, None).expect("compile");
    let input = "before sec_1234_mid_5678_end after";
    let res = redactor.redact_str(input).expect("redact");
    assert_eq!(res.findings.len(), 1);
    assert!(!res.redacted.contains("sec_1234"));
    assert!(!res.redacted.contains("5678_end"));
    assert!(
        res.redacted
            .starts_with("before [REDACTED:CUSTOM_LEFT_PART:")
    );
    assert!(res.redacted.ends_with("] after"));

    let pass2 = redactor.redact_str(&res.redacted).expect("pass 2");
    assert!(!pass2.was_modified);
    assert_eq!(pass2.findings, []);
}

#[test]
fn golden_all_slack_and_github_and_db_variants() {
    let redactor = Redactor::with_salt(RedactorConfig::default(), None).expect("compile");
    let mut parts = Vec::new();
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        parts.push(format!("{prefix}a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"));
    }
    for prefix in ["xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-"] {
        parts.push(format!("{prefix}111222333-444555666-AbCdEfGhIjKl"));
    }
    parts.push(["rk_", "live_", "9xK2mP4qR6sT8uV0wX2yZ4aB6cD"].concat());
    parts.push(["AS", "IA", "M1N2B3V4C5X6Z7L8"].concat());
    parts.push("redis://:s3cr3tRedisPass@127.0.0.1:6379/0".to_owned());
    parts.push("mongodb+srv://admin:m0ng0P4ss@cluster.example.net/prod".to_owned());
    parts.push("mysql://root:mySq1P4ss@db.local:3306/app".to_owned());

    let doc = parts.join("\n");
    let res = redactor.redact_str(&doc).expect("redact");
    assert_eq!(res.findings.len(), 15);
    assert!(!res.redacted.contains("s3cr3tRedisPass"));
    assert!(!res.redacted.contains("m0ng0P4ss"));
    assert!(!res.redacted.contains("mySq1P4ss"));
    assert!(res.redacted.contains("@127.0.0.1:6379/0"));
    assert!(res.redacted.contains("@cluster.example.net/prod"));
    assert!(res.redacted.contains("@db.local:3306/app"));
}

#[derive(Debug, Deserialize)]
struct GoldenInjectionCase {
    name: String,
    surface: InjectionSurface,
    sensitivity: InjectionSensitivity,
    text: String,
    expected_flagged: bool,
    expected_action: Decision,
    expected_categories: Vec<InjectionCategory>,
}

#[test]
fn golden_injection_cases_match_expectations_and_sanitize_cleanly() {
    let cases: Vec<GoldenInjectionCase> =
        serde_json::from_str(INJECTION_CASES_JSON).expect("parse injection fixtures");
    assert_eq!(cases.len(), 10);

    for case in cases {
        let cfg = InjectionGuardConfig {
            sensitivity: case.sensitivity,
            ..InjectionGuardConfig::default()
        };
        let analyzer = InjectionAnalyzer::new(cfg).expect("compile analyzer");
        let report = analyzer
            .analyze(&case.text, case.surface)
            .expect("analyze case");

        assert_eq!(
            report.flagged, case.expected_flagged,
            "case '{}' flagged mismatch; signals={:?}",
            case.name, report.signals
        );
        assert_eq!(
            report.recommended_action, case.expected_action,
            "case '{}' action mismatch",
            case.name
        );
        for expected_cat in &case.expected_categories {
            assert!(
                report.signals.iter().any(|s| s.category == *expected_cat),
                "case '{}' missing category {expected_cat:?}; got {:?}",
                case.name,
                report.signals
            );
        }

        // Verify sanitization neutralizes all flagged directives and invisible controls.
        if report.flagged {
            let sanitized = analyzer.sanitize(&case.text, &report);
            let rescan = analyzer
                .analyze(&sanitized, case.surface)
                .expect("rescan sanitized");
            assert!(
                !rescan.flagged,
                "case '{}' remained flagged after sanitize: sanitized={sanitized:?}, signals={:?}",
                case.name, rescan.signals
            );
        }
    }
}

#[test]
fn golden_config_json_bridge_roundtrip() {
    let red_val = serde_json::to_value(RedactorConfig::default()).expect("serialize redactor cfg");
    let red_back: RedactorConfig = serde_json::from_value(red_val).expect("deserialize");
    assert_eq!(red_back, RedactorConfig::default());

    let inj_val =
        serde_json::to_value(InjectionGuardConfig::default()).expect("serialize injection cfg");
    let inj_back: InjectionGuardConfig = serde_json::from_value(inj_val).expect("deserialize");
    assert_eq!(inj_back, InjectionGuardConfig::default());

    // Ensure nested `deny_unknown_fields` catches typos in every sub-table.
    assert!(
        serde_json::from_value::<RedactorConfig>(json!({
            "enabled": true,
            "direction": "both",
            "token_format": "[REDACTED:{kind}:{sha256_8}]",
            "max_scan_bytes": 4_194_304,
            "max_regex_size_bytes": 10_485_760,
            "detectors": { "typo_detector": true }
        }))
        .is_err()
    );
}
