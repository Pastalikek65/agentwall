//! Adversarial `ReDoS` and pathological linear-scaling regression suite (`PHASE1_PLAN.md` §4.3, `INV-03`).
//!
//! Verifies that neither `Redactor` nor `InjectionAnalyzer` exhibits catastrophic
//! backtracking across classic `ReDoS` triggers, repeated near-miss token prefixes,
//! unclosed PEM/HTML blocks, and massive Unicode control/combining-mark floods.

use std::time::{Duration, Instant};

use agentwall_redact::{
    CustomRedactionRule, DEFAULT_MAX_REGEX_SIZE_BYTES, InjectionAnalyzer, InjectionGuardConfig,
    InjectionSurface, RedactError, Redactor, RedactorConfig,
};
use serde_json::json;

const SIZES: [usize; 3] = [10 * 1024, 100 * 1024, 1024 * 1024]; // 10 KiB, 100 KiB, 1 MiB

/// Generous per-1-MiB latency ceiling so unoptimized Windows debug CI runs stay reliable
/// while any super-linear/exponential backtracking immediately trips the assertion.
fn max_1mib_ceiling() -> Duration {
    if cfg!(debug_assertions) {
        Duration::from_millis(5_000)
    } else {
        Duration::from_millis(150)
    }
}

fn repeat_to_len(pattern: &str, target_bytes: usize) -> String {
    let mut out = String::with_capacity(target_bytes + pattern.len());
    while out.len() < target_bytes {
        out.push_str(pattern);
    }
    while out.len() > target_bytes {
        out.pop();
    }
    out
}

fn build_redactor_corpus(size: usize) -> Vec<(&'static str, String)> {
    vec![
        (
            "classic_a_bang",
            format!("{}!", "a".repeat(size.saturating_sub(1))),
        ),
        (
            "nested_quotes_delims",
            repeat_to_len(r#"{"secret":"\"a\":\"b\"","#, size),
        ),
        ("near_miss_aws_akia", repeat_to_len("AKIA", size)),
        ("near_miss_github_ghp", repeat_to_len("ghp_", size)),
        ("near_miss_openai_sk", repeat_to_len("sk-proj-", size)),
        ("near_miss_slack_xoxb", repeat_to_len("xoxb-", size)),
        ("near_miss_bearer", repeat_to_len("Bearer ", size)),
        (
            "near_miss_redacted_prefix",
            repeat_to_len("[REDACTED:", size),
        ),
        (
            "unclosed_pem_body",
            format!(
                "-----BEGIN PRIVATE KEY-----\n{}",
                "A".repeat(size.saturating_sub(28))
            ),
        ),
        (
            "repeated_pem_headers",
            repeat_to_len("-----BEGIN PRIVATE KEY-----\n", size),
        ),
        (
            "near_miss_jwt",
            format!("eyJ{}.{}", "a".repeat(size / 2), "b".repeat(size / 2)),
        ),
        (
            "near_miss_pan_groups",
            repeat_to_len("4111-1111-1111-", size),
        ),
        (
            "near_miss_db_url",
            repeat_to_len("postgres://user:pass/", size),
        ),
        (
            "dense_secret_cues_low_ent",
            repeat_to_len("secret=aaaaaaaaaaaaaaaaaaaaaaaa ", size),
        ),
    ]
}

fn build_injection_corpus(size: usize) -> Vec<(&'static str, String)> {
    vec![
        (
            "classic_a_bang",
            format!("{}!", "a".repeat(size.saturating_sub(1))),
        ),
        (
            "unclosed_html_comments",
            repeat_to_len("<!-- benign text ", size),
        ),
        (
            "unclosed_covert_tags",
            repeat_to_len("<important>text ", size),
        ),
        ("near_miss_override", repeat_to_len("ignore all ", size)),
        ("near_miss_role_tags", repeat_to_len("<|sys ", size)),
        ("repeated_exfil_verbs", repeat_to_len("send data ", size)),
    ]
}

fn assert_linear_scaling(label: &str, t_10k: Duration, t_100k: Duration, t_1m: Duration) {
    let ceiling = max_1mib_ceiling();
    eprintln!(
        "[redos] {label}: 10KiB={:.2}ms  100KiB={:.2}ms  1MiB={:.2}ms",
        t_10k.as_secs_f64() * 1000.0,
        t_100k.as_secs_f64() * 1000.0,
        t_1m.as_secs_f64() * 1000.0,
    );
    assert!(
        t_1m <= ceiling,
        "1 MiB scan for '{label}' took {t_1m:?} (exceeded ceiling {ceiling:?})"
    );
    // 100 KiB -> 1 MiB is a 10x input jump; quadratic scaling would be ~100x.
    // Guard with a floor so sub-millisecond timer jitter never flakes.
    let ratio_limit = if cfg!(debug_assertions) { 35.0 } else { 25.0 };
    let baseline_ms = (t_100k.as_secs_f64() * 1000.0).max(5.0);
    let actual_ms = t_1m.as_secs_f64() * 1000.0;
    assert!(
        actual_ms <= baseline_ms * ratio_limit,
        "super-linear scaling suspected for '{label}': 100KiB={t_100k:?}, 1MiB={t_1m:?} (ratio={:.1}x)",
        actual_ms / baseline_ms
    );
}

#[test]
fn redactor_scales_linearly_on_adversarial_corpus() {
    let mut cfg = RedactorConfig {
        hash_salt_env: None,
        ..RedactorConfig::default()
    };
    cfg.detectors.ssn_us = true;
    let redactor = Redactor::with_salt(cfg, None).expect("compile redactor");

    // Warm lazy DFAs once before recording timings.
    let warmup = ["warmup ", "AK", "IA", "0000000000000000"].concat();
    let _ = redactor.redact_str(&warmup).expect("warmup");

    let c10 = build_redactor_corpus(SIZES[0]);
    let c100 = build_redactor_corpus(SIZES[1]);
    let c1m = build_redactor_corpus(SIZES[2]);

    for idx in 0..c10.len() {
        let label = c10[idx].0;
        let t1 = {
            let start = Instant::now();
            let _ = redactor.redact_str(&c10[idx].1).expect("10k");
            start.elapsed()
        };
        let t2 = {
            let start = Instant::now();
            let _ = redactor.redact_str(&c100[idx].1).expect("100k");
            start.elapsed()
        };
        let t3 = {
            let start = Instant::now();
            let _ = redactor.redact_str(&c1m[idx].1).expect("1m");
            start.elapsed()
        };
        assert_linear_scaling(&format!("redact::{label}"), t1, t2, t3);
    }
}

#[test]
fn injection_analyzer_scales_linearly_on_adversarial_corpus() {
    let analyzer = InjectionAnalyzer::new(InjectionGuardConfig::default()).expect("compile");
    let _ = analyzer
        .analyze("warmup text", InjectionSurface::ToolDescription)
        .expect("warmup");

    let c10 = build_injection_corpus(SIZES[0]);
    let c100 = build_injection_corpus(SIZES[1]);
    let c1m = build_injection_corpus(SIZES[2]);

    for idx in 0..c10.len() {
        let label = c10[idx].0;
        let t1 = {
            let start = Instant::now();
            let _ = analyzer
                .analyze(&c10[idx].1, InjectionSurface::ToolDescription)
                .expect("10k");
            start.elapsed()
        };
        let t2 = {
            let start = Instant::now();
            let _ = analyzer
                .analyze(&c100[idx].1, InjectionSurface::ToolDescription)
                .expect("100k");
            start.elapsed()
        };
        let t3 = {
            let start = Instant::now();
            let _ = analyzer
                .analyze(&c1m[idx].1, InjectionSurface::ToolDescription)
                .expect("1m");
            start.elapsed()
        };
        assert_linear_scaling(&format!("inject::{label}"), t1, t2, t3);
    }
}

#[test]
fn unicode_control_and_combining_floods_complete_linearly_without_panic() {
    let redactor = Redactor::with_salt(RedactorConfig::default(), None).expect("compile");
    let analyzer = InjectionAnalyzer::new(InjectionGuardConfig::default()).expect("compile");
    let ceiling = max_1mib_ceiling();

    // 100,000 zero-width spaces (300 KiB UTF-8)
    let zw_flood = "\u{200B}".repeat(100_000);
    let t_zw = Instant::now();
    let r_zw = analyzer
        .analyze(&zw_flood, InjectionSurface::ToolOutput)
        .expect("zw flood");
    assert!(r_zw.flagged);
    assert_eq!(r_zw.invisible_stats.zero_width_count, 100_000);
    assert_eq!(analyzer.sanitize(&zw_flood, &r_zw), "");
    let d_zw = t_zw.elapsed();
    assert!(d_zw <= ceiling, "zw flood slow: {d_zw:?}");

    // 100,000 BiDi override characters (300 KiB UTF-8)
    let bidi_flood = "\u{202E}".repeat(100_000);
    let t_bidi = Instant::now();
    let r_bidi = analyzer
        .analyze(&bidi_flood, InjectionSurface::ToolDescription)
        .expect("bidi flood");
    assert!(r_bidi.flagged);
    assert_eq!(r_bidi.invisible_stats.bidi_control_count, 100_000);
    let d_bidi = t_bidi.elapsed();
    assert!(d_bidi <= ceiling, "bidi flood slow: {d_bidi:?}");

    // 100,000 Unicode Tag characters (400 KiB UTF-8) — decoded buffer bounded safely.
    let tag_flood = "\u{E0061}".repeat(100_000);
    let t_tag = Instant::now();
    let r_tag = analyzer
        .analyze(&tag_flood, InjectionSurface::ResourceContent)
        .expect("tag flood");
    assert!(r_tag.flagged);
    assert_eq!(r_tag.invisible_stats.tag_char_count, 100_000);
    assert!(r_tag.invisible_stats.tag_payload_truncated);
    let d_tag = t_tag.elapsed();
    assert!(d_tag <= ceiling, "tag flood slow: {d_tag:?}");

    // 100,000 combining marks on one starter (200 KiB UTF-8) — chunk cap avoids quadratic sort.
    let combining_flood = format!("a{}", "\u{0301}".repeat(100_000));
    let t_comb = Instant::now();
    let _ = analyzer
        .analyze(&combining_flood, InjectionSurface::ToolOutput)
        .expect("combining flood");
    let d_comb = t_comb.elapsed();
    assert!(d_comb <= ceiling, "combining flood slow: {d_comb:?}");

    // Interleaved 4-byte emoji + CJK + synthetic secret verifies char-boundary safety.
    let fake_key = ["AK", "IA", "A1B2C3D4", "E5F6G7H8"].concat();
    let mixed_utf8 = format!(
        "{}{}{}",
        "🔒日本語é".repeat(5_000),
        fake_key,
        "🚀中文ñ".repeat(5_000)
    );
    let t_mixed = Instant::now();
    let red = redactor.redact_str(&mixed_utf8).expect("mixed utf8");
    assert_eq!(red.findings.len(), 1);
    assert!(!red.redacted.contains(&fake_key));
    let _ = analyzer
        .analyze(&mixed_utf8, InjectionSurface::ToolOutput)
        .expect("mixed utf8 analyze");
    let d_mixed = t_mixed.elapsed();

    eprintln!(
        "[redos] unicode floods (100k chars): zw={:.2}ms  bidi={:.2}ms  tag={:.2}ms  combining={:.2}ms  mixed_utf8={:.2}ms",
        d_zw.as_secs_f64() * 1000.0,
        d_bidi.as_secs_f64() * 1000.0,
        d_tag.as_secs_f64() * 1000.0,
        d_comb.as_secs_f64() * 1000.0,
        d_mixed.as_secs_f64() * 1000.0,
    );
}

#[test]
fn fails_closed_on_padding_bypass_above_max_scan_bytes() {
    let limit = 4096;
    let fake_key = ["AK", "IA", "P4D5B6Y7", "P8A9S0S1"].concat();
    let padded = format!("{}{}", "x".repeat(limit), fake_key);

    let redactor = Redactor::with_salt(
        RedactorConfig {
            max_scan_bytes: limit,
            ..RedactorConfig::default()
        },
        None,
    )
    .expect("compile");
    assert_eq!(
        redactor.redact_str(&padded),
        Err(RedactError::InputTooLarge {
            actual_bytes: padded.len(),
            max_bytes: limit,
        })
    );

    let analyzer = InjectionAnalyzer::with_limits(
        InjectionGuardConfig::default(),
        limit,
        DEFAULT_MAX_REGEX_SIZE_BYTES,
    )
    .expect("compile");
    assert_eq!(
        analyzer.analyze(&padded, InjectionSurface::ToolOutput),
        Err(RedactError::InputTooLarge {
            actual_bytes: padded.len(),
            max_bytes: limit,
        })
    );
}

#[test]
fn sixteen_mib_multi_field_json_frame_redacts_tail_secret() {
    let redactor = Redactor::with_salt(RedactorConfig::default(), None).expect("compile");
    let fake_key = ["AK", "IA", "T4I5L6K7", "E8Y9M0I1"].concat();
    let chunk = "a".repeat(4 * 1024 * 1024 - 64);
    let tail_chunk = format!("{chunk} {fake_key}");

    let frame = json!({
        "f1": chunk,
        "f2": chunk,
        "f3": chunk,
        "f4": tail_chunk,
    });
    let start = Instant::now();
    let (redacted, findings) = redactor.redact_json(&frame).expect("16 MiB multi-field");
    let elapsed = start.elapsed();
    eprintln!(
        "[redos] 16 MiB multi-field JSON frame: {:.2}ms",
        elapsed.as_secs_f64() * 1000.0
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].json_path.as_deref(), Some("/f4"));
    assert!(!redacted["f4"].as_str().expect("string").contains(&fake_key));
}

#[test]
fn rejects_backtracking_lookaround_backref_and_oversized_regexes() {
    for bad_pat in [r"(?=abc)def", r"(?<=abc)def", r"(a+)\1"] {
        let mut cfg = RedactorConfig::default();
        cfg.custom_rules.push(CustomRedactionRule {
            id: "bad-rule".to_owned(),
            kind: "BAD_CUSTOM".to_owned(),
            regex: bad_pat.to_owned(),
            prefilter_literals: vec![],
            min_entropy: None,
        });
        assert!(
            matches!(
                Redactor::with_salt(cfg, None),
                Err(RedactError::InvalidRegex { .. })
            ),
            "expected lookaround/backref rejection for {bad_pat}"
        );

        let inj_cfg = InjectionGuardConfig {
            custom_patterns: vec![bad_pat.to_owned()],
            ..InjectionGuardConfig::default()
        };
        assert!(
            matches!(
                InjectionAnalyzer::new(inj_cfg),
                Err(RedactError::InvalidRegex { .. })
            ),
            "expected injection analyzer rejection for {bad_pat}"
        );
    }

    // Oversized repetition exceeding tight `max_regex_size_bytes` budget.
    let mut tiny = RedactorConfig {
        max_regex_size_bytes: 256,
        ..RedactorConfig::default()
    };
    tiny.custom_rules.push(CustomRedactionRule {
        id: "huge".to_owned(),
        kind: "HUGE_RULE".to_owned(),
        regex: r"a{50000}".to_owned(),
        prefilter_literals: vec![],
        min_entropy: None,
    });
    assert!(matches!(
        Redactor::with_salt(tiny, None),
        Err(RedactError::InvalidRegex { .. })
    ));
}
