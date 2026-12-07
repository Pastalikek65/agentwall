//! Child process environment variable scrubbing (`INV-11`).
//!
//! Enforces strict allowlisting when `env_clear = true` combined with an unconditional
//! defense-in-depth `denylist_globs` pass that strips secret-bearing variables even when
//! `env_clear = false` or an operator accidentally adds a secret variable to `allowlist`.

use std::collections::{BTreeMap, BTreeSet};

use agentwall_policy::SandboxConfig;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::error::SandboxError;

/// Recommended defense-in-depth denylist glob patterns covering common credential and
/// `agentwall` internal secret variables.
pub const DEFAULT_SECRET_ENV_DENYLIST_GLOBS: &[&str] = &[
    "*_KEY",
    "*_SECRET",
    "*_TOKEN",
    "*_PASSWORD",
    "AWS_*",
    "OPENAI_*",
    "ANTHROPIC_*",
    "GITHUB_*",
    "DATABASE_URL",
    "AGENTWALL_*",
];

/// Configuration controlling child process environment scrubbing (`INV-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvScrubConfig {
    /// Clear inherited environment variables before preserving only `allowlist` keys.
    pub env_clear: bool,
    /// Exact environment variable names preserved when `env_clear` is `true`.
    pub allowlist: Vec<String>,
    /// Defense-in-depth glob patterns stripped unconditionally, even when `env_clear` is `false`
    /// or a matching variable name also appears in `allowlist`.
    pub denylist_globs: Vec<String>,
    /// Match allowlist names and denylist globs ASCII case-insensitively (`true` by default on
    /// Windows, `false` on Unix).
    pub case_insensitive: bool,
}

impl Default for EnvScrubConfig {
    fn default() -> Self {
        Self {
            env_clear: true,
            allowlist: Vec::new(),
            denylist_globs: Vec::new(),
            case_insensitive: cfg!(windows),
        }
    }
}

impl EnvScrubConfig {
    /// Constructs an [`EnvScrubConfig`] from a policy [`SandboxConfig`].
    ///
    /// Sets `case_insensitive` to `cfg!(windows)` to match host environment variable semantics.
    pub fn from_sandbox_config(cfg: &SandboxConfig) -> Self {
        Self {
            env_clear: cfg.env_clear,
            allowlist: cfg.env_allowlist.clone(),
            denylist_globs: cfg.env_denylist_globs.clone(),
            case_insensitive: cfg!(windows),
        }
    }

    /// Overrides case-sensitivity matching (useful for deterministic cross-platform testing).
    #[must_use]
    pub const fn with_case_insensitive(mut self, case_insensitive: bool) -> Self {
        self.case_insensitive = case_insensitive;
        self
    }
}

/// Compiles `denylist_globs` into a [`GlobSet`], failing closed on any empty or invalid pattern.
fn compile_denylist(patterns: &[String], case_insensitive: bool) -> Result<GlobSet, SandboxError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        if pattern.is_empty() {
            return Err(SandboxError::EnvScrub(
                "env denylist glob pattern must not be empty".to_owned(),
            ));
        }
        let glob = GlobBuilder::new(pattern)
            .case_insensitive(case_insensitive)
            .literal_separator(false)
            .build()
            .map_err(|err| {
                SandboxError::EnvScrub(format!("invalid env denylist glob `{pattern}`: {err}"))
            })?;
        builder.add(glob);
    }
    builder.build().map_err(|err| {
        SandboxError::EnvScrub(format!("failed to build env denylist matcher: {err}"))
    })
}

/// Scrubs a key-value environment map according to `cfg`.
///
/// Behavior:
/// 1. Empty variable names are dropped.
/// 2. Any key matching `cfg.denylist_globs` is stripped unconditionally (defense-in-depth,
///    overriding both `env_clear = false` and accidental inclusion in `cfg.allowlist`).
/// 3. When `cfg.env_clear` is `true`, only keys matching `cfg.allowlist` are retained.
/// 4. When `cfg.case_insensitive` is `true`, both allowlist and denylist matching are ASCII
///    case-insensitive and duplicate case variants collapse deterministically to the latest value.
pub fn scrub_environment<I>(
    source: I,
    cfg: &EnvScrubConfig,
) -> Result<BTreeMap<String, String>, SandboxError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let denylist = compile_denylist(&cfg.denylist_globs, cfg.case_insensitive)?;

    let allowlist_exact: BTreeSet<&str> = if cfg.env_clear && !cfg.case_insensitive {
        cfg.allowlist.iter().map(String::as_str).collect()
    } else {
        BTreeSet::new()
    };

    let allowlist_upper: BTreeSet<String> = if cfg.env_clear && cfg.case_insensitive {
        cfg.allowlist
            .iter()
            .map(|entry| entry.to_ascii_uppercase())
            .collect()
    } else {
        BTreeSet::new()
    };

    let mut scrubbed = BTreeMap::new();
    let mut seen_upper: BTreeMap<String, String> = BTreeMap::new();

    for (key, value) in source {
        if key.is_empty() {
            continue;
        }
        if denylist.is_match(&key) {
            continue;
        }
        if cfg.env_clear {
            let allowed = if cfg.case_insensitive {
                allowlist_upper.contains(&key.to_ascii_uppercase())
            } else {
                allowlist_exact.contains(key.as_str())
            };
            if !allowed {
                continue;
            }
        }

        if cfg.case_insensitive {
            let folded = key.to_ascii_uppercase();
            if let Some(previous_key) = seen_upper.insert(folded, key.clone()) {
                if previous_key != key {
                    scrubbed.remove(&previous_key);
                }
            }
        }
        scrubbed.insert(key, value);
    }

    Ok(scrubbed)
}

/// Convenience helper that scrubs the current process environment (`std::env::vars()`).
pub fn scrub_current_process_env(
    cfg: &EnvScrubConfig,
) -> Result<BTreeMap<String, String>, SandboxError> {
    scrub_environment(std::env::vars(), cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_process_env() -> Vec<(String, String)> {
        vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("HOME".to_owned(), "/home/dev".to_owned()),
            ("LANG".to_owned(), "C.UTF-8".to_owned()),
            ("SYSTEMROOT".to_owned(), "C:\\Windows".to_owned()),
            (
                "AWS_SECRET_ACCESS_KEY".to_owned(),
                "synthetic-aws-val".to_owned(),
            ),
            (
                "OPENAI_API_KEY".to_owned(),
                "synthetic-openai-val".to_owned(),
            ),
            (
                "ANTHROPIC_API_KEY".to_owned(),
                "synthetic-anthropic-val".to_owned(),
            ),
            ("GITHUB_TOKEN".to_owned(), "synthetic-github-val".to_owned()),
            (
                "AGENTWALL_AUDIT_HMAC_KEY".to_owned(),
                "synthetic-hmac-val".to_owned(),
            ),
            (
                "AGENTWALL_REDACT_SALT".to_owned(),
                "synthetic-salt-val".to_owned(),
            ),
            (
                "DATABASE_URL".to_owned(),
                "postgres://local/test".to_owned(),
            ),
            ("CUSTOM_UNLISTED".to_owned(), "should-be-dropped".to_owned()),
        ]
    }

    fn standard_cfg(case_insensitive: bool) -> EnvScrubConfig {
        EnvScrubConfig {
            env_clear: true,
            allowlist: vec![
                "PATH".to_owned(),
                "HOME".to_owned(),
                "LANG".to_owned(),
                "SYSTEMROOT".to_owned(),
            ],
            denylist_globs: DEFAULT_SECRET_ENV_DENYLIST_GLOBS
                .iter()
                .map(|glob| (*glob).to_owned())
                .collect(),
            case_insensitive,
        }
    }

    #[test]
    fn env_clear_keeps_only_allowlisted_non_secret_vars() {
        let cfg = standard_cfg(false);
        let result = scrub_environment(sample_process_env(), &cfg).expect("scrub succeeds");

        assert_eq!(result.len(), 4);
        assert_eq!(
            result.get("PATH").map(String::as_str),
            Some("/usr/bin:/bin")
        );
        assert_eq!(result.get("HOME").map(String::as_str), Some("/home/dev"));
        assert_eq!(result.get("LANG").map(String::as_str), Some("C.UTF-8"));
        assert_eq!(
            result.get("SYSTEMROOT").map(String::as_str),
            Some("C:\\Windows")
        );

        for secret_key in [
            "AWS_SECRET_ACCESS_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GITHUB_TOKEN",
            "AGENTWALL_AUDIT_HMAC_KEY",
            "AGENTWALL_REDACT_SALT",
            "DATABASE_URL",
            "CUSTOM_UNLISTED",
        ] {
            assert!(
                !result.contains_key(secret_key),
                "secret or unlisted key `{secret_key}` must be stripped"
            );
        }
    }

    #[test]
    fn denylist_overrides_accidental_allowlist_inclusion() {
        let mut cfg = standard_cfg(false);
        cfg.allowlist.push("OPENAI_API_KEY".to_owned());
        cfg.allowlist.push("AWS_SECRET_ACCESS_KEY".to_owned());
        cfg.allowlist.push("AGENTWALL_AUDIT_HMAC_KEY".to_owned());
        cfg.allowlist.push("GITHUB_TOKEN".to_owned());

        let result = scrub_environment(sample_process_env(), &cfg).expect("scrub succeeds");

        assert!(!result.contains_key("OPENAI_API_KEY"));
        assert!(!result.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!result.contains_key("AGENTWALL_AUDIT_HMAC_KEY"));
        assert!(!result.contains_key("GITHUB_TOKEN"));
        assert!(result.contains_key("PATH"));
    }

    #[test]
    fn env_clear_false_still_strips_denylist_globs() {
        let mut cfg = standard_cfg(false);
        cfg.env_clear = false;

        let result = scrub_environment(sample_process_env(), &cfg).expect("scrub succeeds");

        assert!(result.contains_key("PATH"));
        assert!(result.contains_key("CUSTOM_UNLISTED"));
        assert!(!result.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!result.contains_key("OPENAI_API_KEY"));
        assert!(!result.contains_key("GITHUB_TOKEN"));
        assert!(!result.contains_key("AGENTWALL_AUDIT_HMAC_KEY"));
        assert!(!result.contains_key("DATABASE_URL"));
    }

    #[test]
    fn case_insensitive_mode_handles_windows_env_casing_and_blocks_lowercase_secrets() {
        let cfg = standard_cfg(true);
        let env = vec![
            ("Path".to_owned(), "C:\\Windows\\System32".to_owned()),
            ("SystemRoot".to_owned(), "C:\\Windows".to_owned()),
            ("aws_secret_access_key".to_owned(), "synthetic".to_owned()),
            ("openai_api_key".to_owned(), "synthetic".to_owned()),
            (
                "agentwall_audit_hmac_key".to_owned(),
                "synthetic".to_owned(),
            ),
            ("github_token".to_owned(), "synthetic".to_owned()),
        ];

        let result = scrub_environment(env, &cfg).expect("scrub succeeds");

        assert_eq!(result.len(), 2);
        assert_eq!(
            result.get("Path").map(String::as_str),
            Some("C:\\Windows\\System32")
        );
        assert_eq!(
            result.get("SystemRoot").map(String::as_str),
            Some("C:\\Windows")
        );
        assert!(!result.contains_key("aws_secret_access_key"));
        assert!(!result.contains_key("openai_api_key"));
        assert!(!result.contains_key("agentwall_audit_hmac_key"));
        assert!(!result.contains_key("github_token"));
    }

    #[test]
    fn case_insensitive_mode_deduplicates_conflicting_key_casing() {
        let cfg = standard_cfg(true);
        let env = vec![
            ("PATH".to_owned(), "first".to_owned()),
            ("Path".to_owned(), "second".to_owned()),
        ];

        let result = scrub_environment(env, &cfg).expect("scrub succeeds");
        assert_eq!(result.len(), 1);
        assert_eq!(result.get("Path").map(String::as_str), Some("second"));
    }

    #[test]
    fn invalid_or_empty_denylist_glob_fails_closed() {
        let bad_syntax = EnvScrubConfig {
            env_clear: true,
            allowlist: vec!["PATH".to_owned()],
            denylist_globs: vec!["[unclosed".to_owned()],
            case_insensitive: false,
        };
        assert!(matches!(
            scrub_environment(sample_process_env(), &bad_syntax),
            Err(SandboxError::EnvScrub(_))
        ));

        let empty_glob = EnvScrubConfig {
            env_clear: true,
            allowlist: vec!["PATH".to_owned()],
            denylist_globs: vec![String::new()],
            case_insensitive: false,
        };
        assert!(matches!(
            scrub_environment(sample_process_env(), &empty_glob),
            Err(SandboxError::EnvScrub(_))
        ));
    }

    #[test]
    fn from_sandbox_config_copies_policy_fields() {
        let sandbox_cfg = SandboxConfig {
            env_clear: true,
            env_allowlist: vec!["PATH".to_owned(), "HOME".to_owned()],
            env_denylist_globs: vec!["*_TOKEN".to_owned()],
            ..SandboxConfig::default()
        };

        let env_cfg = EnvScrubConfig::from_sandbox_config(&sandbox_cfg);
        assert!(env_cfg.env_clear);
        assert_eq!(env_cfg.allowlist, vec!["PATH", "HOME"]);
        assert_eq!(env_cfg.denylist_globs, vec!["*_TOKEN"]);
        assert_eq!(env_cfg.case_insensitive, cfg!(windows));
    }
}
