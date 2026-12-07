use agentwall_core::{normalize_file_uri, normalize_path};
use globset::{GlobSet, GlobSetBuilder};
use regex::Regex;

use crate::error::PolicyError;
use crate::validate::{compile_bounded_regex, compile_glob};

/// Matches an input string against a fixed list of exact literal values (OR semantics).
#[derive(Debug, Clone)]
pub struct ExactMatcher {
    values: Vec<String>,
}

impl ExactMatcher {
    /// Builds an [`ExactMatcher`] from literal values.
    pub fn new(values: Vec<String>) -> Self {
        Self { values }
    }

    /// Returns `true` if `input` equals any configured value.
    pub fn is_match(&self, input: &str) -> bool {
        self.values.iter().any(|value| value == input)
    }

    /// Returns `true` if no values are configured.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Matches an input string against a fixed list of literal prefixes (OR semantics).
#[derive(Debug, Clone)]
pub struct PrefixMatcher {
    prefixes: Vec<String>,
}

impl PrefixMatcher {
    /// Builds a [`PrefixMatcher`] from prefix strings.
    pub fn new(prefixes: Vec<String>) -> Self {
        Self { prefixes }
    }

    /// Returns `true` if `input` starts with any configured prefix.
    pub fn is_match(&self, input: &str) -> bool {
        self.prefixes.iter().any(|prefix| input.starts_with(prefix))
    }

    /// Returns `true` if no prefixes are configured.
    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }
}

/// Linear-time glob set matcher compiled via `globset` with cross-platform `/` separators.
#[derive(Debug, Clone)]
pub struct GlobMatcher {
    set: GlobSet,
}

impl GlobMatcher {
    /// Compiles glob patterns into a single [`GlobSet`].
    pub fn compile(patterns: &[String], field: &str, rule_id: &str) -> Result<Self, PolicyError> {
        let mut builder = GlobSetBuilder::new();
        for pattern in patterns {
            let glob = compile_glob(pattern, field, rule_id)?;
            builder.add(glob);
        }
        let set = builder.build().map_err(|err| PolicyError::InvalidGlob {
            field: field.to_owned(),
            rule_id: rule_id.to_owned(),
            pattern: patterns.join(", "),
            reason: err.to_string(),
        })?;
        Ok(Self { set })
    }

    /// Compiles glob patterns after lowercasing ASCII characters (used for executable names).
    pub fn compile_ascii_lowercase(
        patterns: &[String],
        field: &str,
        rule_id: &str,
    ) -> Result<Self, PolicyError> {
        let lowered: Vec<String> = patterns.iter().map(|p| p.to_ascii_lowercase()).collect();
        Self::compile(&lowered, field, rule_id)
    }

    /// Returns `true` if `input` matches any pattern in the set.
    pub fn is_match(&self, input: &str) -> bool {
        self.set.is_match(input)
    }
}

/// Bounded linear-time finite-automata regex matcher (`INV-03`).
#[derive(Debug, Clone)]
pub struct RegexMatcher {
    regexes: Vec<Regex>,
}

impl RegexMatcher {
    /// Compiles each regex pattern with strict `size_limit` and `dfa_size_limit` caps.
    pub fn compile(
        patterns: &[String],
        max_size_bytes: usize,
        field: &str,
        rule_id: &str,
    ) -> Result<Self, PolicyError> {
        let mut regexes = Vec::with_capacity(patterns.len());
        for pattern in patterns {
            regexes.push(compile_bounded_regex(
                pattern,
                max_size_bytes,
                field,
                rule_id,
            )?);
        }
        Ok(Self { regexes })
    }

    /// Returns `true` if any compiled regex matches `input`.
    pub fn is_match(&self, input: &str) -> bool {
        self.regexes.iter().any(|rx| rx.is_match(input))
    }
}

/// Glob matcher evaluated against lexically normalized filesystem paths (`normalize_path`).
#[derive(Debug, Clone)]
pub struct PathGlobMatcher {
    globs: GlobMatcher,
    normalize: bool,
}

impl PathGlobMatcher {
    /// Compiles path glob patterns. When `normalize` is `true`, candidate inputs are passed
    /// through [`normalize_path`] (or [`normalize_file_uri`] for `file://` strings) before
    /// matching.
    pub fn compile(
        patterns: &[String],
        normalize: bool,
        field: &str,
        rule_id: &str,
    ) -> Result<Self, PolicyError> {
        Ok(Self {
            globs: GlobMatcher::compile(patterns, field, rule_id)?,
            normalize,
        })
    }

    /// Returns `true` if `raw_path` matches any compiled path glob.
    pub fn is_match(&self, raw_path: &str) -> bool {
        self.is_match_with_cwd(raw_path, None)
    }

    /// Returns `true` if `raw_path` (optionally resolved against `cwd` when relative) matches
    /// any compiled path glob.
    pub fn is_match_with_cwd(&self, raw_path: &str, cwd: Option<&str>) -> bool {
        if raw_path.is_empty() {
            return false;
        }
        if !self.normalize {
            return self.globs.is_match(raw_path);
        }

        if has_file_uri_scheme(raw_path) {
            let norm_uri = normalize_file_uri(raw_path);
            if self.globs.is_match(&norm_uri) {
                return true;
            }
            if extract_file_uri_path(&norm_uri)
                .is_some_and(|extracted| !extracted.is_empty() && self.globs.is_match(extracted))
            {
                return true;
            }
            return false;
        }

        let normalized = normalize_path(raw_path);
        if !normalized.is_empty() && self.globs.is_match(&normalized) {
            return true;
        }

        // Catch Windows drive-relative paths like `C:.ssh/id_rsa` whose `:` lacks a following `/`.
        if strip_drive_relative_prefix(&normalized)
            .is_some_and(|drive_tail| !drive_tail.is_empty() && self.globs.is_match(drive_tail))
        {
            return true;
        }

        if let Some(base_dir) = cwd {
            if !base_dir.is_empty() && is_plain_relative(raw_path) {
                let joined = normalize_path(&format!("{base_dir}/{raw_path}"));
                if !joined.is_empty() && self.globs.is_match(&joined) {
                    return true;
                }
            }
        }

        false
    }
}

/// Glob matcher evaluated against normalized `file://` URIs (`normalize_file_uri`).
#[derive(Debug, Clone)]
pub struct UriGlobMatcher {
    globs: GlobMatcher,
}

impl UriGlobMatcher {
    /// Compiles resource URI glob patterns.
    pub fn compile(patterns: &[String], field: &str, rule_id: &str) -> Result<Self, PolicyError> {
        Ok(Self {
            globs: GlobMatcher::compile(patterns, field, rule_id)?,
        })
    }

    /// Returns `true` if `normalize_file_uri(raw_uri)` matches any compiled URI glob.
    pub fn is_match(&self, raw_uri: &str) -> bool {
        if raw_uri.is_empty() {
            return false;
        }
        let normalized = normalize_file_uri(raw_uri);
        self.globs.is_match(&normalized)
    }
}

/// Unified linear-time string matcher primitive used by compiled policy rules.
#[derive(Debug, Clone)]
pub enum RuleMatcher {
    /// Exact literal comparison.
    Exact(ExactMatcher),
    /// Literal prefix comparison.
    Prefix(PrefixMatcher),
    /// Compiled `globset` glob matcher.
    Glob(GlobMatcher),
    /// Bounded finite-automata regex matcher.
    Regex(RegexMatcher),
    /// Lexically normalized path glob matcher.
    NormalizedPath(PathGlobMatcher),
    /// Normalized `file://` resource URI glob matcher.
    FileUri(UriGlobMatcher),
}

impl RuleMatcher {
    /// Returns `true` if `input` satisfies this matcher.
    pub fn is_match(&self, input: &str) -> bool {
        match self {
            Self::Exact(m) => m.is_match(input),
            Self::Prefix(m) => m.is_match(input),
            Self::Glob(m) => m.is_match(input),
            Self::Regex(m) => m.is_match(input),
            Self::NormalizedPath(m) => m.is_match(input),
            Self::FileUri(m) => m.is_match(input),
        }
    }
}

fn has_file_uri_scheme(s: &str) -> bool {
    let trimmed = s.trim_start();
    let prefix = "file://";
    trimmed.len() >= prefix.len()
        && trimmed.is_char_boundary(prefix.len())
        && trimmed[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn extract_file_uri_path(normalized_uri: &str) -> Option<&str> {
    let rest = normalized_uri.strip_prefix("file://")?;
    if let Some(after_slash) = rest.strip_prefix('/') {
        let bytes = after_slash.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Some(after_slash);
        }
    }
    Some(rest)
}

fn strip_drive_relative_prefix(normalized_path: &str) -> Option<&str> {
    let bytes = normalized_path.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] != b'/' {
        return Some(&normalized_path[2..]);
    }
    None
}

fn is_plain_relative(raw: &str) -> bool {
    if raw.starts_with('/') || raw.starts_with('\\') || raw.starts_with('~') {
        return false;
    }
    let bytes = raw.as_bytes();
    !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_glob_matcher_normalizes_unix_windows_and_file_uris() {
        let patterns = vec![
            "**/.ssh".to_owned(),
            "**/.ssh/**".to_owned(),
            "**/.env".to_owned(),
            "**/.env.*".to_owned(),
            "**/*.pem".to_owned(),
        ];
        let matcher = PathGlobMatcher::compile(&patterns, true, "test", "r1").expect("compile");

        for hit in [
            "./a/../../.ssh/id_rsa",
            "/home/dev/repo/../../.ssh/authorized_keys",
            r"C:\Users\x\.ssh\id_rsa",
            r"\\?\C:\Users\x\.ssh\id_rsa",
            r"C:\Users\x\.ssh",
            r"C:.ssh\id_rsa",
            "~/.ssh",
            "~/.ssh/",
            "~/.ssh/id_ed25519",
            ".ssh",
            ".ssh/config",
            ".env",
            "/app/.env.production",
            "file:///home/dev/repo/../../.ssh/id_rsa",
            r"file:///C:\Users\x\.ssh\id_rsa",
            "certs/server.pem",
        ] {
            assert!(matcher.is_match(hit), "expected path '{hit}' to match");
        }

        for miss in [
            "",
            "src/main.rs",
            "/app/.envrc",
            "/app/.ssh_backup/notes.txt",
            "README.md",
        ] {
            assert!(
                !matcher.is_match(miss),
                "expected path '{miss}' not to match"
            );
        }

        assert!(matcher.is_match_with_cwd("id_rsa", Some("/home/dev/.ssh")));
        assert!(!matcher.is_match_with_cwd("main.rs", Some("/home/dev/repo/src")));
    }

    #[test]
    fn uri_glob_matcher_handles_traversal_and_wildcards() {
        let patterns = vec![
            "file://**/.ssh".to_owned(),
            "file://**/.ssh/**".to_owned(),
            "file:///etc/shadow".to_owned(),
        ];
        let matcher = UriGlobMatcher::compile(&patterns, "test", "r1").expect("compile");

        assert!(matcher.is_match("file:///home/user/.ssh/id_rsa"));
        assert!(matcher.is_match("file:///.ssh/id_rsa"));
        assert!(matcher.is_match("file:///home/user/repo/../../.ssh/id_rsa"));
        assert!(matcher.is_match(r"file:///C:\Users\x\.ssh\id_rsa"));
        assert!(matcher.is_match("FILE:///etc/shadow"));
        assert!(matcher.is_match("file:///home/user/.ssh/"));
        assert!(!matcher.is_match("file:///home/user/src/main.rs"));

        let wildcard = UriGlobMatcher::compile(&["*".to_owned()], "test", "r2").expect("compile");
        assert!(wildcard.is_match("file:///home/user/src/main.rs"));
        assert!(wildcard.is_match("https://example.com/resource/1"));
    }

    #[test]
    fn rule_matcher_variants_work() {
        let exact = RuleMatcher::Exact(ExactMatcher::new(vec!["tools/call".to_owned()]));
        assert!(exact.is_match("tools/call"));
        assert!(!exact.is_match("tools/list"));

        let prefix = RuleMatcher::Prefix(PrefixMatcher::new(vec!["git_".to_owned()]));
        assert!(prefix.is_match("git_push"));
        assert!(!prefix.is_match("read_file"));
    }
}
