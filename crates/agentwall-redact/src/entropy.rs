//! Context-aware Shannon entropy computation and false-positive suppression filters.

use crate::finding::Span;

/// Minimum token length required for hexadecimal entropy matches (`ADR-0001`).
pub const MIN_HEX_ENTROPY_LENGTH: usize = 32;

/// Computes base-2 Shannon entropy (`H(X) = -sum(p * log2(p))`) in bits per byte.
///
/// Returns `0.0` for empty slices or single-symbol slices. Runs in $O(n)$ time with
/// zero heap allocation.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    if entropy <= 0.0 { 0.0 } else { entropy }
}

/// Returns `true` if `s` is non-empty and consists solely of ASCII hexadecimal digits.
pub fn is_hex_string(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` if `s` matches the canonical RFC 4122 UUID layout `8-4-4-4-12`.
pub fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &byte) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Returns `true` if `s` looks like a Subresource Integrity or prefixed digest hash
/// (e.g., `sha256-...`, `sha384-...`, `sha512-...`, `sha1-...`, `md5-...`).
pub fn is_sri_or_prefixed_hash(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sha256-", "sha384-", "sha512-", "sha1-", "md5-", "sha256:", "sha384:", "sha512:", "sha1:",
        "md5:",
    ];
    PREFIXES.iter().any(|prefix| {
        s.len() > prefix.len()
            && s.as_bytes()
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    })
}

/// Returns `true` if `s` is a 40- or 64-character uniform-case hex digest (Git SHA-1 / SHA-256).
pub fn is_git_sha(s: &str) -> bool {
    if !matches!(s.len(), 40 | 64) {
        return false;
    }
    let all_lower = s
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
    let all_upper = s
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'A'..=b'F'));
    all_lower || all_upper
}

/// Returns `true` if `s` resembles a plain filesystem path or credential-free URL segment.
pub fn looks_like_path_or_url(s: &str) -> bool {
    if s.starts_with('/')
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("~/")
        || s.contains('\\')
    {
        return true;
    }
    // Plain URL scheme without userinfo (`@`).
    for scheme in [
        "http://", "https://", "file://", "ftp://", "ws://", "wss://",
    ] {
        if s.len() >= scheme.len()
            && s.as_bytes()[..scheme.len()].eq_ignore_ascii_case(scheme.as_bytes())
            && !s.contains('@')
        {
            return true;
        }
    }
    // Windows drive prefix (`C:/...`).
    let b = s.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/' {
        return true;
    }
    // Multi-segment lowercase relative path (`crates/agentwall-redact/src/entropy.rs`).
    let mut slash_count = 0usize;
    let mut all_path_chars = true;
    for &c in b {
        if c == b'/' {
            slash_count += 1;
        } else if !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.'))
        {
            all_path_chars = false;
            break;
        }
    }
    if slash_count >= 2 && all_path_chars {
        return true;
    }
    false
}

/// Returns `true` if `input[..start]` ends with a plain URL scheme prefix (`http:`, `https:`, etc.).
pub(crate) fn preceded_by_url_scheme(input: &str, start: usize) -> bool {
    const SCHEMES: &[&[u8]] = &[
        b"http:",
        b"https:",
        b"file:",
        b"ftp:",
        b"ws:",
        b"wss:",
        b"http://",
        b"https://",
        b"file://",
        b"ftp://",
        b"ws://",
        b"wss://",
    ];
    let prefix = &input.as_bytes()[..start];
    SCHEMES.iter().any(|scheme| {
        prefix.len() >= scheme.len()
            && prefix[prefix.len() - scheme.len()..].eq_ignore_ascii_case(scheme)
    })
}

/// Evaluates whether a candidate token slice qualifies as a high-entropy secret under
/// the supplied thresholds, given whether an explicit secret assignment context is present.
pub(crate) fn passes_entropy_filter(
    candidate: &str,
    min_length: usize,
    max_length: usize,
    hex_threshold: f64,
    base64_threshold: f64,
    has_explicit_secret_context: bool,
) -> bool {
    let len = candidate.len();
    if len < min_length || len > max_length {
        return false;
    }
    if is_uuid(candidate) || is_sri_or_prefixed_hash(candidate) || looks_like_path_or_url(candidate)
    {
        return false;
    }
    if is_hex_string(candidate) {
        if len < min_length.max(MIN_HEX_ENTROPY_LENGTH) {
            return false;
        }
        // Suppress bare Git SHA-1 / SHA-256 digests when no explicit secret context exists.
        if is_git_sha(candidate) && !has_explicit_secret_context {
            return false;
        }
        return shannon_entropy(candidate.as_bytes()) >= hex_threshold;
    }
    // Non-hex candidate: require at least two character classes so long lowercase identifiers
    // or repeated punctuation cannot accidentally cross low user thresholds.
    if count_char_classes(candidate.as_bytes()) < 2 {
        return false;
    }
    shannon_entropy(candidate.as_bytes()) >= base64_threshold
}

/// Counts distinct ASCII character classes among `{lower, upper, digit, symbol}`.
pub(crate) fn count_char_classes(bytes: &[u8]) -> u8 {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    for &b in bytes {
        if b.is_ascii_lowercase() {
            lower = true;
        } else if b.is_ascii_uppercase() {
            upper = true;
        } else if b.is_ascii_digit() {
            digit = true;
        } else {
            symbol = true;
        }
    }
    u8::from(lower) + u8::from(upper) + u8::from(digit) + u8::from(symbol)
}

/// Checks whether a sorted list of context-cue spans contains an assignment cue
/// preceding `token_start` within `window_bytes` without crossing record terminators
/// or existing `[REDACTED:...]` tokens.
///
/// Stopping at existing masked tokens ensures that shrinking a previously redacted
/// secret can never pull an earlier context cue into range of a subsequent unredacted
/// token on a second pass (preserving strict idempotency `INV-04`).
pub(crate) fn has_preceding_assignment_context(
    input: &str,
    token_start: usize,
    window_bytes: usize,
    cue_spans: &[Span],
    masked_tokens: &[Span],
) -> bool {
    if cue_spans.is_empty() || window_bytes == 0 || token_start == 0 {
        return false;
    }
    // Find the first cue whose `end > token_start`; search backwards from there within `window_bytes`.
    let right = cue_spans.partition_point(|c| c.end <= token_start);
    let min_end = token_start.saturating_sub(window_bytes);
    let bytes = input.as_bytes();

    // Limit backward cue walk to avoid degenerate O(k) if a window contains dozens of cues.
    let mut idx = right;
    let mut checked = 0usize;
    while idx > 0 && checked < 8 {
        idx -= 1;
        checked += 1;
        let cue = cue_spans[idx];
        if cue.end < min_end {
            break;
        }
        // Ignore cues that fall inside an existing `[REDACTED:...]` token.
        if crate::token::overlaps_any(cue, masked_tokens) {
            continue;
        }
        // If any existing `[REDACTED:...]` token lies between `cue.end` and `token_start`,
        // this cue already bound to an earlier redacted value; stop scanning further back.
        if crate::token::overlaps_any(Span::new(cue.end, token_start), masked_tokens) {
            return false;
        }

        let cue_text = &bytes[cue.start..cue.end];
        let between = &bytes[cue.end..token_start];

        // `bearer <token>` needs only horizontal whitespace (and optional opening quote).
        if cue_text.eq_ignore_ascii_case(b"bearer") {
            if !between.is_empty()
                && between.iter().all(|&b| matches!(b, b' ' | b'\t'))
                && (cue.start == 0 || !bytes[cue.start - 1].is_ascii_alphanumeric())
            {
                return true;
            }
            continue;
        }

        // Standard assignment/key-value forms:
        //   key_suffix["'`]? [ \t]* (:=|=>|=|:) [ \t]* ["'`]?
        if is_assignment_bridge(between) {
            return true;
        }
    }

    false
}

/// Verifies `between` forms a clean key-suffix + delimiter (`=` or `:`) bridge with no
/// intervening record terminators (`\n`, `\r`, `;`, `,`, `}`, `]`).
fn is_assignment_bridge(between: &[u8]) -> bool {
    // Stage A: optional identifier suffix immediately following the cue (e.g., `_access_key`).
    let mut i = 0usize;
    while i < between.len()
        && (between[i].is_ascii_alphanumeric() || matches!(between[i], b'_' | b'-' | b'.'))
    {
        i += 1;
    }
    // Optional closing quote around key name (JSON / YAML / TOML / JS).
    if i < between.len() && matches!(between[i], b'"' | b'\'' | b'`') {
        i += 1;
    }
    // Optional horizontal whitespace before delimiter.
    while i < between.len() && matches!(between[i], b' ' | b'\t') {
        i += 1;
    }
    // Mandatory assignment delimiter (`=`, `:`, `:=`, `=>`, `==`).
    if i >= between.len() || !matches!(between[i], b'=' | b':') {
        return false;
    }
    i += 1;
    if i < between.len() && matches!(between[i], b'=' | b'>') {
        i += 1;
    }
    // Optional horizontal whitespace after delimiter.
    while i < between.len() && matches!(between[i], b' ' | b'\t') {
        i += 1;
    }
    // Optional opening quote around value.
    if i < between.len() && matches!(between[i], b'"' | b'\'' | b'`') {
        i += 1;
    }
    i == between.len()
}

/// Linearly extracts candidate high-entropy token spans `[A-Za-z0-9+/_-]+={0,2}`
/// without splitting on `key=value` assignment operators.
pub(crate) fn scan_candidate_tokens(input: &str) -> Vec<Span> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < len {
        if !is_token_body_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < len && is_token_body_byte(bytes[i]) {
            i += 1;
        }
        let mut end = i;
        // Absorb up to 2 trailing base64 `=` padding characters ONLY when:
        // - token body is long enough to be a padded secret (not a short `key="val"`),
        // - followed by a clean end-of-value delimiter (never `[`, so replacing a following
        //   value with `[REDACTED:...]` cannot alter token boundaries on a second pass), and
        // - if followed by a quote, the quote closes a matching opening quote before `start`.
        let mut eq_count = 0usize;
        while end + eq_count < len && bytes[end + eq_count] == b'=' && eq_count < 2 {
            eq_count += 1;
        }
        let body_len = end - start;
        let after_eq = bytes.get(end + eq_count).copied();
        let delim_ok = match after_eq {
            Some(q @ (b'"' | b'\'' | b'`')) => start > 0 && bytes[start - 1] == q,
            Some(b) => matches!(
                b,
                b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'&' | b')' | b'}' | b']'
            ),
            None => true,
        };
        if eq_count > 0 && delim_ok && (body_len >= 12 || eq_count == 2) {
            end += eq_count;
            i = end;
        }
        out.push(Span::new(start, end));
    }

    out
}

#[inline]
const fn is_token_body_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shannon_entropy_edge_and_exact_cases() {
        assert!((shannon_entropy(b"") - 0.0).abs() < f64::EPSILON);
        assert!((shannon_entropy(b"aaaaaaaaaa") - 0.0).abs() < f64::EPSILON);
        // 2 equiprobable symbols -> 1.0 bit/byte
        assert!((shannon_entropy(b"abababab") - 1.0).abs() < 1e-12);
        // 16 equiprobable hex symbols -> 4.0 bits/byte
        assert!((shannon_entropy(b"0123456789abcdef") - 4.0).abs() < 1e-12);
    }

    #[test]
    fn uuid_sri_git_sha_and_path_filters() {
        assert!(is_uuid("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!is_uuid("550e8400-e29b-41d4-a716-44665544000z"));
        assert!(is_sri_or_prefixed_hash("sha512-abcdef0123456789+/=="));
        assert!(is_sri_or_prefixed_hash("SHA256:0123456789abcdef"));
        assert!(is_git_sha("e3b0c44298fc1c149afbf4c8996fb92427ae41e4"));
        assert!(!is_git_sha("e3b0c44298fc1c149afbf4c8996fb92427ae41E4"));
        assert!(looks_like_path_or_url("/usr/local/bin/agentwall"));
        assert!(looks_like_path_or_url("crates/agentwall-redact/src/lib.rs"));
        assert!(looks_like_path_or_url("https://example.com/docs/path"));
        assert!(!looks_like_path_or_url("Ab9xKm2pQr7vTz4wLn8yHc5dJf3g"));
    }

    #[test]
    fn candidate_token_scanner_splits_assignments_and_keeps_base64_padding() {
        let input = "secret=AbCdEfGhIjKlMnOpQrStUvWx== other=\"1234567890\"";
        let spans = scan_candidate_tokens(input);
        let tokens: Vec<&str> = spans.iter().map(|s| &input[s.start..s.end]).collect();
        assert_eq!(
            tokens,
            vec![
                "secret",
                "AbCdEfGhIjKlMnOpQrStUvWx==",
                "other",
                "1234567890"
            ]
        );
    }

    #[test]
    fn assignment_context_stops_at_masked_redaction_token() {
        let input = "password=[REDACTED:JWT:01234567] AbCdEfGhIjKlMnOpQrStUvWxYz";
        let cue = Span::new(0, 8);
        let masked = Span::new(9, 32);
        let token_start = 33;
        assert!(!has_preceding_assignment_context(
            input,
            token_start,
            64,
            &[cue],
            &[masked]
        ));
    }
}
