//! Terminal escape sequence and invisible-Unicode sanitizer (`INV-10`, `TM-07`).
//!
//! Strips all ANSI/VT100/ECMA-48 escape sequences (CSI, OSC, DCS, APC, PM, SOS, nF/2-byte ESC,
//! and bare `ESC`), 8-bit C1 control sequences, disallowed C0/C1/DEL control bytes (including
//! bare `\r` carriage-return overwrite spoofing), Unicode `BiDi` overrides/isolates/marks, and
//! zero-width / Unicode Tag characters before any untrusted string can reach `ratatui`.
//!
//! Executes in guaranteed worst-case linear time $O(n)$ with memory bounded to $O(\text{max\_bytes})$.

use std::fmt::Write as _;

/// Result of sanitizing untrusted text for controlling-TTY rendering (`INV-10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedPreview {
    /// Sanitized, bounded UTF-8 text safe to render in `ratatui`.
    pub text: String,
    /// Number of sanitized UTF-8 bytes omitted due to `max_bytes` truncation (`0` if not truncated).
    pub truncated_bytes: usize,
    /// Total count of stripped escape sequences, disallowed control characters, `BiDi` controls,
    /// and invisible/Tag Unicode characters.
    pub stripped_sequences: usize,
}

/// Sanitizes untrusted text for safe terminal display (`INV-10`, `TM-07`).
///
/// When `strip_escapes` is `true`, strips all:
/// - ANSI CSI (`\x1b[` ... final byte `0x40..=0x7E`) and 8-bit C1 CSI (`U+009B`)
/// - OSC (`\x1b]` ... BEL `\x07` / ST `\x1b\\` / C1 ST `U+009C`) and 8-bit C1 OSC (`U+009D`)
/// - DCS, APC, PM, and SOS (`\x1bP`, `\x1b_`, `\x1b^`, `\x1bX` ... ST, plus C1 equivalents
///   `U+0090`, `U+0098`, `U+009E`, `U+009F`)
/// - Remaining nF / 2-byte ESC sequences and bare `\x1b`
/// - C0 (`0x00..=0x1F`, `0x7F`) and C1 (`U+0080..=U+009F`) controls, preserving `\n`, collapsing
///   `\r\n` to `\n`, expanding `\t` to 4 spaces, and stripping bare `\r`
/// - Unicode `BiDi` overrides, isolates, and directional marks (`U+202A..=U+202E`,
///   `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`)
/// - Zero-width and invisible Unicode Tag characters (`U+200B..=U+200D`, `U+2060`, `U+FEFF`,
///   `U+E0000..=U+E007F`).
///
/// Enforces UTF-8-char-boundary-safe truncation to `max_bytes`, appending
/// `\n... [truncated N bytes]` whenever sanitized content exceeds `max_bytes`.
pub fn sanitize_terminal_text(
    input: &str,
    max_bytes: usize,
    strip_escapes: bool,
) -> SanitizedPreview {
    let initial_cap = input.len().min(max_bytes).min(64 * 1024);
    let mut out = String::with_capacity(initial_cap);
    let mut truncated_bytes = 0usize;
    let mut stripped_sequences = 0usize;

    if !strip_escapes {
        for ch in input.chars() {
            push_bounded(&mut out, max_bytes, &mut truncated_bytes, ch);
        }
        append_truncation_suffix(&mut out, truncated_bytes);
        return SanitizedPreview {
            text: out,
            truncated_bytes,
            stripped_sequences: 0,
        };
    }

    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(ch) = input[i..].chars().next() else {
            break;
        };

        if ch == '\x1b' {
            stripped_sequences = stripped_sequences.saturating_add(1);
            i = advance_escape_sequence(input, i);
            continue;
        }

        if ch == '\u{009B}' {
            // 8-bit C1 CSI
            stripped_sequences = stripped_sequences.saturating_add(1);
            i = advance_csi_body(bytes, i + ch.len_utf8());
            continue;
        }

        if ch == '\u{009D}' {
            // 8-bit C1 OSC (terminated by BEL, 7-bit ST, or 8-bit C1 ST)
            stripped_sequences = stripped_sequences.saturating_add(1);
            i = advance_string_sequence(input, i + ch.len_utf8(), true);
            continue;
        }

        if matches!(ch, '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}') {
            // 8-bit C1 DCS / SOS / PM / APC (terminated by 7-bit ST or 8-bit C1 ST)
            stripped_sequences = stripped_sequences.saturating_add(1);
            i = advance_string_sequence(input, i + ch.len_utf8(), false);
            continue;
        }

        if ch == '\r' {
            if bytes.get(i + 1) == Some(&b'\n') {
                // Normal CRLF line ending -> collapse to LF without counting as spoofing.
                push_bounded(&mut out, max_bytes, &mut truncated_bytes, '\n');
                i += 2;
            } else {
                // Bare CR can overwrite preceding characters on the same line -> strip & count.
                stripped_sequences = stripped_sequences.saturating_add(1);
                i += 1;
            }
            continue;
        }

        if ch == '\n' {
            push_bounded(&mut out, max_bytes, &mut truncated_bytes, '\n');
            i += 1;
            continue;
        }

        if ch == '\t' {
            for _ in 0..4 {
                push_bounded(&mut out, max_bytes, &mut truncated_bytes, ' ');
            }
            i += 1;
            continue;
        }

        if is_disallowed_control_or_invisible(ch) {
            stripped_sequences = stripped_sequences.saturating_add(1);
            i += ch.len_utf8();
            continue;
        }

        push_bounded(&mut out, max_bytes, &mut truncated_bytes, ch);
        i += ch.len_utf8();
    }

    append_truncation_suffix(&mut out, truncated_bytes);

    SanitizedPreview {
        text: out,
        truncated_bytes,
        stripped_sequences,
    }
}

/// Sanitizes a single-line metadata value (e.g., server, target, rule ID, reason),
/// flattening embedded newlines into ASCII spaces so untrusted fields cannot forge
/// additional UI metadata rows.
pub(crate) fn sanitize_inline_text(
    input: &str,
    max_bytes: usize,
    strip_escapes: bool,
) -> SanitizedPreview {
    let mut preview = sanitize_terminal_text(input, max_bytes, strip_escapes);
    if preview.text.contains('\n') {
        preview.text = preview.text.replace('\n', " ");
    }
    preview
}

/// Advances past an `ESC` (`0x1B`) sequence starting at byte index `esc_pos`.
///
/// Always returns a valid UTF-8 char boundary strictly greater than `esc_pos`.
fn advance_escape_sequence(input: &str, esc_pos: usize) -> usize {
    let bytes = input.as_bytes();
    let Some(&next) = bytes.get(esc_pos + 1) else {
        // Bare trailing ESC at EOF.
        return esc_pos + 1;
    };

    match next {
        b'[' => advance_csi_body(bytes, esc_pos + 2),
        b']' => advance_string_sequence(input, esc_pos + 2, true),
        b'P' | b'_' | b'^' | b'X' => advance_string_sequence(input, esc_pos + 2, false),
        0x20..=0x2F => {
            // ECMA-48 nF sequence: intermediate bytes `0x20..=0x2F` + final byte `0x30..=0x7E`.
            let mut j = esc_pos + 2;
            while j < bytes.len() && matches!(bytes[j], 0x20..=0x2F) {
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], 0x30..=0x7E) {
                j += 1;
            }
            j
        }
        0x30..=0x7E => {
            // Standard 2-byte ESC sequence (e.g., `\x1bc` RIS, `\x1b7`, `\x1b8`, `\x1bM`).
            esc_pos + 2
        }
        _ => {
            // Bare ESC followed by control byte (such as `\n` or another `\x1b`), DEL, or
            // non-ASCII UTF-8 leading byte: strip only the ESC byte so following bytes are
            // inspected on their own terms.
            esc_pos + 1
        }
    }
}

/// Consumes ECMA-48 CSI parameter (`0x30..=0x3F`), intermediate (`0x20..=0x2F`), and optional
/// final (`0x40..=0x7E`) ASCII bytes starting immediately after `\x1b[` or `U+009B`.
fn advance_csi_body(bytes: &[u8], mut j: usize) -> usize {
    while j < bytes.len() && matches!(bytes[j], 0x30..=0x3F) {
        j += 1;
    }
    while j < bytes.len() && matches!(bytes[j], 0x20..=0x2F) {
        j += 1;
    }
    if j < bytes.len() && matches!(bytes[j], 0x40..=0x7E) {
        j += 1;
    }
    j
}

/// Scans an OSC / DCS / APC / PM / SOS control string starting at `start` (immediately after its
/// introducer) for a valid terminator:
/// - BEL (`\x07`) when `allow_bel == true` (OSC)
/// - 7-bit ST (`\x1b\\`)
/// - 8-bit C1 ST (`U+009C`)
/// - CAN (`\x18`) / SUB (`\x1A`) control-string abort bytes
///
/// If another escape or C1 sequence introducer is encountered first, or EOF is reached without
/// a terminator, returns `start` (stripping only the introducer) so:
/// 1. Worst-case scanning time stays strictly linear $O(n)$ even under repeated introducers.
/// 2. An attacker cannot hide trailing destructive command arguments behind an unclosed `\x1b]`.
fn advance_string_sequence(input: &str, start: usize, allow_bel: bool) -> usize {
    let bytes = input.as_bytes();
    let mut j = start;
    while j < bytes.len() {
        let Some(ch) = input[j..].chars().next() else {
            break;
        };
        if allow_bel && ch == '\x07' {
            return j + 1;
        }
        if ch == '\x18' || ch == '\x1A' {
            return j + 1;
        }
        if ch == '\x1b' {
            if bytes.get(j + 1) == Some(&b'\\') {
                return j + 2;
            }
            return start;
        }
        if ch == '\u{009C}' {
            return j + ch.len_utf8();
        }
        if matches!(
            ch,
            '\u{0090}' | '\u{0098}' | '\u{009B}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            return start;
        }
        j += ch.len_utf8();
    }
    start
}

/// Returns `true` for any disallowed control character, Unicode `BiDi` override/isolate/mark,
/// zero-width format character, or invisible Unicode Tag character (`INV-10`).
#[inline]
const fn is_disallowed_control_or_invisible(ch: char) -> bool {
    matches!(
        ch,
        // C0 controls (0x00..=0x1F) and DEL (0x7F)
        '\x00'..='\x1F'
        | '\x7F'
        // C1 controls (U+0080..=U+009F)
        | '\u{0080}'..='\u{009F}'
        // Unicode BiDi overrides, isolates, and directional marks
        | '\u{061C}'
        | '\u{200E}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2066}'..='\u{2069}'
        // Zero-width format characters and BOM
        | '\u{200B}'..='\u{200D}'
        | '\u{2060}'
        | '\u{FEFF}'
        // Invisible Unicode Tag characters
        | '\u{E0000}'..='\u{E007F}'
    )
}

#[inline]
fn push_bounded(out: &mut String, max_bytes: usize, truncated_bytes: &mut usize, ch: char) {
    let len = ch.len_utf8();
    if *truncated_bytes > 0 || out.len().saturating_add(len) > max_bytes {
        *truncated_bytes = truncated_bytes.saturating_add(len);
    } else {
        out.push(ch);
    }
}

fn append_truncation_suffix(out: &mut String, truncated_bytes: usize) {
    if truncated_bytes > 0 {
        let _ = write!(out, "\n... [truncated {truncated_bytes} bytes]");
    }
}
