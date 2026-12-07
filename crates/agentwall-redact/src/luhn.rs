//! Deterministic payment card PAN validation (Luhn mod-10 + IIN/BIN prefix checks).

/// Minimum valid payment card PAN digit count (ISO/IEC 7812).
pub const MIN_PAN_DIGITS: usize = 13;

/// Maximum valid payment card PAN digit count (ISO/IEC 7812).
pub const MAX_PAN_DIGITS: usize = 19;

/// Verifies the Luhn mod-10 checksum over a slice of decimal digit values (`0..=9`).
///
/// Returns `false` if `digits` is empty or contains any byte greater than `9`.
pub fn luhn_checksum_valid(digits: &[u8]) -> bool {
    if digits.is_empty() {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        if d > 9 {
            return false;
        }
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum % 10 == 0
}

/// Validates whether `candidate` is a syntactically valid, Luhn-verified PAN.
///
/// Strips allowed uniform separators (`'-'` or `' '`), requires 13–19 ASCII digits,
/// rejects all-identical digit strings (e.g., `0000000000000000`), rejects mixed,
/// leading, trailing, or consecutive separators, and verifies the Luhn mod-10 checksum.
pub fn is_valid_pan(candidate: &str) -> bool {
    extract_pan_digits(candidate).is_some_and(|digits| validate_digits(&digits))
}

/// Validates `candidate` with [`is_valid_pan`] AND verifies that its leading IIN/BIN
/// prefix and digit length match a recognized major payment card network
/// (Visa, Mastercard, Amex, Discover, JCB, Diners Club, or `UnionPay`).
///
/// Used by the built-in redactor to suppress false positives on random 13–19 digit
/// numeric identifiers such as Unix millisecond timestamps (`17...`).
pub fn is_known_iin_pan(candidate: &str) -> bool {
    extract_pan_digits(candidate)
        .is_some_and(|digits| validate_digits(&digits) && is_known_card_network(&digits))
}

/// Checks whether a slice of decimal digits (`0..=9`) matches a known card network
/// IIN/BIN prefix and expected PAN length (`ADR-0001`).
pub fn is_known_card_network(digits: &[u8]) -> bool {
    let len = digits.len();
    if !(MIN_PAN_DIGITS..=MAX_PAN_DIGITS).contains(&len) {
        return false;
    }
    let p1 = digits[0];
    let p2 = prefix_num(digits, 2);
    let p3 = prefix_num(digits, 3);
    let p4 = prefix_num(digits, 4);
    let p6 = prefix_num(digits, 6);

    // Visa: starts with 4, length 13, 16, or 19
    if p1 == 4 && matches!(len, 13 | 16 | 19) {
        return true;
    }
    // Mastercard: 51..=55 or 2221..=2720, length 16
    if len == 16 && ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) {
        return true;
    }
    // American Express: 34 or 37, length 15
    if len == 15 && matches!(p2, 34 | 37) {
        return true;
    }
    // Discover: 6011, 644..=649, 65, 622126..=622925, length 16..=19
    if (16..=19).contains(&len)
        && (p4 == 6011
            || (644..=649).contains(&p3)
            || p2 == 65
            || (622_126..=622_925).contains(&p6))
    {
        return true;
    }
    // JCB: 3528..=3589, length 16..=19
    if (16..=19).contains(&len) && (3528..=3589).contains(&p4) {
        return true;
    }
    // Diners Club: 300..=305, 3095, 36, 38..=39, length 14..=19
    if (14..=19).contains(&len)
        && ((300..=305).contains(&p3) || p4 == 3095 || p2 == 36 || matches!(p2, 38 | 39))
    {
        return true;
    }
    // UnionPay: 62, length 16..=19
    if (16..=19).contains(&len) && p2 == 62 {
        return true;
    }

    false
}

fn validate_digits(digits: &[u8]) -> bool {
    if !(MIN_PAN_DIGITS..=MAX_PAN_DIGITS).contains(&digits.len()) {
        return false;
    }
    // Reject degenerate all-identical digit strings (e.g., 0000000000000000).
    let first = digits[0];
    if digits.iter().all(|&d| d == first) {
        return false;
    }
    luhn_checksum_valid(digits)
}

fn extract_pan_digits(candidate: &str) -> Option<Vec<u8>> {
    let bytes = candidate.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut digits = Vec::with_capacity(MAX_PAN_DIGITS);
    let mut separator: Option<u8> = None;
    let mut prev_was_sep = true; // Reject leading separator.

    for &b in bytes {
        if b.is_ascii_digit() {
            if digits.len() >= MAX_PAN_DIGITS {
                return None;
            }
            digits.push(b - b'0');
            prev_was_sep = false;
        } else if b == b'-' || b == b' ' {
            if prev_was_sep {
                return None;
            }
            if let Some(existing) = separator {
                if existing != b {
                    return None;
                }
            } else {
                separator = Some(b);
            }
            prev_was_sep = true;
        } else {
            return None;
        }
    }

    if prev_was_sep {
        return None; // Reject trailing separator.
    }
    Some(digits)
}

fn prefix_num(digits: &[u8], count: usize) -> u32 {
    let mut acc = 0u32;
    for &d in digits.iter().take(count) {
        acc = acc * 10 + u32::from(d);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_synthetic_pans_and_uniform_separators() {
        // Standard Visa, Mastercard, Amex, Discover test numbers (assembled to avoid raw patterns).
        let visa = ["4111", "1111", "1111", "1111"].join("");
        let visa_dash = ["4111", "1111", "1111", "1111"].join("-");
        let visa_space = ["4111", "1111", "1111", "1111"].join(" ");
        let mc = ["5500", "0000", "0000", "0004"].join("-");
        let mc_2series = ["2223", "0000", "4840", "0011"].join("");
        let amex = ["3782", "822463", "10005"].join("-");
        let discover = ["6011", "1111", "1111", "1117"].join(" ");
        let jcb = ["3530", "1113", "3330", "0000"].join("");

        for pan in [
            visa, visa_dash, visa_space, mc, mc_2series, amex, discover, jcb,
        ] {
            assert!(is_valid_pan(&pan), "expected valid PAN: {pan}");
            assert!(is_known_iin_pan(&pan), "expected known IIN PAN: {pan}");
        }
    }

    #[test]
    fn rejects_invalid_checksums_repeated_digits_and_bad_separators() {
        assert!(!is_valid_pan("4111-1111-1111-1112")); // bad check digit
        assert!(!is_valid_pan("0000000000000000")); // repeated zeros
        assert!(!is_valid_pan("4444444444444444")); // repeated 4s (even if Luhn failed)
        assert!(!is_valid_pan("9999999999999999")); // repeated 9s
        assert!(!is_valid_pan("222222222222222")); // repeated 2s (15 digits: Luhn sum = 30 -> 0!)
        assert!(!is_valid_pan("4111-1111 1111-1111")); // mixed separators
        assert!(!is_valid_pan("-4111-1111-1111-1111")); // leading separator
        assert!(!is_valid_pan("4111-1111-1111-1111-")); // trailing separator
        assert!(!is_valid_pan("4111--1111-1111-1111")); // double separator
        assert!(!is_valid_pan("411111111111")); // 12 digits (too short)
        assert!(!is_valid_pan("41111111111111111111")); // 20 digits (too long)
        assert!(!is_valid_pan("4111-1111-1111-111a")); // non-digit
    }

    #[test]
    fn suppresses_unix_millisecond_timestamps_via_iin_table() {
        // 1700000000004 is a 13-digit Unix ms timestamp (starts with 17).
        // Compute a Luhn-valid 13-digit timestamp starting with 170000000000.
        let mut ts = [1, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for check in 0..=9 {
            ts[12] = check;
            if luhn_checksum_valid(&ts) {
                break;
            }
        }
        let s: String = ts.iter().map(|d| (b'0' + d) as char).collect();
        assert!(is_valid_pan(&s));
        assert!(!is_known_iin_pan(&s));
    }
}
