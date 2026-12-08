//! RFC 3501 §5.1.3 Modified UTF-7 codec for IMAP mailbox names when `UTF8=ACCEPT` is not active.

const MUTF7_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// Encodes a UTF-8 mailbox name into RFC 3501 §5.1.3 Modified UTF-7 (7-bit US-ASCII).
#[must_use]
pub(crate) fn encode_mutf7(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut shifted_utf16_bytes: Vec<u8> = Vec::new();

    for ch in input.chars() {
        if is_printable_mutf7_ascii(ch) {
            flush_shifted(&mut out, &mut shifted_utf16_bytes);
            if ch == '&' {
                out.push_str("&-");
            } else {
                out.push(ch);
            }
        } else {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                shifted_utf16_bytes.extend_from_slice(&unit.to_be_bytes());
            }
        }
    }
    flush_shifted(&mut out, &mut shifted_utf16_bytes);
    out
}

/// Decodes an RFC 3501 §5.1.3 Modified UTF-7 mailbox name into UTF-8.
///
/// Returns `None` if the input is not valid 7-bit Modified UTF-7 (for instance, if a server
/// sent raw UTF-8 or malformed `&` sequences), allowing callers to fall back to the raw string.
#[must_use]
pub(crate) fn decode_mutf7(input: &str) -> Option<String> {
    if !input.is_ascii() {
        return None;
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;

    while idx < bytes.len() {
        let b = bytes[idx];
        if b != b'&' {
            out.push(char::from(b));
            idx += 1;
            continue;
        }

        // Shift sequence begins at `&` and must end with `-`.
        let start = idx + 1;
        let rel_end = bytes[start..].iter().position(|&c| c == b'-')?;
        let end = start + rel_end;
        if start == end {
            // `&-` encodes a literal ampersand.
            out.push('&');
        } else {
            decode_modified_base64_utf16(&bytes[start..end], &mut out)?;
        }
        idx = end + 1;
    }

    Some(out)
}

const fn is_printable_mutf7_ascii(ch: char) -> bool {
    let code = ch as u32;
    code >= 0x20 && code <= 0x7E
}

fn flush_shifted(out: &mut String, utf16_bytes: &mut Vec<u8>) {
    if utf16_bytes.is_empty() {
        return;
    }
    out.push('&');
    let mut acc = 0u32;
    let mut bits = 0u8;
    for &b in utf16_bytes.iter() {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            let idx = ((acc >> bits) & 0x3F) as usize;
            out.push(char::from(MUTF7_ALPHABET[idx]));
        }
    }
    if bits > 0 {
        let idx = ((acc << (6 - bits)) & 0x3F) as usize;
        out.push(char::from(MUTF7_ALPHABET[idx]));
    }
    out.push('-');
    utf16_bytes.clear();
}

fn decode_modified_base64_utf16(encoded: &[u8], out: &mut String) -> Option<()> {
    if encoded.len() % 4 == 1 {
        return None;
    }

    let mut raw = Vec::with_capacity((encoded.len() * 3) / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;

    for &b in encoded {
        let sextet = decode_sextet(b)?;
        acc = (acc << 6) | u32::from(sextet);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            raw.push(((acc >> bits) & 0xFF) as u8);
        }
    }

    // Any leftover padding bits must be zero, and UTF-16BE requires a non-empty even byte count.
    if (bits > 0 && (acc & ((1u32 << bits) - 1)) != 0)
        || raw.is_empty()
        || !raw.len().is_multiple_of(2)
    {
        return None;
    }

    let (pairs, _) = raw.as_chunks::<2>();
    let units = pairs.iter().map(|&pair| u16::from_be_bytes(pair));
    for decoded in char::decode_utf16(units) {
        out.push(decoded.ok()?);
    }
    Some(())
}

const fn decode_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b',' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_rfc3501_examples_and_surrogate_pairs() {
        let cases = [
            ("INBOX", "INBOX"),
            ("R&D", "R&-D"),
            ("&", "&-"),
            ("&&", "&-&-"),
            ("Büro", "B&APw-ro"),
            ("Entwürfe", "Entw&APw-rfe"),
            ("日本語", "&ZeVnLIqe-"),
            ("~peter/mail/日本語/台北", "~peter/mail/&ZeVnLIqe-/&U,BTFw-"),
            ("Mail/🚀", "Mail/&2D3egA-"),
            ("ü&", "&APw-&-"),
            ("&ü", "&-&APw-"),
        ];

        for (utf8, expected_mutf7) in cases {
            let encoded = encode_mutf7(utf8);
            assert_eq!(encoded, expected_mutf7, "encode({utf8:?})");
            assert!(encoded.is_ascii(), "encoded MUTF-7 must be 7-bit ASCII");
            let decoded = decode_mutf7(&encoded).expect("valid MUTF-7 must decode");
            assert_eq!(decoded, utf8, "round-trip({utf8:?})");
        }
    }

    #[test]
    fn rejects_malformed_mutf7_so_callers_can_fall_back() {
        assert_eq!(decode_mutf7("R&D"), None);
        assert_eq!(decode_mutf7("A&B-C"), None);
        assert_eq!(decode_mutf7("&AP/-"), None); // '/' instead of ','
        assert_eq!(decode_mutf7("&APw=-"), None); // '=' padding forbidden
        assert_eq!(decode_mutf7("&2D0-"), None); // unpaired high surrogate U+D83D
        assert_eq!(decode_mutf7("Büro"), None); // raw non-ASCII bytes
    }
}
