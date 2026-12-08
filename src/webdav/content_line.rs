//! Shared RFC 5545 (iCalendar) and RFC 6350/2426 (vCard) content-line helpers.

/// Maximum byte length buffered for a single unfolded content line (512 KiB).
///
/// Prevents multi-megabyte inline binary properties (`PHOTO`, `ATTACH`, `KEY`) from
/// amplifying memory usage during line unfolding while preserving large `DESCRIPTION`/`NOTE` text.
pub(crate) const MAX_UNFOLDED_LINE_BYTES: usize = 512 * 1024;

/// Streams RFC 5545 / RFC 6350 unfolded lines to `on_line` using a single reusable buffer.
///
/// Strips an optional leading UTF-8 BOM (`\u{FEFF}`) and caps any individual unfolded line
/// at [`MAX_UNFOLDED_LINE_BYTES`] while continuing to absorb folded continuation lines cleanly.
pub(crate) fn for_each_unfolded_line(raw: &str, mut on_line: impl FnMut(&str)) {
    let input = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut current = String::new();
    let mut has_line = false;
    let mut line_capped = false;

    for part in input.split('\n') {
        let trimmed_cr = part.strip_suffix('\r').unwrap_or(part);
        if let Some(cont) = trimmed_cr
            .strip_prefix(' ')
            .or_else(|| trimmed_cr.strip_prefix('\t'))
        {
            if has_line && !line_capped {
                line_capped = push_bounded(&mut current, cont, MAX_UNFOLDED_LINE_BYTES);
            }
            continue;
        }
        if has_line {
            on_line(&current);
            current.clear();
            has_line = false;
            line_capped = false;
        }
        if !trimmed_cr.is_empty() {
            line_capped = push_bounded(&mut current, trimmed_cr, MAX_UNFOLDED_LINE_BYTES);
            has_line = true;
        }
    }

    if has_line {
        on_line(&current);
    }
}

/// Splits an RFC 5545 / RFC 6350 content line into `(property_name, params, value)`,
/// respecting double-quoted parameter values that may contain `:` or `;`.
pub(crate) fn split_content_line(line: &str) -> Option<(&str, Vec<&str>, &str)> {
    let mut in_quotes = false;
    let mut colon_idx = None;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let idx = colon_idx?;
    let key_part = &line[..idx];
    let value = &line[idx + 1..];

    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    in_quotes = false;
    for (i, ch) in key_part.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                segments.push(&key_part[seg_start..i]);
                seg_start = i + 1;
            }
            _ => {}
        }
    }
    segments.push(&key_part[seg_start..]);

    let prop_name = segments.first()?.trim();
    if prop_name.is_empty() {
        return None;
    }
    let params = segments.into_iter().skip(1).collect();
    Some((prop_name, params, value))
}

/// Finds a parameter by ASCII case-insensitive name and returns its trimmed, unquoted value.
pub(crate) fn find_param<'a>(params: &[&'a str], target_name: &str) -> Option<&'a str> {
    params.iter().find_map(|p| {
        let (name, val) = p.split_once('=')?;
        if name.trim().eq_ignore_ascii_case(target_name) {
            Some(val.trim().trim_matches('"'))
        } else {
            None
        }
    })
}

/// Splits a structured iCalendar/vCard property value on unescaped `;` delimiters.
///
/// Correctly handles escaped semicolons (`\;`) and escaped backslashes preceding a
/// delimiter (`\\;`).
pub(crate) fn split_unescaped_semicolons(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            ';' => {
                out.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    out.push(&raw[start..]);
    out
}

/// Unescapes RFC 5545 / RFC 6350 text escapes (`\n`, `\N`, `\\`, `\,`, `\;`).
pub(crate) fn unescape_dav_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some('\\') | None => out.push('\\'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Zero-allocation ASCII case-insensitive prefix check.
pub(crate) fn starts_with_ignore_ascii_case(s: &str, ascii_prefix: &str) -> bool {
    s.as_bytes()
        .get(..ascii_prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(ascii_prefix.as_bytes()))
}

/// Zero-allocation ASCII case-insensitive prefix strip.
pub(crate) fn strip_prefix_ignore_ascii_case<'a>(
    s: &'a str,
    ascii_prefix: &str,
) -> Option<&'a str> {
    if starts_with_ignore_ascii_case(s, ascii_prefix) {
        s.get(ascii_prefix.len()..)
    } else {
        None
    }
}

fn push_bounded(buf: &mut String, piece: &str, max_bytes: usize) -> bool {
    let remaining = max_bytes.saturating_sub(buf.len());
    if piece.len() <= remaining {
        buf.push_str(piece);
        return false;
    }
    let mut end = 0usize;
    for (idx, ch) in piece.char_indices() {
        let next = idx + ch.len_utf8();
        if next > remaining {
            break;
        }
        end = next;
    }
    buf.push_str(&piece[..end]);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfolds_bom_and_folded_lines_with_cap() {
        let raw = "\u{FEFF}BEGIN:VCARD\r\nFN:Ada\r\n Lovelace\r\n\tJr.\r\nEND:VCARD\r\n";
        let mut lines = Vec::new();
        for_each_unfolded_line(raw, |l| lines.push(l.to_string()));
        assert_eq!(lines, vec!["BEGIN:VCARD", "FN:AdaLovelaceJr.", "END:VCARD"]);
    }

    #[test]
    fn splits_quoted_colons_and_semicolons_per_rfc5545() {
        let line = r#"DTSTART;TZID="(UTC-06:00) Central; Time":20261208T093000"#;
        let (name, params, val) = split_content_line(line).expect("split");
        assert_eq!(name, "DTSTART");
        assert_eq!(params, vec![r#"TZID="(UTC-06:00) Central; Time""#]);
        assert_eq!(val, "20261208T093000");
        assert_eq!(
            find_param(&params, "tzid"),
            Some("(UTC-06:00) Central; Time")
        );
    }

    #[test]
    fn splits_unescaped_semicolons_preserving_escaped_delimiters() {
        assert_eq!(
            split_unescaped_semicolons(r"Smith\; Sons;R&D\\;East;"),
            vec![r"Smith\; Sons", r"R&D\\", "East", ""]
        );
    }
}
