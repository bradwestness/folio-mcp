//! O(1)-memory validators for IMAP `DataLine` and `[resp-text-code]` framing.
//!
//! Protects `async-imap` / `imap-proto` against remote panics and stack overflows:
//! - rejects `INTERNALDATE NIL` (case-insensitive) on `DataLine` frames, preventing
//!   `imap-proto`'s `Option::unwrap()` panic in `msg_att_internal_date`;
//! - caps parenthesis nesting depth (`MAX_IMAP_PAREN_DEPTH`) on both `DataLine` and
//!   `[resp-text-code]` frames, preventing unbounded recursion stack-overflow aborts
//!   in `BodyStructure::parse` and `BodyExtension::parse`.

use std::io;

/// Maximum permitted parenthesis nesting depth on IMAP framing lines.
///
/// Legitimate IMAP responses (`FETCH`, `LIST`, `ENVELOPE`, `BODYSTRUCTURE`,
/// `BADCHARSET`, `PERMANENTFLAGS`) never approach 64 nested levels, whereas
/// `imap-proto`'s recursive `BodyStructure::parse` / `BodyExtension::parse` can
/// exhaust thread stacks on deeper nesting.
pub(super) const MAX_IMAP_PAREN_DEPTH: u16 = 64;

const INTERNALDATE_NIL_PATTERN: &[u8; 16] = b"INTERNALDATE NIL";
const NO_BOUNDARY: u8 = u8::MAX;

fn paren_depth_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "IMAP response exceeded maximum parenthesis nesting depth",
    )
}

/// O(1)-memory quote and parenthesis nesting tracker inside `[resp-text-code]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RespCodeState {
    paren_depth: u16,
    in_quote: bool,
    quote_escape: bool,
}

impl RespCodeState {
    pub(super) const fn new() -> Self {
        Self {
            paren_depth: 0,
            in_quote: false,
            quote_escape: false,
        }
    }

    /// Feeds one byte inside `[resp-text-code]`. Returns `Ok(true)` when the closing
    /// `]` at depth 0 is reached, or `Ok(false)` to stay inside `[resp-text-code]`.
    pub(super) fn feed(&mut self, byte: u8) -> io::Result<bool> {
        if self.in_quote {
            let escaped = self.quote_escape;
            self.in_quote = escaped || byte != b'"';
            self.quote_escape = !escaped && byte == b'\\';
            return Ok(false);
        }
        match byte {
            b'"' if self.paren_depth > 0 => {
                self.in_quote = true;
                self.quote_escape = false;
            }
            b'(' => {
                if self.paren_depth >= MAX_IMAP_PAREN_DEPTH {
                    return Err(paren_depth_err());
                }
                self.paren_depth += 1;
            }
            b')' => {
                self.paren_depth = self.paren_depth.saturating_sub(1);
            }
            b']' if self.paren_depth == 0 => return Ok(true),
            _ => {}
        }
        Ok(false)
    }
}

fn internaldate_nil_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "IMAP FETCH INTERNALDATE must not be NIL",
    )
}

fn unterminated_quote_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "IMAP response contains invalid or unterminated quoted string",
    )
}

/// O(1)-memory scanner for non-status, non-metadata IMAP data lines (`* 1 FETCH ...`,
/// `* LIST ...`, etc.). Tracks quoted strings, parenthesis nesting depth, and
/// `INTERNALDATE NIL` tokens while defending against quote-parity desyncs in
/// `imap-proto`'s `msg_att_unknown` fallback parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DataLineState {
    paren_depth: u16,
    in_quote: bool,
    quote_escape: bool,
    /// Set once a `)` or invalid backslash escape occurs inside quotes on a line,
    /// where `imap-proto`'s `msg_att_unknown` can desync quote parity. While set,
    /// `suspect_paren_depth` and `suspect_internaldate_pos` continue monitoring
    /// subsequent bytes regardless of quote state until CRLF.
    quote_desync_possible: bool,
    suspect_paren_depth: u16,
    internaldate_pos: u8,
    suspect_internaldate_pos: u8,
}

impl DataLineState {
    pub(super) const fn new() -> Self {
        Self {
            paren_depth: 0,
            in_quote: false,
            quote_escape: false,
            quote_desync_possible: false,
            suspect_paren_depth: 0,
            internaldate_pos: NO_BOUNDARY,
            suspect_internaldate_pos: NO_BOUNDARY,
        }
    }

    /// Resets token boundary tracking after skipping a literal payload (`{N}\r\n...`).
    pub(super) const fn on_literal_end(&mut self) {
        self.internaldate_pos = NO_BOUNDARY;
        self.suspect_internaldate_pos = NO_BOUNDARY;
    }

    /// Validates that no quoted string remained unterminated at end-of-line.
    pub(super) fn finish_line(self) -> io::Result<()> {
        if self.in_quote {
            return Err(unterminated_quote_err());
        }
        Ok(())
    }

    /// Inspects a single non-literal framing byte on a `DataLine`.
    pub(super) fn feed(&mut self, byte: u8) -> io::Result<()> {
        if self.in_quote {
            return self.feed_in_quote(byte);
        }
        self.feed_unquoted(byte)
    }

    fn feed_in_quote(&mut self, byte: u8) -> io::Result<()> {
        // RFC 3501 §9 `QUOTED-CHAR` forbids NUL, CR, and LF; rejecting them here
        // prevents `imap-proto`'s `msg_att_unknown` from backtracking past `"`.
        if byte == 0 || byte == b'\r' || byte == b'\n' {
            return Err(unterminated_quote_err());
        }

        if self.quote_escape {
            self.quote_escape = false;
            if byte == b'\\' || byte == b'"' {
                if self.quote_desync_possible {
                    self.feed_suspect(byte)?;
                }
                return Ok(());
            }
            // Invalid backslash escape: `imap-proto::core::quoted` aborts immediately
            // and `msg_att_unknown` falls back to bare tokens. Exit quote mode and
            // engage sticky desync monitoring for the remainder of this line.
            self.in_quote = false;
            self.enable_desync_monitor(self.paren_depth);
            return self.feed_unquoted(byte);
        }

        match byte {
            b'\\' => {
                self.quote_escape = true;
                if self.quote_desync_possible {
                    self.feed_suspect(byte)?;
                }
                Ok(())
            }
            b'"' => {
                self.in_quote = false;
                self.internaldate_pos = NO_BOUNDARY;
                if self.quote_desync_possible {
                    self.feed_suspect(byte)?;
                }
                Ok(())
            }
            b')' if self.paren_depth > 0 && !self.quote_desync_possible => {
                // `msg_att_unknown` matches `(` ... `)` without respecting `"`, so
                // `("x)` can leave `imap-proto` outside quotes while `in_quote` is true.
                self.enable_desync_monitor(self.paren_depth.saturating_sub(1));
                Ok(())
            }
            _ => {
                if self.quote_desync_possible {
                    self.feed_suspect(byte)?;
                }
                Ok(())
            }
        }
    }

    fn feed_unquoted(&mut self, byte: u8) -> io::Result<()> {
        if self.quote_desync_possible {
            self.feed_suspect(byte)?;
        }

        match byte {
            b'"' => {
                self.in_quote = true;
                self.quote_escape = false;
                self.internaldate_pos = NO_BOUNDARY;
                Ok(())
            }
            b'(' => {
                if self.paren_depth >= MAX_IMAP_PAREN_DEPTH {
                    return Err(paren_depth_err());
                }
                self.paren_depth += 1;
                self.internaldate_pos = 0;
                Ok(())
            }
            b')' => {
                self.paren_depth = self.paren_depth.saturating_sub(1);
                self.internaldate_pos = NO_BOUNDARY;
                Ok(())
            }
            _ => {
                self.internaldate_pos = advance_internaldate_pos(self.internaldate_pos, byte)?;
                Ok(())
            }
        }
    }

    const fn enable_desync_monitor(&mut self, initial_depth: u16) {
        if !self.quote_desync_possible {
            self.quote_desync_possible = true;
            self.suspect_paren_depth = initial_depth;
            self.suspect_internaldate_pos = NO_BOUNDARY;
        }
    }

    fn feed_suspect(&mut self, byte: u8) -> io::Result<()> {
        match byte {
            b'(' => {
                if self.suspect_paren_depth >= MAX_IMAP_PAREN_DEPTH {
                    return Err(paren_depth_err());
                }
                self.suspect_paren_depth += 1;
                self.suspect_internaldate_pos = 0;
                Ok(())
            }
            b')' => {
                self.suspect_paren_depth = self.suspect_paren_depth.saturating_sub(1);
                self.suspect_internaldate_pos = NO_BOUNDARY;
                Ok(())
            }
            _ => {
                self.suspect_internaldate_pos =
                    advance_internaldate_pos(self.suspect_internaldate_pos, byte)?;
                Ok(())
            }
        }
    }
}

/// KMP-complete O(1) prefix matcher for `INTERNALDATE NIL` (ASCII case-insensitive)
/// anchored after `(` or ` `. Rejects immediately upon matching the `L` of `NIL`,
/// matching `imap-proto`'s `tag_no_case("NIL")` which does not check trailing delimiters.
fn advance_internaldate_pos(pos: u8, byte: u8) -> io::Result<u8> {
    if pos < 16 && byte.eq_ignore_ascii_case(&INTERNALDATE_NIL_PATTERN[usize::from(pos)]) {
        if pos == 15 {
            return Err(internaldate_nil_err());
        }
        return Ok(pos + 1);
    }

    // Index 12 is the sole space boundary inside `INTERNALDATE NIL`; when expecting
    // `N` at index 13, an `I`/`i` begins a fresh `INTERNALDATE` token immediately.
    if pos == 13 && byte.eq_ignore_ascii_case(&b'I') {
        return Ok(1);
    }
    if byte == b'(' || byte == b' ' {
        return Ok(0);
    }
    Ok(NO_BOUNDARY)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_data_line(bytes: &[u8]) -> io::Result<()> {
        let mut state = DataLineState::new();
        for &b in bytes {
            state.feed(b)?;
        }
        state.finish_line()
    }

    #[test]
    fn data_line_rejects_internaldate_nil_variants_and_desync_bypasses() {
        let bad: &[&[u8]] = &[
            b"1 FETCH (INTERNALDATE NIL)",
            b"1 FETCH (UID 1 internaldate nil)",
            b"1 FETCH (UID 1 InternalDate NiLfoo)",
            b"1 FETCH (FOO INTERNALDATE INTERNALDATE NIL)",
            b"1 FETCH (FOO \"\\a INTERNALDATE NIL)",
            b"1 FETCH (FOO (\"x) INTERNALDATE NIL)",
            b"1 FETCH (FOO (\"x) BAR \"y\" INTERNALDATE NIL)",
            b"1 FETCH (FOO \"x INTERNALDATE NIL)",
            b"1 FETCH (FOO \"x\nINTERNALDATE NIL)",
        ];
        for case in bad {
            assert!(
                run_data_line(case).is_err(),
                "expected rejection for {:?}",
                String::from_utf8_lossy(case)
            );
        }
    }

    #[test]
    fn data_line_allows_valid_internaldate_quoted_text_and_header_fields() {
        let ok: &[&[u8]] = &[
            b"1 FETCH (INTERNALDATE \"17-Jul-1996 02:44:25 -0700\")",
            b"1 FETCH (ENVELOPE (\"Date\" \"INTERNALDATE NIL\"))",
            b"1 FETCH (ENVELOPE (\"Date\" \"Re: (notes) ok\" \"hello\"))",
            b"1 FETCH (UID 1 BODY[HEADER.FIELDS (INTERNALDATE)] NIL)",
            b"1 FETCH (UID 1 BODY[HEADER.FIELDS (FROM INTERNALDATE)] NIL)",
            b"1 FETCH (XINTERNALDATE NIL)",
        ];
        for case in ok {
            run_data_line(case).unwrap_or_else(|err| {
                panic!(
                    "expected valid DataLine {:?}, got {err}",
                    String::from_utf8_lossy(case)
                )
            });
        }
    }

    #[test]
    fn data_line_enforces_paren_depth_and_permits_quoted_parens() {
        let exact = format!("1 FETCH {}", "(".repeat(usize::from(MAX_IMAP_PAREN_DEPTH)));
        assert!(run_data_line(exact.as_bytes()).is_ok());

        let too_deep = format!(
            "1 FETCH {}",
            "(".repeat(usize::from(MAX_IMAP_PAREN_DEPTH) + 1)
        );
        let err = run_data_line(too_deep.as_bytes()).expect_err("depth 65 must fail");
        assert!(err.to_string().contains("parenthesis nesting depth"));

        // Properly quoted parentheses must not count toward nesting depth.
        let quoted_parens = format!("LIST () \"/\" \"{}\"", "(".repeat(120));
        assert!(run_data_line(quoted_parens.as_bytes()).is_ok());

        // Quote-desync bypass attempts (`("x)` and `"\a`) must still enforce the cap.
        let desync1 = format!(
            "1 FETCH (FOO (\"x) BODYSTRUCTURE {}",
            "(".repeat(usize::from(MAX_IMAP_PAREN_DEPTH) + 2)
        );
        assert!(run_data_line(desync1.as_bytes()).is_err());

        let desync2 = format!(
            "1 FETCH (FOO (\"x) BAR \"y\" BODYSTRUCTURE {}",
            "(".repeat(usize::from(MAX_IMAP_PAREN_DEPTH) + 2)
        );
        assert!(run_data_line(desync2.as_bytes()).is_err());

        let desync3 = format!(
            "1 FETCH (FOO \"\\a BODYSTRUCTURE {}",
            "(".repeat(usize::from(MAX_IMAP_PAREN_DEPTH) + 2)
        );
        assert!(run_data_line(desync3.as_bytes()).is_err());
    }
}
