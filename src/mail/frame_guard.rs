//! O(1)-memory IMAP wire-framing scanner for `BoundedReadStream`.
//!
//! Inspects raw IMAP server bytes before they reach `async-imap` / `imap-proto`:
//! - rejects oversized literal headers (`{N}\r\n`) on data lines, `* METADATA` lines,
//!   and inside `[resp-text-code]` (such as `[BADCHARSET ({536800000}\r\n`), preventing
//!   512 MiB pre-allocation;
//! - rejects non-ASCII bytes (`>= 0x80`) immediately after a `[resp-text-code]` closing `]`,
//!   preventing `imap-proto`'s `&s[1..]` UTF-8 char-boundary panic in `Outcome::parse`;
//! - rejects `INTERNALDATE NIL` on `DataLine` frames, preventing `imap-proto`'s
//!   `Option::unwrap()` panic in `msg_att_internal_date`;
//! - rejects invalid UTF-8 on `* METADATA` lines and their literal payloads, preventing
//!   `imap-proto`'s `str::from_utf8(i).unwrap()` panics in RFC 5464;
//! - caps parenthesis nesting depth on `DataLine` and `InRespCode` frames, preventing
//!   unbounded-recursion stack overflows in `BodyStructure::parse` and `BodyExtension::parse`.

use std::io;

use crate::mail::frame_data::{DataLineState, RespCodeState};
use crate::mail::frame_utf8::Utf8StreamValidator;

#[derive(Debug, Clone, Copy, Default)]
enum LiteralTailState {
    #[default]
    None,
    Digits {
        value: usize,
        digits: u8,
        overflow: bool,
    },
    ClosedBrace {
        value: usize,
        overflow: bool,
    },
    SawCr {
        value: usize,
        overflow: bool,
    },
}

/// O(1)-memory framing phase for the current IMAP response.
/// Persists across literal payload octets so multi-literal responses (including
/// `[BADCHARSET ({N}\r\n...)]` and `* METADATA ...`) remain accurately tracked
/// until terminating CRLF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinePhase {
    Start,
    UntaggedStar,
    Tag,
    StatusKeyword {
        untagged: bool,
        buf: [u8; 8],
        len: u8,
    },
    ContinueAfterPlus,
    OutcomeStart,
    InRespCode(RespCodeState),
    AfterRespCode,
    StatusFreeText,
    MetadataLine(Utf8StreamValidator),
    DataLine(DataLineState),
}

/// Fixed-size IMAP response framing scanner that guards `async-imap` / `imap-proto`
/// against oversized literal pre-allocations, parser panics, and recursive stack overflows.
#[derive(Debug)]
pub(crate) struct ImapFrameGuard {
    literal_remaining: usize,
    phase: LinePhase,
    tail: LiteralTailState,
    prev_was_cr: bool,
}

impl ImapFrameGuard {
    pub(crate) const fn new() -> Self {
        Self {
            literal_remaining: 0,
            phase: LinePhase::Start,
            tail: LiteralTailState::None,
            prev_was_cr: false,
        }
    }

    pub(crate) fn inspect(
        &mut self,
        chunk: &[u8],
        start_offset: usize,
        max_read_bytes: usize,
    ) -> io::Result<()> {
        let mut idx = 0usize;
        while idx < chunk.len() {
            if self.literal_remaining > 0 {
                let skip = self.literal_remaining.min(chunk.len() - idx);
                if let LinePhase::MetadataLine(ref mut utf8) = self.phase {
                    utf8.feed_slice(&chunk[idx..idx + skip])?;
                }
                self.literal_remaining -= skip;
                idx += skip;
                if self.literal_remaining == 0 {
                    self.on_literal_end()?;
                }
                continue;
            }

            let byte = chunk[idx];
            if self.prev_was_cr && byte == b'\n' {
                self.handle_crlf(start_offset.saturating_add(idx + 1), max_read_bytes)?;
            } else {
                self.phase = advance_phase(self.phase, byte)?;
                self.tail = advance_tail_state(self.tail, byte);
                self.prev_was_cr = byte == b'\r';
            }

            idx += 1;
        }

        Ok(())
    }

    fn on_literal_end(&mut self) -> io::Result<()> {
        match &mut self.phase {
            LinePhase::MetadataLine(utf8) => utf8.finish_segment(),
            LinePhase::DataLine(data) => {
                data.on_literal_end();
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn handle_crlf(&mut self, pos_after_lf: usize, max_read_bytes: usize) -> io::Result<()> {
        let can_have_literal = matches!(
            self.phase,
            LinePhase::DataLine(_) | LinePhase::MetadataLine(_) | LinePhase::InRespCode(_)
        );
        if can_have_literal && let LiteralTailState::SawCr { value, overflow } = self.tail {
            let remaining_after_eol = max_read_bytes.saturating_sub(pos_after_lf);
            if overflow || value > remaining_after_eol {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "IMAP literal size exceeds maximum byte budget ({max_read_bytes} bytes)"
                    ),
                ));
            }
            self.literal_remaining = value;
            if value == 0 {
                self.on_literal_end()?;
            }
        } else {
            match self.phase {
                LinePhase::MetadataLine(utf8) => utf8.finish_segment()?,
                LinePhase::DataLine(data) => data.finish_line()?,
                _ => {}
            }
            self.phase = LinePhase::Start;
        }
        self.tail = LiteralTailState::None;
        self.prev_was_cr = false;
        Ok(())
    }
}

fn enter_data_line(byte: u8) -> io::Result<LinePhase> {
    let mut data = DataLineState::new();
    data.feed(byte)?;
    Ok(LinePhase::DataLine(data))
}

fn advance_phase(phase: LinePhase, byte: u8) -> io::Result<LinePhase> {
    match phase {
        LinePhase::Start => match byte {
            b'*' => Ok(LinePhase::UntaggedStar),
            b'+' => Ok(LinePhase::ContinueAfterPlus),
            b' ' => enter_data_line(byte),
            _ => Ok(LinePhase::Tag),
        },
        LinePhase::UntaggedStar => {
            if byte == b' ' {
                Ok(LinePhase::StatusKeyword {
                    untagged: true,
                    buf: [0; 8],
                    len: 0,
                })
            } else {
                enter_data_line(byte)
            }
        }
        LinePhase::Tag => Ok(if byte == b' ' {
            LinePhase::StatusKeyword {
                untagged: false,
                buf: [0; 8],
                len: 0,
            }
        } else {
            LinePhase::Tag
        }),
        LinePhase::StatusKeyword {
            untagged,
            mut buf,
            len,
        } => {
            if byte == b' ' {
                let word = &buf[..usize::from(len)];
                if is_status_keyword(word) {
                    Ok(LinePhase::OutcomeStart)
                } else if untagged && word.eq_ignore_ascii_case(b"METADATA") {
                    Ok(LinePhase::MetadataLine(Utf8StreamValidator::new()))
                } else {
                    enter_data_line(byte)
                }
            } else if byte.is_ascii_alphabetic() && usize::from(len) < buf.len() {
                buf[usize::from(len)] = byte;
                Ok(LinePhase::StatusKeyword {
                    untagged,
                    buf,
                    len: len + 1,
                })
            } else {
                enter_data_line(byte)
            }
        }
        LinePhase::ContinueAfterPlus => Ok(match byte {
            b' ' => LinePhase::OutcomeStart,
            b'[' => LinePhase::InRespCode(RespCodeState::new()),
            _ => LinePhase::StatusFreeText,
        }),
        LinePhase::OutcomeStart => Ok(if byte == b'[' {
            LinePhase::InRespCode(RespCodeState::new())
        } else {
            LinePhase::StatusFreeText
        }),
        LinePhase::InRespCode(mut resp_code) => {
            if resp_code.feed(byte)? {
                Ok(LinePhase::AfterRespCode)
            } else {
                Ok(LinePhase::InRespCode(resp_code))
            }
        }
        LinePhase::AfterRespCode => {
            if byte >= 0x80 {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IMAP response code must be followed by SP or CRLF",
                ))
            } else {
                Ok(LinePhase::StatusFreeText)
            }
        }
        LinePhase::StatusFreeText => Ok(LinePhase::StatusFreeText),
        LinePhase::MetadataLine(mut utf8) => {
            utf8.feed_byte(byte)?;
            Ok(LinePhase::MetadataLine(utf8))
        }
        LinePhase::DataLine(mut data) => {
            data.feed(byte)?;
            Ok(LinePhase::DataLine(data))
        }
    }
}

const fn advance_tail_state(state: LiteralTailState, byte: u8) -> LiteralTailState {
    if byte == b'{' {
        return LiteralTailState::Digits {
            value: 0,
            digits: 0,
            overflow: false,
        };
    }
    match state {
        LiteralTailState::Digits {
            value,
            digits,
            overflow,
        } if byte.is_ascii_digit() => {
            let digit = (byte - b'0') as usize;
            let (mul_val, ov1) = value.overflowing_mul(10);
            let (next_val, ov2) = mul_val.overflowing_add(digit);
            LiteralTailState::Digits {
                value: next_val,
                digits: digits.saturating_add(1),
                overflow: overflow || ov1 || ov2,
            }
        }
        LiteralTailState::Digits {
            value,
            digits,
            overflow,
        } if byte == b'}' && digits > 0 => LiteralTailState::ClosedBrace { value, overflow },
        LiteralTailState::ClosedBrace { value, overflow } if byte == b'\r' => {
            LiteralTailState::SawCr { value, overflow }
        }
        _ => LiteralTailState::None,
    }
}

fn is_status_keyword(word: &[u8]) -> bool {
    word.eq_ignore_ascii_case(b"OK")
        || word.eq_ignore_ascii_case(b"NO")
        || word.eq_ignore_ascii_case(b"BAD")
        || word.eq_ignore_ascii_case(b"BYE")
        || word.eq_ignore_ascii_case(b"PREAUTH")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::frame_data::MAX_IMAP_PAREN_DEPTH;

    fn inspect_whole_and_bytewise(payload: &[u8], budget: usize) -> io::Result<()> {
        let mut whole = ImapFrameGuard::new();
        let whole_res = whole.inspect(payload, 0, budget);

        let mut bytewise = ImapFrameGuard::new();
        let mut bytewise_res = Ok(());
        for (i, b) in payload.iter().enumerate() {
            if let Err(err) = bytewise.inspect(&[*b], i, budget) {
                bytewise_res = Err(err);
                break;
            }
        }
        assert_eq!(whole_res.is_ok(), bytewise_res.is_ok());
        whole_res
    }

    fn assert_rejected(cases: &[&[u8]], expected_substring: &str) {
        for case in cases {
            let err = inspect_whole_and_bytewise(case, 4096).expect_err(&format!(
                "expected rejection for {:?}",
                String::from_utf8_lossy(case)
            ));
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                err.to_string().contains(expected_substring),
                "unexpected error for {:?}: {err}",
                String::from_utf8_lossy(case)
            );
        }
    }

    fn assert_allowed(cases: &[&[u8]]) {
        for case in cases {
            inspect_whole_and_bytewise(case, 4096).unwrap_or_else(|err| {
                panic!(
                    "valid frame {:?} must succeed, got: {err}",
                    String::from_utf8_lossy(case)
                )
            });
        }
    }

    #[test]
    fn rejects_badcharset_forged_literals_on_status_tagged_and_continuation_lines() {
        assert_rejected(
            &[
                b"* OK [BADCHARSET ({536800000}\r\n",
                b"* NO [badcharset (UTF-8 {536800000}\r\n",
                b"a1 NO [BADCHARSET ({536800000}\r\n",
                b"very_long_tag_exceeding_12_bytes_001 BAD [BADCHARSET (UTF-8 {536800000}\r\n",
                b"+ [BADCHARSET ({536800000}\r\n",
                b"+[BADCHARSET ({536800000}\r\n",
                b"* OK [BADCHARSET ({1}\r\nx {536800000}\r\n",
                b"* OK [BADCHARSET ({2}\r\n)] {536800000}\r\n",
                b"* OK [BADCHARSET (\")]\" {536800000}\r\n",
                b"* OK [BADCHARSET (\"\\\")]\" {536800000}\r\n",
                b"* OK [BADCHARSET ({0}\r\n {536800000}\r\n",
            ],
            "literal size exceeds",
        );
    }

    #[test]
    fn rejects_non_ascii_immediately_after_response_code_closing_bracket() {
        assert_rejected(
            &[
                b"* OK [ALERT]\xc3\xa9\r\n",
                b"* OK [ALERT]\xff\r\n",
                b"* PREAUTH [READ-ONLY]\xc3\xa9\r\n",
                b"a1 NO [PARSE]\xc3\xa9\r\n",
                b"very_long_tag_exceeding_12_bytes_001 OK [READ-ONLY]\xff\r\n",
                b"+ [ALERT]\xc3\xa9\r\n",
                b"+[ALERT]\xff\r\n",
                b"* OK [PERMANENTFLAGS (OIB-Seen-[Gmail]/All)]\xff\r\n",
                b"* OK [BADCHARSET (\")]\")]\xff\r\n",
                b"* OK [BADCHARSET ({2}\r\n)])]\xc3\xa9\r\n",
            ],
            "IMAP response code",
        );
    }

    #[test]
    fn rejects_internaldate_nil_and_allows_quoted_and_literal_occurrences() {
        assert_rejected(
            &[
                b"* 1 FETCH (INTERNALDATE NIL)\r\n",
                b"* 1 FETCH (UID 101 internaldate nil)\r\n",
                b"* 1 FETCH (UID 101 INTERNALDATE NILfoo)\r\n",
                b"* 1 FETCH (BODY[] {4}\r\nabcd INTERNALDATE NIL)\r\n",
                b"* 1 FETCH (FOO (\"x) INTERNALDATE NIL)\r\n",
            ],
            "INTERNALDATE",
        );
        assert_allowed(&[
            b"* 1 FETCH (INTERNALDATE \"17-Jul-1996 02:44:25 -0700\")\r\n",
            b"* 1 FETCH (ENVELOPE (\"Date\" \"INTERNALDATE NIL\"))\r\n",
            b"* 1 FETCH (UID 1 BODY[] {16}\r\nINTERNALDATE NIL)\r\n",
        ]);
    }

    #[test]
    fn rejects_invalid_utf8_in_metadata_and_allows_valid_utf8_metadata() {
        assert_rejected(
            &[
                b"* METADATA \"\xff\" \r\n",
                b"* metadata \"INBOX\" (/shared/comment \"\xff\")\r\n",
                b"* METADATA \"INBOX\" (/shared/comment {1}\r\n\xff)\r\n",
                b"* METADATA \"INBOX\" (\"/shared/comment \xff\" NIL)\r\n",
                b"* METADATA \"INBOX\" (/shared/comment {1}\r\n\xc3\xa9)\r\n",
            ],
            "METADATA",
        );
        assert_allowed(&[
            b"* METADATA \"INBOX\" (/shared/comment \"B\xc3\xbcro\")\r\n",
            b"* METADATA \"INBOX\" (/shared/comment {5}\r\nB\xc3\xbcro)\r\n",
            b"* METADATA \"INBOX\" /shared/comment\r\n",
        ]);
    }

    #[test]
    fn rejects_excessive_paren_depth_and_allows_quoted_or_literal_parens() {
        let deep_data = format!(
            "* 1 FETCH (BODYSTRUCTURE {}",
            "(".repeat(usize::from(MAX_IMAP_PAREN_DEPTH))
        );
        let deep_resp = format!(
            "* OK [BADCHARSET {}",
            "(".repeat(usize::from(MAX_IMAP_PAREN_DEPTH) + 1)
        );
        assert_rejected(
            &[deep_data.as_bytes(), deep_resp.as_bytes()],
            "parenthesis nesting depth",
        );

        let literal_parens = format!(
            "* 1 FETCH (UID 1 BODY[] {{100}}\r\n{})\r\n",
            "(".repeat(100)
        );
        let quoted_parens = format!("* LIST () \"/\" \"{}\"\r\n", "(".repeat(100));
        assert_allowed(&[literal_parens.as_bytes(), quoted_parens.as_bytes()]);
    }

    #[test]
    fn allows_valid_status_codes_utf8_after_space_and_literal_like_free_text() {
        assert_allowed(&[
            b"* OK Welcome {999999999}\r\n",
            b"* OK [CAPABILITY IMAP4rev1] Mock {536800000}\r\n",
            b"* OK [READ-ONLY]\r\n",
            b"* OK [READ-ONLY] B\xc3\xbcro\r\n",
            b"* OK [PERMANENTFLAGS (OIB-Seen-[Gmail]/All)] Flags permitted {999999999}\r\n",
            b"* OK [BADCHARSET ({5}\r\nUTF-8)] Unsupported {999999999}\r\n",
            b"a1 OK [READ-ONLY] done {999999999}\r\n",
            b"+ Ready {999999999}\r\n",
        ]);
    }
}
