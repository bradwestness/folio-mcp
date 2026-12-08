//! Exact RFC 3629 O(1)-memory streaming UTF-8 validator for `* METADATA` frames.
//!
//! Guards `imap-proto`'s RFC 5464 parser (`slice_to_str` -> `str::from_utf8(i).unwrap()`)
//! across both framing bytes and literal payloads without allocating.

use std::io;

fn metadata_utf8_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "IMAP METADATA response contains invalid UTF-8",
    )
}

/// Streaming RFC 3629 UTF-8 state machine with O(1) memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Utf8StreamValidator {
    ExpectLead,
    ExpectCont { remaining: u8, min: u8, max: u8 },
}

impl Utf8StreamValidator {
    pub(super) const fn new() -> Self {
        Self::ExpectLead
    }

    pub(super) fn feed_byte(&mut self, byte: u8) -> io::Result<()> {
        *self = match *self {
            Self::ExpectLead => match byte {
                0x00..=0x7F => Self::ExpectLead,
                0xC2..=0xDF => Self::ExpectCont {
                    remaining: 1,
                    min: 0x80,
                    max: 0xBF,
                },
                0xE0 => Self::ExpectCont {
                    remaining: 2,
                    min: 0xA0,
                    max: 0xBF,
                },
                0xE1..=0xEC | 0xEE..=0xEF => Self::ExpectCont {
                    remaining: 2,
                    min: 0x80,
                    max: 0xBF,
                },
                0xED => Self::ExpectCont {
                    remaining: 2,
                    min: 0x80,
                    max: 0x9F,
                },
                0xF0 => Self::ExpectCont {
                    remaining: 3,
                    min: 0x90,
                    max: 0xBF,
                },
                0xF1..=0xF3 => Self::ExpectCont {
                    remaining: 3,
                    min: 0x80,
                    max: 0xBF,
                },
                0xF4 => Self::ExpectCont {
                    remaining: 3,
                    min: 0x80,
                    max: 0x8F,
                },
                _ => return Err(metadata_utf8_err()),
            },
            Self::ExpectCont {
                remaining,
                min,
                max,
            } => {
                if byte < min || byte > max {
                    return Err(metadata_utf8_err());
                }
                if remaining == 1 {
                    Self::ExpectLead
                } else {
                    Self::ExpectCont {
                        remaining: remaining - 1,
                        min: 0x80,
                        max: 0xBF,
                    }
                }
            }
        };
        Ok(())
    }

    pub(super) fn feed_slice(&mut self, bytes: &[u8]) -> io::Result<()> {
        for &byte in bytes {
            self.feed_byte(byte)?;
        }
        Ok(())
    }

    /// Ensures no multibyte UTF-8 sequence was truncated at a literal or line boundary.
    pub(super) fn finish_segment(self) -> io::Result<()> {
        if matches!(self, Self::ExpectLead) {
            Ok(())
        } else {
            Err(metadata_utf8_err())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_stream_validator_matches_std_utf8_on_boundaries() {
        let samples: &[&[u8]] = &[
            b"",
            b"ASCII /shared/comment",
            "B\u{00fc}ro \u{20ac} \u{1F600}".as_bytes(),
            &[0xC2, 0x80],
            &[0xDF, 0xBF],
            &[0xE0, 0xA0, 0x80],
            &[0xED, 0x9F, 0xBF],
            &[0xEE, 0x80, 0x80],
            &[0xEF, 0xBF, 0xBF],
            &[0xF0, 0x90, 0x80, 0x80],
            &[0xF4, 0x8F, 0xBF, 0xBF],
            &[0x80],
            &[0xC0, 0xAF],
            &[0xC1, 0xBF],
            &[0xE0, 0x9F, 0xBF],
            &[0xED, 0xA0, 0x80],
            &[0xED, 0xBF, 0xBF],
            &[0xF0, 0x8F, 0xBF, 0xBF],
            &[0xF4, 0x90, 0x80, 0x80],
            &[0xF5, 0x80, 0x80, 0x80],
            &[0xFF],
            &[0xC3],
            &[0xE2, 0x82],
            &[0xF0, 0x9F, 0x98],
            &[0xC3, b'a'],
        ];

        for sample in samples {
            let mut validator = Utf8StreamValidator::new();
            let stream_ok = validator
                .feed_slice(sample)
                .and_then(|()| validator.finish_segment())
                .is_ok();
            let std_ok = std::str::from_utf8(sample).is_ok();
            assert_eq!(stream_ok, std_ok, "mismatch for {sample:02X?}");
        }
    }
}
