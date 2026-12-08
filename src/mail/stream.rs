//! Bounded IMAP wire-read stream with literal-header and response-code framing protection.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::mail::frame_guard::ImapFrameGuard;

/// Wrapper around an async transport that caps total bytes read across a session AND
/// inspects IMAP framing before delivering bytes to `async-imap`:
/// - rejects forged literal lengths (`{N}\r\n`) that exceed the remaining byte budget
///   (including inside `[BADCHARSET (...)]` response codes), preventing 512 MiB pre-allocation;
/// - rejects non-ASCII bytes immediately following a `[resp-text-code]` closing `]`,
///   preventing `imap-proto`'s `&s[1..]` UTF-8 char-boundary panic in `Outcome::parse`;
/// - rejects `INTERNALDATE NIL` on data lines, invalid UTF-8 in `* METADATA` responses,
///   and deeply nested parentheses that would panic or stack-overflow `imap-proto`.
#[derive(Debug)]
pub(crate) struct BoundedReadStream<S> {
    inner: S,
    bytes_read: usize,
    max_read_bytes: usize,
    frame_guard: ImapFrameGuard,
    failed: bool,
}

impl<S> BoundedReadStream<S> {
    pub(crate) const fn new(inner: S, max_read_bytes: usize) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_read_bytes,
            frame_guard: ImapFrameGuard::new(),
            failed: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BoundedReadStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(budget_exceeded_err(self.max_read_bytes)));
        }
        let remaining = self.max_read_bytes.saturating_sub(self.bytes_read);
        let slice = buf.initialize_unfilled();
        if slice.is_empty() {
            return Poll::Ready(Ok(()));
        }
        // Allow reading at most `remaining + 1` bytes so a clean EOF at the exact
        // budget succeeds while any byte past the budget immediately triggers an error.
        let cap = slice.len().min(remaining.saturating_add(1));
        let mut sub = ReadBuf::new(&mut slice[..cap]);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut sub))?;
        let n = sub.filled().len();
        let next_total = self.bytes_read.saturating_add(n);
        if next_total > self.max_read_bytes {
            self.bytes_read = next_total;
            self.failed = true;
            return Poll::Ready(Err(budget_exceeded_err(self.max_read_bytes)));
        }

        let start_offset = self.bytes_read;
        let max_read_bytes = self.max_read_bytes;
        if let Err(err) = self
            .frame_guard
            .inspect(&slice[..n], start_offset, max_read_bytes)
        {
            self.failed = true;
            return Poll::Ready(Err(err));
        }

        buf.advance(n);
        self.bytes_read = next_total;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BoundedReadStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn budget_exceeded_err(max_read_bytes: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("IMAP response exceeded maximum byte budget ({max_read_bytes} bytes)"),
    )
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn bounded_read_stream_allows_exact_budget_and_rejects_overflow() {
        let (mut writer, reader) = duplex(64);
        writer.write_all(b"exact10byt").await.expect("write");
        writer.shutdown().await.expect("shutdown");

        let mut bounded = BoundedReadStream::new(reader, 10);
        let mut out = Vec::new();
        bounded
            .read_to_end(&mut out)
            .await
            .expect("exact budget succeeds");
        assert_eq!(out, b"exact10byt");

        let (mut writer2, reader2) = duplex(64);
        writer2.write_all(b"elevenbytes").await.expect("write");
        writer2.shutdown().await.expect("shutdown");

        let mut bounded2 = BoundedReadStream::new(reader2, 10);
        let mut out2 = Vec::new();
        let err = bounded2
            .read_to_end(&mut out2)
            .await
            .expect_err("overflow must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("maximum byte budget"));
    }

    #[tokio::test]
    async fn rejects_forged_oversized_literal_before_delivering_crlf() {
        let (mut writer, reader) = duplex(128);
        let payload = b"* 1 FETCH (UID 101 BODY[] {536800000}\r\n";
        writer.write_all(payload).await.expect("write");
        writer.shutdown().await.expect("shutdown");

        let mut bounded = BoundedReadStream::new(reader, 4096);
        let mut buf = [0u8; 64];
        let err = bounded
            .read(&mut buf)
            .await
            .expect_err("forged literal must be rejected before returning bytes");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("literal size exceeds"));
    }

    #[tokio::test]
    async fn allows_valid_literal_body_containing_huge_braces_and_status_lines() {
        let body = b"From: a@example.com\r\n\r\nLiteral-like text {536800000}\r\nend\r\n";
        let frame = format!(
            "* OK Welcome {{999999999}}\r\n\
             * 1 FETCH (UID 1 BODY[] {{{}}}\r\n",
            body.len()
        );
        let mut full = frame.into_bytes();
        full.extend_from_slice(body);
        full.extend_from_slice(b")\r\na1 OK FETCH done {999999999}\r\n");

        let (mut writer, reader) = duplex(512);
        writer.write_all(&full).await.expect("write");
        writer.shutdown().await.expect("shutdown");

        // Feed 1 byte at a time to verify chunk-boundary resilience.
        let mut bounded = BoundedReadStream::new(reader, 1024);
        let mut out = Vec::new();
        let mut one = [0u8; 1];
        loop {
            let n = bounded.read(&mut one).await.expect("valid stream");
            if n == 0 {
                break;
            }
            out.push(one[0]);
        }
        assert_eq!(out, full);
    }

    #[tokio::test]
    async fn rejects_second_forged_literal_in_multiline_fetch_response() {
        let payload = b"* 1 FETCH (UID 1 BODY[HEADER] {4}\r\nabcd BODY[TEXT] {536800000}\r\n";
        let (mut writer, reader) = duplex(128);
        writer.write_all(payload).await.expect("write");
        writer.shutdown().await.expect("shutdown");

        let mut bounded = BoundedReadStream::new(reader, 4096);
        let mut out = Vec::new();
        let err = bounded
            .read_to_end(&mut out)
            .await
            .expect_err("second forged literal must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("literal size exceeds"));
    }

    #[tokio::test]
    async fn rejects_badcharset_literal_and_non_ascii_after_resp_code_over_stream() {
        for (payload, expected) in [
            (
                &b"* OK [BADCHARSET ({536800000}\r\n"[..],
                "literal size exceeds",
            ),
            (&b"* OK [ALERT]\xc3\xa9\r\n"[..], "IMAP response code"),
            (&b"* OK [ALERT]\xff\r\n"[..], "IMAP response code"),
        ] {
            let (mut writer, reader) = duplex(128);
            writer.write_all(payload).await.expect("write");
            writer.shutdown().await.expect("shutdown");

            let mut bounded = BoundedReadStream::new(reader, 4096);
            let mut buf = [0u8; 64];
            let err = bounded
                .read(&mut buf)
                .await
                .expect_err("malicious frame must fail before advancing ReadBuf");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains(expected), "got: {err}");
        }
    }
}
