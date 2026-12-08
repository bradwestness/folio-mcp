//! Pure-Rust TLS SMTP client supporting implicit TLS (465) and `STARTTLS` (587),
//! with `AUTH XOAUTH2` (for GNOME Online Accounts) and `AUTH PLAIN`.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::error::{FolioError, Result};
use crate::mail::default_root_store;
use crate::mail::mime::format_xoauth2_payload;
use crate::mail::write::{OutboundEmail, build_rfc5322_message, validate_email_address};
use crate::model::{AuthMethod, SmtpEndpoint};

const SMTP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_SMTP_RESPONSE_LINES: usize = 64;
const MAX_SMTP_LINE_BYTES: usize = 4096;

/// Sends an email over TLS SMTP (strictly gated behind `--allow-send` / `[writes].send`).
pub async fn send_email(endpoint: &SmtpEndpoint, email: &OutboundEmail) -> Result<String> {
    send_email_with_roots(endpoint, email, default_root_store()).await
}

/// Sends an email using a custom TLS [`RootCertStore`] (enables offline loopback TLS tests).
pub async fn send_email_with_roots(
    endpoint: &SmtpEndpoint,
    email: &OutboundEmail,
    roots: RootCertStore,
) -> Result<String> {
    let from = validate_email_address(&endpoint.from_address)?;
    let mut recipients = Vec::with_capacity(email.to.len() + email.cc.len());
    for addr in email.to.iter().chain(email.cc.iter()) {
        recipients.push(validate_email_address(addr)?);
    }
    if recipients.is_empty() {
        return Err(FolioError::InvalidArgument(
            "at least one recipient is required".into(),
        ));
    }

    let mut composed = email.clone();
    composed.from.clone_from(&from);
    let (message_id, raw_msg) = build_rfc5322_message(&composed)?;

    let addr = format!("{}:{}", endpoint.host, endpoint.port);
    let tcp = timeout(SMTP_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| FolioError::Protocol(format!("SMTP connect to {addr} timed out")))?
        .map_err(|err| FolioError::Protocol(format!("SMTP TCP connect to {addr} failed: {err}")))?;

    let tls_config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from(endpoint.host.clone()).map_err(|err| {
        FolioError::Protocol(format!(
            "invalid SMTP TLS hostname '{}': {err}",
            endpoint.host
        ))
    })?;

    let tls_stream = if endpoint.use_implicit_tls {
        timeout(SMTP_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| FolioError::Protocol("SMTP TLS handshake timed out".into()))?
            .map_err(|err| FolioError::Protocol(format!("SMTP TLS handshake failed: {err}")))?
    } else {
        upgrade_via_starttls(tcp, connector, server_name).await?
    };

    let mut stream = BufReader::new(tls_stream);
    if endpoint.use_implicit_tls {
        let (code, resp) = read_smtp_response(&mut stream).await?;
        expect_code(code, 220, "SMTP greeting", &resp)?;
    }

    let (ehlo_code, ehlo_resp) = send_cmd(&mut stream, "EHLO folio-mcp.local").await?;
    expect_code(ehlo_code, 250, "EHLO", &ehlo_resp)?;

    authenticate_smtp(&mut stream, &endpoint.auth).await?;

    let (code, resp) = send_cmd(&mut stream, &format!("MAIL FROM:<{from}>")).await?;
    expect_code(code, 250, "MAIL FROM", &resp)?;

    for rcpt in &recipients {
        let (code, resp) = send_cmd(&mut stream, &format!("RCPT TO:<{rcpt}>")).await?;
        expect_code(code, 250, "RCPT TO", &resp)?;
    }

    let (code, resp) = send_cmd(&mut stream, "DATA").await?;
    expect_code(code, 354, "DATA", &resp)?;

    let stuffed = dot_stuff_rfc5321(&raw_msg);
    timeout(SMTP_TIMEOUT, async {
        stream.get_mut().write_all(&stuffed).await?;
        stream.get_mut().write_all(b".\r\n").await?;
        stream.get_mut().flush().await
    })
    .await
    .map_err(|_| FolioError::Protocol("SMTP DATA write timed out".into()))?
    .map_err(|err| FolioError::Protocol(format!("SMTP DATA write failed: {err}")))?;

    let (code, resp) = read_smtp_response(&mut stream).await?;
    expect_code(code, 250, "DATA commit", &resp)?;

    let _ = send_cmd(&mut stream, "QUIT").await;
    Ok(message_id)
}

async fn upgrade_via_starttls(
    tcp: TcpStream,
    connector: TlsConnector,
    server_name: ServerName<'static>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut plain = BufReader::new(tcp);
    let (code, resp) = read_smtp_response(&mut plain).await?;
    expect_code(code, 220, "SMTP greeting", &resp)?;

    let (code, ehlo) = send_cmd(&mut plain, "EHLO folio-mcp.local").await?;
    expect_code(code, 250, "EHLO before STARTTLS", &ehlo)?;
    if !ehlo.to_ascii_uppercase().contains("STARTTLS") {
        return Err(FolioError::Protocol(
            "refusing plaintext SMTP: server does not advertise STARTTLS".into(),
        ));
    }

    let (code, resp) = send_cmd(&mut plain, "STARTTLS").await?;
    expect_code(code, 220, "STARTTLS", &resp)?;

    let tcp = plain.into_inner();
    timeout(SMTP_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| FolioError::Protocol("SMTP STARTTLS handshake timed out".into()))?
        .map_err(|err| FolioError::Protocol(format!("SMTP STARTTLS handshake failed: {err}")))
}

async fn authenticate_smtp<S>(stream: &mut BufReader<S>, auth: &AuthMethod) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match auth {
        AuthMethod::OAuth2Bearer {
            username,
            access_token,
        } => {
            let initial = BASE64.encode(format_xoauth2_payload(username, access_token.expose()));
            let (code, _) = send_cmd(stream, &format!("AUTH XOAUTH2 {initial}")).await?;
            if code == 334 {
                // Server returned SASL error challenge; abort cleanly per RFC 4954.
                let _ = send_cmd(stream, "").await;
                return Err(FolioError::Protocol(
                    "SMTP AUTH XOAUTH2 rejected by server".into(),
                ));
            }
            if code != 235 {
                return Err(FolioError::Protocol(format!(
                    "SMTP AUTH XOAUTH2 failed (status {code})"
                )));
            }
            Ok(())
        }
        AuthMethod::Password { username, password } => {
            let mut raw = Vec::with_capacity(username.len() + password.expose().len() + 2);
            raw.push(0);
            raw.extend_from_slice(username.as_bytes());
            raw.push(0);
            raw.extend_from_slice(password.expose().as_bytes());
            let encoded = BASE64.encode(raw);
            let (code, _) = send_cmd(stream, &format!("AUTH PLAIN {encoded}")).await?;
            if code != 235 {
                return Err(FolioError::Protocol(format!(
                    "SMTP AUTH PLAIN failed (status {code})"
                )));
            }
            Ok(())
        }
    }
}

async fn send_cmd<S>(stream: &mut BufReader<S>, cmd: &str) -> Result<(u16, String)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(SMTP_TIMEOUT, async {
        stream.get_mut().write_all(cmd.as_bytes()).await?;
        stream.get_mut().write_all(b"\r\n").await?;
        stream.get_mut().flush().await
    })
    .await
    .map_err(|_| FolioError::Protocol("SMTP write timed out".into()))?
    .map_err(|err| FolioError::Protocol(format!("SMTP write error: {err}")))?;

    read_smtp_response(stream).await
}

async fn read_smtp_response<S>(stream: &mut BufReader<S>) -> Result<(u16, String)>
where
    S: AsyncRead + Unpin,
{
    let mut full = String::new();

    for _ in 0..MAX_SMTP_RESPONSE_LINES {
        let line_bytes = read_bounded_smtp_line(stream).await?;
        let trimmed = strip_crlf(&line_bytes);
        let code = parse_smtp_status_code(trimmed)?;
        let sep = match trimmed.get(3).copied() {
            None | Some(b' ') => b' ',
            Some(b'-') => b'-',
            Some(_) => {
                return Err(FolioError::Protocol(
                    "malformed SMTP response separator".into(),
                ));
            }
        };

        full.push_str(&String::from_utf8_lossy(trimmed));
        full.push('\n');

        if sep != b'-' {
            return Ok((code, full));
        }
    }

    Err(FolioError::Protocol(
        "SMTP multi-line response exceeded maximum line count".into(),
    ))
}

async fn read_bounded_smtp_line<S>(stream: &mut BufReader<S>) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let max_read = (MAX_SMTP_LINE_BYTES + 1) as u64;
    let n = timeout(
        SMTP_TIMEOUT,
        stream.take(max_read).read_until(b'\n', &mut buf),
    )
    .await
    .map_err(|_| FolioError::Protocol("SMTP read timed out".into()))?
    .map_err(|err| FolioError::Protocol(format!("SMTP read error: {err}")))?;
    if n == 0 {
        return Err(FolioError::Protocol(
            "SMTP server closed connection unexpectedly".into(),
        ));
    }
    if buf.len() > MAX_SMTP_LINE_BYTES {
        return Err(FolioError::Protocol(
            "SMTP response line exceeded maximum length".into(),
        ));
    }
    if !buf.ends_with(b"\n") {
        return Err(FolioError::Protocol(
            "SMTP server closed connection mid-line".into(),
        ));
    }
    Ok(buf)
}

fn strip_crlf(mut line: &[u8]) -> &[u8] {
    if let Some(rest) = line.strip_suffix(b"\n") {
        line = rest;
    }
    if let Some(rest) = line.strip_suffix(b"\r") {
        line = rest;
    }
    line
}

fn parse_smtp_status_code(trimmed: &[u8]) -> Result<u16> {
    let Some(prefix) = trimmed.get(..3) else {
        return Err(FolioError::Protocol("malformed SMTP response line".into()));
    };
    if !prefix.iter().all(u8::is_ascii_digit) {
        return Err(FolioError::Protocol("non-numeric SMTP status code".into()));
    }
    Ok(u16::from(prefix[0] - b'0') * 100
        + u16::from(prefix[1] - b'0') * 10
        + u16::from(prefix[2] - b'0'))
}

fn expect_code(actual: u16, expected: u16, stage: &str, response: &str) -> Result<()> {
    if actual == expected {
        Ok(())
    } else {
        let first_line = response.lines().next().unwrap_or("").trim();
        Err(FolioError::Protocol(format!(
            "SMTP {stage} failed (expected {expected}, got {actual}): {first_line}"
        )))
    }
}

/// Applies RFC 5321 transparency dot-stuffing to a CRLF-normalized message payload.
#[must_use]
pub fn dot_stuff_rfc5321(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 32);
    let mut at_line_start = true;
    for &byte in raw {
        if at_line_start && byte == b'.' {
            out.push(b'.');
        }
        out.push(byte);
        at_line_start = byte == b'\n';
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn dot_stuffs_leading_dots_per_rfc5321() {
        let input = b"Hello\r\n.hidden\r\n..double\r\nnormal\r\n";
        let stuffed = dot_stuff_rfc5321(input);
        assert_eq!(stuffed, b"Hello\r\n..hidden\r\n...double\r\nnormal\r\n");
    }

    #[tokio::test]
    async fn read_smtp_response_handles_multibyte_utf8_and_overlong_lines_safely() {
        for bad in ["éé\r\n", "🚀\r\n", "25€\r\n", "250Xbad-sep\r\n", "25\r\n"] {
            let mut reader = BufReader::new(Cursor::new(bad.as_bytes()));
            assert!(
                read_smtp_response(&mut reader).await.is_err(),
                "expected protocol error for '{bad}'"
            );
        }

        let overlong = vec![b'A'; MAX_SMTP_LINE_BYTES + 256];
        let mut reader = BufReader::new(Cursor::new(overlong));
        let err = read_smtp_response(&mut reader)
            .await
            .expect_err("overlong line must be rejected");
        assert!(err.to_string().contains("maximum length"));

        let mut ok_reader =
            BufReader::new(Cursor::new(b"250-hello\r\n250 STARTTLS\r\n".as_slice()));
        let (code, body) = read_smtp_response(&mut ok_reader)
            .await
            .expect("valid multiline");
        assert_eq!(code, 250);
        assert!(body.contains("STARTTLS"));
    }
}
