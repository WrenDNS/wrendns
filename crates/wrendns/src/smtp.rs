//! A small SMTP client for alert email (REQ: OBS-010; T9.4, ADR-085): submission over STARTTLS
//! (port 587), implicit TLS (465), or, only when asked for by name, plain TCP for a local mail
//! catcher. AUTH PLAIN or LOGIN. One message per connection; written from RFC 5321 (SMTP),
//! RFC 3207 (STARTTLS), RFC 4954 (AUTH), and RFC 5322/2045/2047 (the message).
//!
//! Alerts are rare, so there's no connection pool; every step has a timeout.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// How a connection is secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Security {
    /// `smtp://host:587`: plain, then STARTTLS (required: no fallback to plain).
    StartTls,
    /// `smtps://host:465`: TLS from the first byte.
    Tls,
    /// `smtp+insecure://host:1025`: never encrypted (local mail catchers only).
    None,
}

/// Where and how to send.
#[derive(Debug, Clone)]
pub(crate) struct Server {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) security: Security,
    /// AUTH, when set.
    pub(crate) login: Option<(String, String)>,
    /// Extra trusted certificates (a private mail server); the Mozilla roots are always in.
    pub(crate) extra_roots: Vec<CertificateDer<'static>>,
}

/// One message.
#[derive(Debug, Clone)]
pub(crate) struct Message {
    pub(crate) from: String,
    pub(crate) to: Vec<String>,
    pub(crate) subject: String,
    pub(crate) body: String,
}

const STEP: Duration = Duration::from_secs(20);

/// Parses `smtp://`, `smtps://`, or `smtp+insecure://` `host[:port]`.
pub(crate) fn parse_url(url: &str) -> Result<(String, u16, Security), String> {
    let (security, rest, default_port) = if let Some(r) = url.strip_prefix("smtps://") {
        (Security::Tls, r, 465)
    } else if let Some(r) = url.strip_prefix("smtp+insecure://") {
        (Security::None, r, 25)
    } else if let Some(r) = url.strip_prefix("smtp://") {
        (Security::StartTls, r, 587)
    } else {
        return Err("use smtp://host:587 (STARTTLS), smtps://host:465 (TLS), or smtp+insecure://host:port (no encryption, local catchers only)".into());
    };
    let rest = rest.trim_end_matches('/');
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.ends_with(']') => (
            h.trim_start_matches('[').trim_end_matches(']').to_owned(),
            p.parse::<u16>().map_err(|_| format!("bad port `{p}`"))?,
        ),
        _ => (rest.to_owned(), default_port),
    };
    if host.is_empty() {
        return Err("no host".into());
    }
    Ok((host, port, security))
}

/// RFC 2047 for a header with non-ASCII text.
fn header_text(s: &str) -> String {
    if s.is_ascii() && !s.contains(['\r', '\n']) {
        s.to_owned()
    } else {
        let clean: String = s.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        format!(
            "=?UTF-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(clean.as_bytes())
        )
    }
}

/// An address safe to put in `MAIL FROM:<...>` and headers.
fn valid_address(a: &str) -> bool {
    let a = a.trim();
    !a.is_empty()
        && a.len() <= 254
        && a.contains('@')
        && !a.contains(['<', '>', '\r', '\n', ' ', ','])
}

/// The RFC 5322 message: headers, then the body in base64 (any text, any line length).
pub(crate) fn render(m: &Message, now_unix: u64, id: u64) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode(m.body.as_bytes());
    let mut wrapped = String::with_capacity(body.len() + body.len() / 76 * 2);
    for chunk in body.as_bytes().chunks(76) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        wrapped.push_str("\r\n");
    }
    let domain = m.from.rsplit_once('@').map_or("wrendns.local", |(_, d)| d);
    format!(
        "From: WrenDNS <{from}>\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {date}\r\nMessage-ID: <{id:016x}.{now_unix}@{domain}>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\nAuto-Submitted: auto-generated\r\nX-Mailer: WrenDNS\r\n\r\n{wrapped}",
        from = m.from,
        to = m.to.join(", "),
        subject = header_text(&m.subject),
        date = rfc5322_date(now_unix),
    )
}

/// `Tue, 06 Oct 2026 17:05:52 +0000`.
fn rfc5322_date(unix: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix / 86_400;
    let secs = unix % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = i64::try_from(days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} +0000",
        DAYS[usize::try_from(days % 7).unwrap_or(0)],
        d,
        MONTHS[usize::try_from(m - 1).unwrap_or(0)],
        y,
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// REQ: OBS-010 (ADR-1144) — the longest line of a reply that is read, with its line end (RFC 5321
/// allows 512 bytes; this leaves room), and the most lines one reply may have.
const MAX_LINE: usize = 2048;
const MAX_LINES: usize = 100;

/// One line of the server's reply, read within [`MAX_LINE`] bytes: the bytes are taken from the
/// reader's buffer a piece at a time and the read stops with an error as soon as the line is over
/// the limit, so a server that sends no line end holds back at most the reader's buffer and
/// [`MAX_LINE`] bytes. `None`: the connection ended before a byte of a line.
async fn read_line<S: AsyncRead + Unpin>(r: &mut BufReader<S>) -> Result<Option<Vec<u8>>, String> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let buf = r.fill_buf().await.map_err(|e| e.to_string())?;
        if buf.is_empty() {
            return Ok((!line.is_empty()).then_some(line));
        }
        let (take, done) = match buf.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if line.len() + take > MAX_LINE {
            return Err("the mail server's reply is too long".into());
        }
        line.extend_from_slice(&buf[..take]);
        r.consume(take);
        if done {
            return Ok(Some(line));
        }
    }
}

/// One server reply: its code and the text of every line.
async fn reply<S: AsyncRead + Unpin>(r: &mut BufReader<S>) -> Result<(u16, Vec<String>), String> {
    let mut lines = Vec::new();
    loop {
        let raw = tokio::time::timeout(STEP, read_line(r))
            .await
            .map_err(|_| "the mail server stopped answering".to_owned())??
            .ok_or_else(|| "the mail server closed the connection".to_owned())?;
        if lines.len() >= MAX_LINES {
            return Err("the mail server's reply is too long".into());
        }
        let line = String::from_utf8_lossy(&raw).trim_end().to_owned();
        // REQ: OBS-010 (ADR-1144) — what a server that isn't an SMTP server sent is not part of
        // the error (the node's own debug log has the start of it).
        let code: u16 = line
            .get(..3)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| {
                tracing::debug!(received = %line.chars().take(80).collect::<String>().escape_debug(), "the mail server's reply isn't an SMTP reply");
                "not an SMTP reply".to_owned()
            })?;
        let last = line.as_bytes().get(3) != Some(&b'-');
        lines.push(line.get(4..).unwrap_or("").to_owned());
        if last {
            return Ok((code, lines));
        }
    }
}

/// Sends `line` and checks the reply's code is one of `want`.
async fn cmd<S: AsyncRead + AsyncWrite + Unpin>(
    r: &mut BufReader<S>,
    line: &str,
    want: &[u16],
    shown: &str,
) -> Result<Vec<String>, String> {
    let w = r.get_mut();
    tokio::time::timeout(STEP, async {
        w.write_all(line.as_bytes()).await?;
        w.write_all(b"\r\n").await?;
        w.flush().await
    })
    .await
    .map_err(|_| "the mail server stopped reading".to_owned())?
    .map_err(|e| e.to_string())?;
    let (code, text) = reply(r).await?;
    if want.contains(&code) {
        Ok(text)
    } else {
        Err(format!(
            "{shown}: {code} {}",
            text.join(" ").chars().take(200).collect::<String>()
        ))
    }
}

fn tls(extra: &[CertificateDer<'static>]) -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for c in extra {
        roots.add(c.clone()).map_err(|e| e.to_string())?;
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

/// Our name in EHLO.
fn ehlo_name() -> String {
    let h = std::env::var("HOSTNAME").unwrap_or_default();
    if !h.is_empty()
        && h.len() < 200
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        h
    } else {
        "wrendns.local".to_owned()
    }
}

/// The dialog after the greeting (and after STARTTLS): EHLO, AUTH, the envelope, the data.
async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    r: &mut BufReader<S>,
    server: &Server,
    m: &Message,
    data: &str,
    encrypted: bool,
) -> Result<(), String> {
    let ext = cmd(r, &format!("EHLO {}", ehlo_name()), &[250], "EHLO").await?;
    if let Some((user, pass)) = &server.login {
        if !encrypted {
            return Err("refusing to send a password without encryption".into());
        }
        let auth = ext
            .iter()
            .find(|l| l.to_ascii_uppercase().starts_with("AUTH"))
            .map(|l| l.to_ascii_uppercase())
            .unwrap_or_default();
        let b64 = |s: &[u8]| base64::engine::general_purpose::STANDARD.encode(s);
        if auth.contains("PLAIN") || !auth.contains("LOGIN") {
            let token = b64(format!("\0{user}\0{pass}").as_bytes());
            cmd(
                r,
                &format!("AUTH PLAIN {token}"),
                &[235],
                "sign-in (AUTH PLAIN)",
            )
            .await?;
        } else {
            cmd(r, "AUTH LOGIN", &[334], "sign-in (AUTH LOGIN)").await?;
            cmd(r, &b64(user.as_bytes()), &[334], "sign-in (user name)").await?;
            cmd(r, &b64(pass.as_bytes()), &[235], "sign-in (password)").await?;
        }
    }
    cmd(r, &format!("MAIL FROM:<{}>", m.from), &[250], "sender").await?;
    for to in &m.to {
        cmd(
            r,
            &format!("RCPT TO:<{to}>"),
            &[250, 251],
            &format!("recipient {to}"),
        )
        .await?;
    }
    cmd(r, "DATA", &[354], "DATA").await?;
    // Dot-stuffing (RFC 5321 §4.5.2); our lines are base64 or headers, but be correct anyway.
    let mut body = String::with_capacity(data.len() + 8);
    for line in data.split("\r\n") {
        if line.starts_with('.') {
            body.push('.');
        }
        body.push_str(line);
        body.push_str("\r\n");
    }
    while body.ends_with("\r\n\r\n") {
        body.truncate(body.len() - 2);
    }
    body.push('.');
    cmd(r, &body, &[250], "message").await?;
    let _ = cmd(r, "QUIT", &[221], "QUIT").await;
    Ok(())
}

/// REQ: OBS-010, API-002 (ADR-1144) — connects to `host:port`: the name is resolved through the
/// node's own resolver (REQ: UPS-009, T26.8: an own block list does not stop the alert and a
/// failure names the list), an address that is link-local or the cloud metadata address
/// ([`wrendns_filter::fetch::is_link_local_or_metadata`]) is dropped, and the connection is made to
/// one of the others by address, so the name is not looked up again. Loopback and private
/// addresses stay reachable (a local mail catcher).
async fn connect(host: &str, port: u16) -> Result<TcpStream, String> {
    let at = format!("{host}:{port}");
    let found = crate::node_resolver::resolve_host(host)
        .await
        .map_err(|e| format!("{at}: {e}"))?;
    let allowed: Vec<std::net::SocketAddr> = found
        .iter()
        .filter(|ip| !wrendns_filter::fetch::is_link_local_or_metadata(**ip))
        .map(|ip| std::net::SocketAddr::new(*ip, port))
        .collect();
    if allowed.is_empty() {
        return Err(if found.is_empty() {
            format!("{at}: the server has no address")
        } else {
            format!("{at}: a link-local or cloud-metadata address: refused")
        });
    }
    connect_any(&at, allowed, CONNECT_EACH, TcpStream::connect).await
}

/// REQ: OBS-010 (ADR-1144) — the longest one address gets to answer, like the HTTP client's, so an
/// address that never answers doesn't use up the connect step before the next one is tried.
const CONNECT_EACH: Duration = Duration::from_secs(10);

/// Tries `addrs` in order with `dial`, each for at most `each`; the first connection wins.
async fn connect_any<S, F, Fut>(
    at: &str,
    addrs: Vec<std::net::SocketAddr>,
    each: Duration,
    dial: F,
) -> Result<S, String>
where
    F: Fn(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<S>>,
{
    let mut last = String::new();
    for a in addrs {
        match tokio::time::timeout(each, dial(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = format!("{at}: {e}"),
            Err(_) => last = format!("{at}: no answer"),
        }
    }
    Err(last)
}

/// Sends `m` through `server`.
pub(crate) async fn send(server: &Server, m: &Message) -> Result<(), String> {
    if !valid_address(&m.from) {
        return Err(format!("`from`: `{}` isn't an email address", m.from));
    }
    if m.to.is_empty() || !m.to.iter().all(|t| valid_address(t)) {
        return Err("`to`: give one or more email addresses".into());
    }
    let data = render(m, crate::pipeline::unix_now(), rand::random());
    // REQ: UPS-009 (T26.8) - the server is found through the node's own resolver, so an own block
    // list does not stop the alert and a failure names the list.
    let tcp = tokio::time::timeout(STEP, connect(&server.host, server.port))
        .await
        .map_err(|_| format!("{}:{}: no answer", server.host, server.port))??;
    let name = ServerName::try_from(server.host.clone()).map_err(|e| e.to_string())?;
    match server.security {
        Security::Tls => {
            let s = tokio::time::timeout(STEP, tls(&server.extra_roots)?.connect(name, tcp))
                .await
                .map_err(|_| "TLS handshake timed out".to_owned())?
                .map_err(|e| format!("TLS: {e}"))?;
            let mut r = BufReader::new(s);
            expect_greeting(&mut r).await?;
            session(&mut r, server, m, &data, true).await
        }
        Security::None => {
            let mut r = BufReader::new(tcp);
            expect_greeting(&mut r).await?;
            session(&mut r, server, m, &data, false).await
        }
        Security::StartTls => {
            let mut r = BufReader::new(tcp);
            expect_greeting(&mut r).await?;
            let ext = cmd(&mut r, &format!("EHLO {}", ehlo_name()), &[250], "EHLO").await?;
            if !ext.iter().any(|l| l.eq_ignore_ascii_case("STARTTLS")) {
                return Err(
                    "the mail server doesn't offer STARTTLS (use smtps:// for port 465)".into(),
                );
            }
            cmd(&mut r, "STARTTLS", &[220], "STARTTLS").await?;
            if !r.buffer().is_empty() {
                return Err("the mail server sent data before TLS started".into());
            }
            let s = tokio::time::timeout(
                STEP,
                tls(&server.extra_roots)?.connect(name, r.into_inner()),
            )
            .await
            .map_err(|_| "TLS handshake timed out".to_owned())?
            .map_err(|e| format!("TLS: {e}"))?;
            let mut r = BufReader::new(s);
            session(&mut r, server, m, &data, true).await
        }
    }
}

async fn expect_greeting<S: AsyncRead + Unpin>(r: &mut BufReader<S>) -> Result<(), String> {
    let (code, text) = reply(r).await?;
    if code == 220 {
        Ok(())
    } else {
        // REQ: OBS-010 (ADR-1144) — cut at 200 characters, as the other steps' errors are.
        Err(format!(
            "greeting: {code} {}",
            text.join(" ").chars().take(200).collect::<String>()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: OBS-010 (T9.4) — URLs say how to connect; plain needs its own scheme.
    #[test]
    fn obs_010_smtp_urls() {
        assert_eq!(
            parse_url("smtp://smtp.gmail.com").unwrap(),
            ("smtp.gmail.com".into(), 587, Security::StartTls)
        );
        assert_eq!(
            parse_url("smtps://mail.example.com:2465").unwrap(),
            ("mail.example.com".into(), 2465, Security::Tls)
        );
        assert_eq!(
            parse_url("smtp+insecure://127.0.0.1:1025").unwrap(),
            ("127.0.0.1".into(), 1025, Security::None)
        );
        assert!(parse_url("http://x").is_err());
        assert!(parse_url("smtp://:25").is_err());
    }

    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncReadExt as _, ReadBuf};
    use tokio::net::TcpListener;

    /// A reader that counts the bytes it hands out.
    struct Counting<R> {
        inner: R,
        n: Arc<AtomicUsize>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for Counting<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let r = Pin::new(&mut self.inner).poll_read(cx, buf);
            self.n
                .fetch_add(buf.filled().len() - before, Ordering::Relaxed);
            r
        }
    }

    fn server_at(addr: std::net::SocketAddr) -> Server {
        Server {
            host: addr.ip().to_string(),
            port: addr.port(),
            security: Security::None,
            login: None,
            extra_roots: Vec::new(),
        }
    }

    fn mail() -> Message {
        Message {
            from: "dns@example.com".into(),
            to: vec!["me@example.com".into()],
            subject: "test".into(),
            body: "hello".into(),
        }
    }

    /// A stub on a loopback port that runs `behave` on the first connection.
    async fn stub<F, Fut>(behave: F) -> std::net::SocketAddr
    where
        F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((s, _)) = l.accept().await {
                behave(s).await;
            }
        });
        addr
    }

    /// REQ: OBS-010 (ADR-1144) — a reply line is read within its bound: a source that never ends
    /// a line is stopped after a few KiB, not read to the end.
    #[tokio::test]
    async fn obs_010_a_reply_line_is_read_within_its_bound() {
        let n = Arc::new(AtomicUsize::new(0));
        let src = Counting {
            inner: tokio::io::repeat(b'a').take(4 << 20),
            n: Arc::clone(&n),
        };
        let mut r = BufReader::new(src);
        let e = reply(&mut r).await.unwrap_err();
        assert!(e.contains("too long"), "{e}");
        let read = n.load(Ordering::Relaxed);
        assert!(read <= 16 * 1024, "read {read} bytes of a line with no end");
    }

    /// REQ: OBS-010 (ADR-1144) — the same for a later line of a multi-line reply.
    #[tokio::test]
    async fn obs_010_a_later_line_of_a_reply_is_bounded_too() {
        let n = Arc::new(AtomicUsize::new(0));
        let first: &[u8] = b"250-first\r\n";
        let src = Counting {
            inner: first.chain(tokio::io::repeat(b'b').take(4 << 20)),
            n: Arc::clone(&n),
        };
        let mut r = BufReader::new(src);
        let e = reply(&mut r).await.unwrap_err();
        assert!(e.contains("too long"), "{e}");
        let read = n.load(Ordering::Relaxed);
        assert!(read <= 16 * 1024, "read {read} bytes");
    }

    /// REQ: OBS-010 (ADR-1144) — a reply of more lines than the limit is refused; one at the limit
    /// is read.
    #[tokio::test]
    async fn obs_010_a_reply_has_at_most_so_many_lines() {
        let many: String = (0..150).map(|_| "250-more\r\n").collect::<String>() + "250 end\r\n";
        let mut r = BufReader::new(many.as_bytes());
        let e = reply(&mut r).await.unwrap_err();
        assert!(e.contains("too long"), "{e}");
        let ok: String = (0..99).map(|_| "250-more\r\n").collect::<String>() + "250 end\r\n";
        let mut r = BufReader::new(ok.as_bytes());
        let (code, lines) = reply(&mut r).await.unwrap();
        assert_eq!((code, lines.len()), (250, 100));
    }

    /// REQ: OBS-010 (ADR-1144) — the line bound is on the bytes of a line with its line end: 2,048
    /// are read, 2,049 are refused.
    #[tokio::test]
    async fn obs_010_a_line_of_2048_bytes_is_read_and_2049_is_not() {
        // "250 " + text + CR LF
        let line = |text_len: usize| format!("250 {}\r\n", "a".repeat(text_len));
        let at_limit = line(MAX_LINE - 6);
        assert_eq!(at_limit.len(), MAX_LINE);
        let mut r = BufReader::new(at_limit.as_bytes());
        let (code, lines) = reply(&mut r).await.unwrap();
        assert_eq!((code, lines[0].len()), (250, MAX_LINE - 6));
        let over = line(MAX_LINE - 5);
        assert_eq!(over.len(), MAX_LINE + 1);
        let mut r = BufReader::new(over.as_bytes());
        let e = reply(&mut r).await.unwrap_err();
        assert!(e.contains("too long"), "{e}");
    }

    /// REQ: OBS-010 (ADR-1144) — a line that ends with a bare LF is a line; a NUL byte is data, and
    /// a NUL where the code is makes it not an SMTP reply.
    #[tokio::test]
    async fn obs_010_a_bare_lf_ends_a_line_and_a_nul_is_only_data() {
        let mut r = BufReader::new(&b"250-one\n250 two\n"[..]);
        let (code, lines) = reply(&mut r).await.unwrap();
        assert_eq!(
            (code, lines),
            (250, vec!["one".to_owned(), "two".to_owned()])
        );
        let mut r = BufReader::new(&b"250 a\0b\r\n"[..]);
        let (code, lines) = reply(&mut r).await.unwrap();
        assert_eq!((code, lines), (250, vec!["a\0b".to_owned()]));
        let mut r = BufReader::new(&b"\0\0\0 x\r\n"[..]);
        let e = reply(&mut r).await.unwrap_err();
        assert_eq!(e, "not an SMTP reply");
        // What follows the first line's end is left for the next read.
        let mut r = BufReader::new(&b"250 a\r\n354 b\r\n"[..]);
        assert_eq!(reply(&mut r).await.unwrap().0, 250);
        assert_eq!(reply(&mut r).await.unwrap().0, 354);
    }

    /// REQ: OBS-010 (ADR-1144) — a reply of 100 lines is read; the 101st line is refused.
    #[tokio::test]
    async fn obs_010_the_101st_line_of_a_reply_is_refused() {
        let reply_of =
            |n: usize| (1..n).map(|_| "250-more\r\n").collect::<String>() + "250 end\r\n";
        let at_limit = reply_of(MAX_LINES);
        let mut r = BufReader::new(at_limit.as_bytes());
        assert_eq!(reply(&mut r).await.unwrap().1.len(), MAX_LINES);
        let over = reply_of(MAX_LINES + 1);
        let mut r = BufReader::new(over.as_bytes());
        let e = reply(&mut r).await.unwrap_err();
        assert!(e.contains("too long"), "{e}");
    }

    /// REQ: OBS-010 (ADR-1144) — the text of a greeting that isn't 220 is cut at 200 characters,
    /// however many lines of it there are.
    #[tokio::test]
    async fn obs_010_a_greeting_error_is_cut_at_200_characters() {
        let text = "x".repeat(1000);
        let long: String = format!("421-{text}\r\n").repeat(MAX_LINES - 1) + "421 end\r\n";
        let mut r = BufReader::new(long.as_bytes());
        let e = expect_greeting(&mut r).await.unwrap_err();
        assert!(e.starts_with("greeting: 421 "), "{e}");
        assert!(
            e.chars().count() <= "greeting: 421 ".len() + 200,
            "{} characters",
            e.len()
        );
        let mut r = BufReader::new(&b"220 hello\r\n"[..]);
        assert!(expect_greeting(&mut r).await.is_ok());
    }

    /// REQ: OBS-010 (ADR-1144) — an address that never answers is given up on after its own time,
    /// and the next address is tried; when none answers, the last error is the one reported.
    #[tokio::test]
    async fn obs_010_the_next_address_is_tried_when_one_never_answers() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        let silent: std::net::SocketAddr = "192.0.2.1:25".parse().unwrap();
        let dial = move |a: std::net::SocketAddr| async move {
            if a == silent {
                std::future::pending::<io::Result<TcpStream>>().await
            } else {
                TcpStream::connect(a).await
            }
        };
        let got = tokio::time::timeout(
            Duration::from_secs(5),
            connect_any(
                "host:25",
                vec![silent, live],
                Duration::from_millis(200),
                dial,
            ),
        )
        .await
        .expect("not held up by the first address")
        .unwrap();
        assert_eq!(got.peer_addr().unwrap(), live);
        let e = connect_any(
            "host:25",
            vec![silent],
            Duration::from_millis(50),
            move |_| std::future::pending::<io::Result<TcpStream>>(),
        )
        .await
        .unwrap_err();
        assert_eq!(e, "host:25: no answer");
        // A refused address is passed over at once too.
        let refused = {
            let t = TcpListener::bind("127.0.0.1:0").await.unwrap();
            t.local_addr().unwrap()
        };
        let got = connect_any(
            "host:25",
            vec![refused, live],
            Duration::from_secs(5),
            TcpStream::connect,
        )
        .await
        .unwrap();
        assert_eq!(got.peer_addr().unwrap(), live);
    }

    /// REQ: OBS-010 (ADR-1144) — a server that sends bytes and no newline is cut off at the bound,
    /// quickly, not read until the step times out.
    #[tokio::test]
    async fn obs_010_a_server_that_never_ends_a_line_is_cut_off() {
        let addr = stub(|mut s| async move {
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..1024 {
                if s.write_all(&chunk).await.is_err() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        })
        .await;
        let r = tokio::time::timeout(Duration::from_secs(5), send(&server_at(addr), &mail()))
            .await
            .expect("cut off within the bound, not at the step timeout");
        let e = r.unwrap_err();
        assert!(e.contains("too long"), "{e}");
    }

    /// REQ: OBS-010 (ADR-1144) — what a server that isn't an SMTP server said is not in the error.
    #[tokio::test]
    async fn obs_010_a_non_smtp_reply_is_not_echoed() {
        let addr = stub(|mut s| async move {
            let _ = s
                .write_all(b"SSH-2.0-OpenSSH_9.6 private-banner-text\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;
        let e = send(&server_at(addr), &mail()).await.unwrap_err();
        assert!(e.contains("not an SMTP reply"), "{e}");
        assert!(
            !e.contains("OpenSSH") && !e.contains("SSH-2.0") && !e.contains("banner"),
            "{e}"
        );
    }

    /// REQ: OBS-010 (ADR-1144) — a literal address of the link-local or metadata class is not
    /// connected to.
    #[tokio::test]
    async fn obs_010_smtp_does_not_connect_to_a_link_local_address() {
        for host in [
            "169.254.169.254",
            "169.254.1.1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
        ] {
            let server = Server {
                host: host.to_owned(),
                port: 25,
                security: Security::None,
                login: None,
                extra_roots: Vec::new(),
            };
            let r = tokio::time::timeout(Duration::from_secs(5), send(&server, &mail()))
                .await
                .unwrap_or_else(|_| panic!("{host}: refused at once, not after a connect attempt"));
            let e = r.unwrap_err();
            assert!(e.contains("link-local"), "{host}: {e}");
        }
    }

    /// REQ: OBS-010 (ADR-1144) — a loopback mail catcher still works: a whole message goes through.
    #[tokio::test]
    async fn obs_010_smtp_still_reaches_a_loopback_catcher() {
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        let addr = stub(|s| async move {
            let (rd, mut wr) = tokio::io::split(s);
            let mut rd = BufReader::new(rd);
            let _ = wr.write_all(b"220 stub ready\r\n").await;
            let mut data = String::new();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                if rd.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        let _ = wr.write_all(b"250 queued\r\n").await;
                    } else {
                        data.push_str(&line);
                    }
                    continue;
                }
                let up = line.to_ascii_uppercase();
                let answer: &[u8] = if up.starts_with("EHLO") {
                    b"250-stub\r\n250 SIZE 1000000\r\n"
                } else if up.starts_with("DATA") {
                    in_data = true;
                    b"354 go\r\n"
                } else if up.starts_with("QUIT") {
                    let _ = wr.write_all(b"221 bye\r\n").await;
                    break;
                } else {
                    b"250 ok\r\n"
                };
                let _ = wr.write_all(answer).await;
            }
            let _ = tx.send(data);
        })
        .await;
        send(&server_at(addr), &mail()).await.unwrap();
        let got = rx.await.unwrap();
        assert!(got.contains("Subject: test"), "{got}");
    }

    /// REQ: OBS-010 (T9.4) — the message: encoded subject, base64 body, a correct date.
    #[test]
    fn obs_010_smtp_message() {
        let m = Message {
            from: "dns@example.com".into(),
            to: vec!["me@example.com".into(), "you@example.com".into()],
            subject: "Upstream down: quad9 ⚠".into(),
            body: "line one\n.dot line".into(),
        };
        let r = render(&m, 1_791_306_352, 7);
        assert!(r.contains("To: me@example.com, you@example.com\r\n"));
        assert!(r.contains("Subject: =?UTF-8?B?"));
        assert!(
            r.contains("Date: Tue, 06 Oct 2026 17:05:52 +0000\r\n"),
            "{r}"
        );
        assert!(r.contains("Content-Transfer-Encoding: base64"));
        assert_eq!(rfc5322_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert!(!valid_address("a@b>\r\nRCPT TO:<x@y"));
    }
}
