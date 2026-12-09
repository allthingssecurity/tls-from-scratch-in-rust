//! HTTP/1.1, the text that travels inside the sealed records (RFC 9112):
//! a start line, header lines, an empty line, then the body.

use std::io::{self, BufRead, Read, Write};

/// Longest line and largest body veil accepts: a limit, not a promise.
const MAX_LINE: u64 = 8 * 1024;
const MAX_HEADERS: usize = 100;
pub const MAX_BODY: usize = 64 << 20;

/// A request or a response up to its empty line: the first line, and the
/// headers in the order they came.
#[derive(Debug, Default)]
pub struct Head {
    pub start: String,
    pub headers: Vec<(String, String)>,
}

impl Head {
    /// The first header with this name; names ignore case (RFC 9110 5.1).
    pub fn get(&self, name: &str) -> Option<&str> {
        let mut same = self.headers.iter().filter(|(n, _)| {
            n.eq_ignore_ascii_case(name) // "Content-Length" = "content-length"
        });
        same.next().map(|(_, v)| v.as_str())
    }

    /// A response's status code: `HTTP/1.1 200 OK` gives 200.
    pub fn status(&self) -> io::Result<u16> {
        let mut words = self.start.split(' ');
        match (words.next(), words.next().map(str::parse)) {
            (Some(v), Some(Ok(code))) if v.starts_with("HTTP/1.") => Ok(code),
            _ => Err(bad(format!("not a status line: {:?}", self.start))),
        }
    }

    /// The bytes of the head, ending with the empty line.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!("{}\r\n", self.start);
        for (name, value) in &self.headers {
            out += &format!("{name}: {value}\r\n");
        }
        out += "\r\n";
        out.into_bytes()
    }

    /// Drop every header with this name.
    pub fn remove(&mut self, name: &str) {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
    }

    /// Replace a header, or add it at the end.
    pub fn set(&mut self, name: &str, value: &str) {
        self.remove(name);
        self.headers.push((name.to_string(), value.to_string()));
    }
}

fn bad(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// One line, without its CR LF.
fn line(r: &mut impl BufRead) -> io::Result<String> {
    let mut bytes = Vec::new();
    r.take(MAX_LINE).read_until(b'\n', &mut bytes)?;
    if bytes.is_empty() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if !bytes.ends_with(b"\r\n") {
        return Err(bad("a line must end in CR LF".into()));
    }
    bytes.truncate(bytes.len() - 2);
    String::from_utf8(bytes).map_err(|_| bad("a line is not text".into()))
}

/// The start line and the headers, up to the empty line.
pub fn read_head(r: &mut impl BufRead) -> io::Result<Head> {
    let start = line(r)?;
    let mut headers = Vec::new();
    loop {
        let text = line(r)?;
        if text.is_empty() {
            return Ok(Head { start, headers });
        }
        let Some((name, value)) = text.split_once(':') else {
            return Err(bad(format!("a header without ':': {text:?}")));
        };
        headers.push((name.to_string(), value.trim().to_string()));
        if headers.len() > MAX_HEADERS {
            return Err(bad("too many headers".into()));
        }
    }
}

/// How a message says where its body ends (RFC 9112 6.3).
#[derive(Debug, PartialEq)]
pub enum Framing {
    /// No body at all.
    Empty,
    /// `Content-Length: n`: exactly n bytes.
    Length(usize),
    /// `Transfer-Encoding: chunked`: pieces, each with its size in front.
    Chunked,
    /// Neither: the body is everything until the connection closes.
    UntilClose,
}

impl Framing {
    /// `response`: a response with neither header runs until the close;
    /// a request with neither has no body.
    pub fn of(head: &Head, response: bool) -> io::Result<Framing> {
        if response {
            let status = head.status()?;
            // 1xx, 204 and 304 never have a body (RFC 9112 6.3)
            if status < 200 || status == 204 || status == 304 {
                return Ok(Framing::Empty);
            }
        }
        if let Some(te) = head.get("Transfer-Encoding") {
            if te.eq_ignore_ascii_case("chunked") {
                return Ok(Framing::Chunked);
            }
            return Err(bad(format!("Transfer-Encoding {te:?}")));
        }
        if let Some(n) = head.get("Content-Length") {
            let n: usize = n.parse().map_err(|_| bad(format!("length {n}")))?;
            if n > MAX_BODY {
                return Err(bad(format!("a body of {n} bytes")));
            }
            return Ok(Framing::Length(n));
        }
        Ok(if response {
            Framing::UntilClose
        } else {
            Framing::Empty
        })
    }
}

/// The body, read the way `framing` says.
pub fn read_body(
    r: &mut impl BufRead,
    framing: &Framing,
) -> io::Result<Vec<u8>> {
    match framing {
        Framing::Empty => Ok(Vec::new()),
        Framing::Length(n) => {
            let mut body = vec![0; *n];
            r.read_exact(&mut body)?;
            Ok(body)
        }
        Framing::Chunked => read_chunked(r),
        Framing::UntilClose => {
            let mut body = Vec::new();
            r.take(MAX_BODY as u64 + 1).read_to_end(&mut body)?;
            if body.len() > MAX_BODY {
                return Err(bad("the body is too large".into()));
            }
            Ok(body)
        }
    }
}

/// RFC 9112 7.1: each chunk is its size in hex on a line, that many
/// bytes, and CR LF; a chunk of size 0 ends the body.
pub fn read_chunked(r: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let size_line = line(r)?;
        // "1a;name=value": anything after ';' is an extension, ignored
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| bad(format!("chunk size {hex:?}")))?;
        if size == 0 {
            break;
        }
        if body.len() + size > MAX_BODY {
            return Err(bad("the body is too large".into()));
        }
        let start = body.len();
        body.resize(start + size, 0);
        r.read_exact(&mut body[start..])?;
        if !line(r)?.is_empty() {
            return Err(bad("a chunk must end in CR LF".into()));
        }
    }
    // optional trailer lines, then the empty line
    while !line(r)?.is_empty() {}
    Ok(body)
}

/// A whole message: the head, then the body. The body's framing headers
/// are replaced by one Content-Length, so the reader needs no other rule.
pub fn write_message(
    w: &mut impl Write,
    head: &mut Head,
    body: &[u8],
) -> io::Result<()> {
    head.remove("Transfer-Encoding");
    head.set("Content-Length", &body.len().to_string());
    w.write_all(&head.to_bytes())?;
    w.write_all(body)?;
    w.flush()
}

/// The smallest polite GET: the path, the host, and a promise to close
/// the connection after one answer.
pub fn get_request(host: &str, path: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: veil/{}\r\n\
         Accept: */*\r\n\
         Connection: close\r\n\r\n",
        crate::VERSION
    )
    .into_bytes()
}

/// `https://host[:port]/path` into its three parts.
pub fn split_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("{url}: veil fetches https:// addresses"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port = p.parse().map_err(|_| format!("{url}: port {p}"))?;
            (h, port)
        }
        None => (authority, 443),
    };
    if host.is_empty() {
        return Err(format!("{url}: no host name"));
    }
    Ok((host.to_ascii_lowercase(), port, path.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that hands out at most `step` bytes per read, the way a
    /// network does: a line or a chunk may arrive in pieces.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\n\
        Transfer-Encoding: chunked\r\n\
        content-type: text/plain\r\n\r\n\
        4\r\nWiki\r\n7;x=y\r\npedia i\r\nB\r\nn \r\nchunks.\r\n0\r\n\r\n";

    #[test]
    fn chunked_in_every_size_of_piece() {
        for step in 1..=CHUNKED.len() {
            let t = Trickle {
                data: CHUNKED,
                step,
            };
            let mut r = io::BufReader::with_capacity(3, t);
            let head = read_head(&mut r).unwrap();
            assert_eq!(head.status().unwrap(), 200);
            assert_eq!(head.get("Content-Type"), Some("text/plain"));
            let framing = Framing::of(&head, true).unwrap();
            assert_eq!(framing, Framing::Chunked);
            let body = read_body(&mut r, &framing).unwrap();
            assert_eq!(body, b"Wikipedia in \r\nchunks.");
        }
    }

    #[test]
    fn length_and_close_and_empty() {
        let mut r: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let head = read_head(&mut r).unwrap();
        let f = Framing::of(&head, true).unwrap();
        assert_eq!(f, Framing::Length(5));
        assert_eq!(read_body(&mut r, &f).unwrap(), b"hello");

        let mut r: &[u8] = b"HTTP/1.0 200 OK\r\n\r\nto the end";
        let head = read_head(&mut r).unwrap();
        let f = Framing::of(&head, true).unwrap();
        assert_eq!(read_body(&mut r, &f).unwrap(), b"to the end");

        let mut r: &[u8] =
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n";
        let head = read_head(&mut r).unwrap();
        assert_eq!(Framing::of(&head, true).unwrap(), Framing::Empty);

        let mut r: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let head = read_head(&mut r).unwrap();
        assert_eq!(Framing::of(&head, false).unwrap(), Framing::Empty);
    }

    #[test]
    fn refuses_bad_input() {
        for bad in [
            &b"HTTP/1.1 200 OK\nContent-Length: 1\n\n"[..],
            b"HTTP/1.1 200 OK\r\nno colon here\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcd",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab",
        ] {
            let mut r = bad;
            let result = read_head(&mut r).and_then(|h| {
                let f = Framing::of(&h, true)?;
                read_body(&mut r, &f)
            });
            assert!(result.is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn rewrites_framing() {
        let mut r: &[u8] = CHUNKED;
        let mut head = read_head(&mut r).unwrap();
        let body = read_body(&mut r, &Framing::Chunked).unwrap();
        let mut out = Vec::new();
        write_message(&mut out, &mut head, &body).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.ends_with(
                "Content-Length: 22\r\n\r\nWikipedia in \r\nchunks."
            )
        );
        assert!(!text.contains("chunked"));
    }

    #[test]
    fn urls() {
        assert_eq!(
            split_url("https://Example.com").unwrap(),
            ("example.com".into(), 443, "/".into())
        );
        assert_eq!(
            split_url("https://localhost:8443/a/b?c=d").unwrap(),
            ("localhost".into(), 8443, "/a/b?c=d".into())
        );
        assert!(split_url("http://example.com/").is_err());
    }
}
