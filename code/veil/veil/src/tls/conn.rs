//! One side of a TLS connection, client or server: records out, records
//! in, and what a peer may send once the handshake is over.

use crate::tls::alert;
use crate::tls::handshake::{self as hs, Assembler};
use crate::tls::keys::{Secret, TrafficKeys, expand_label};
use crate::tls::record::{self, Protection, Record, RecordError};
use crate::tls::wire::DecodeError;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;

#[derive(Debug)]
pub enum TlsError {
    Io(io::Error),
    /// veil found a problem and sent the other side this alert.
    Sent(u8, String),
    /// The other side sent this alert.
    Received(u8),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            TlsError::Io(e) => write!(f, "{e}"),
            TlsError::Sent(_, why) => write!(f, "{why}"),
            TlsError::Received(code) => {
                write!(f, "received alert {} ({code})", alert::name(*code))
            }
        }
    }
}

impl std::error::Error for TlsError {}

impl From<io::Error> for TlsError {
    fn from(e: io::Error) -> Self {
        TlsError::Io(e)
    }
}

impl From<DecodeError> for TlsError {
    fn from(e: DecodeError) -> Self {
        TlsError::Sent(alert::DECODE_ERROR, e.to_string())
    }
}

impl From<RecordError> for TlsError {
    fn from(e: RecordError) -> Self {
        let code = match e {
            RecordError::Io(e) => return TlsError::Io(e),
            RecordError::TooLong(_) => alert::RECORD_OVERFLOW,
            RecordError::BadTag => alert::BAD_RECORD_MAC,
            RecordError::NoContentType => alert::UNEXPECTED_MESSAGE,
        };
        TlsError::Sent(code, e.to_string())
    }
}

pub fn bad(code: u8, why: &str) -> TlsError {
    TlsError::Sent(code, why.into())
}

pub fn fail<T>(code: u8, why: &str) -> Result<T, TlsError> {
    Err(bad(code, why))
}

/// How the other side ended the connection, as far as veil has read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Open,
    /// A sealed close_notify alert: everything sent has arrived.
    CloseNotify,
    /// The socket closed with no close_notify: maybe cut short.
    Eof,
}

/// What came after the handshake, for the log.
#[derive(Debug, Default)]
pub struct Seen {
    pub tickets: usize,
    pub key_updates: usize,
    pub data_records: usize,
    pub data_bytes: usize,
}

/// The connection: the socket, the keys each way (none until the hellos
/// are done), handshake bytes not yet made into messages, and data
/// opened but not yet read.
pub struct Connection {
    stream: TcpStream,
    read: Option<Protection>,
    write: Option<Protection>,
    pending: Assembler,
    unread: Vec<u8>,
    /// The application secrets each way, for KeyUpdate.
    secrets: Option<(Secret, Secret)>,
    pub end: End,
    pub seen: Seen,
}

impl Connection {
    pub fn new(stream: TcpStream) -> Connection {
        Connection {
            stream,
            read: None,
            write: None,
            pending: Assembler::default(),
            unread: Vec::new(),
            secrets: None,
            end: End::Open,
            seen: Seen::default(),
        }
    }

    pub fn set_read_keys(&mut self, secret: &[u8]) {
        self.read = Some(Protection::new(TrafficKeys::from_secret(secret)));
    }

    pub fn set_write_keys(&mut self, secret: &[u8]) {
        self.write = Some(Protection::new(TrafficKeys::from_secret(secret)));
    }

    /// The handshake is over: from now on, records carry data.
    pub fn start_application(&mut self, read: Secret, write: Secret) {
        self.set_read_keys(&read);
        self.set_write_keys(&write);
        self.secrets = Some((read, write));
    }

    /// Write one record, sealed once there are keys for writing.
    pub fn send_record(&mut self, kind: u8, content: &[u8]) -> io::Result<()> {
        let record = match &mut self.write {
            Some(p) => p.seal(kind, content),
            None => Record {
                content_type: kind,
                body: content.to_vec(),
            },
        };
        self.stream.write_all(&record.to_bytes())
    }

    /// RFC 9846 E.4: the one-byte ChangeCipherSpec record of
    /// compatibility mode, never sealed.
    pub fn send_dummy_ccs(&mut self) -> io::Result<()> {
        self.stream
            .write_all(&[record::CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1])
    }

    /// Tell the other side why, then give up (sealed if keys exist).
    pub fn send_alert(&mut self, code: u8) {
        let _ = self.send_record(record::ALERT, &alert::fatal(code));
    }

    /// Read the next record that carries something: open it if there are
    /// keys, skip the dummy ChangeCipherSpec, and turn an alert into an
    /// error. None: the other side closed, and `end` says how.
    fn read_record(&mut self) -> Result<Option<(u8, Vec<u8>)>, TlsError> {
        loop {
            let r = match Record::read(&mut self.stream) {
                Ok(r) => r,
                Err(RecordError::Io(e))
                    if e.kind() == io::ErrorKind::UnexpectedEof =>
                {
                    self.end = End::Eof;
                    return Ok(None);
                }
                Err(e) => return Err(e.into()),
            };
            // RFC 9846 5: a ChangeCipherSpec of the one byte 01 is dropped
            if r.content_type == record::CHANGE_CIPHER_SPEC && r.body == [1] {
                continue;
            }
            let (kind, content) = match &mut self.read {
                Some(p) if r.content_type == record::APPLICATION_DATA => {
                    p.open(&r)?
                }
                // before the keys, records are plain (and alerts may be)
                None if r.content_type != record::APPLICATION_DATA => {
                    (r.content_type, r.body)
                }
                // OpenSSL's client, refusing the server's certificate before
                // it has keys of its own, sends its alert plain; take it
                // while nothing sealed has come in (never a close_notify)
                Some(p)
                    if r.content_type == record::ALERT
                        && p.seq == 0
                        && self.secrets.is_none()
                        && r.body.get(1) != Some(&0) =>
                {
                    (r.content_type, r.body)
                }
                _ => return fail(alert::UNEXPECTED_MESSAGE, "record type"),
            };
            if kind == record::ALERT {
                // RFC 9846 6.1: close_notify (0) is the polite end
                if content.get(1) == Some(&0) {
                    self.end = End::CloseNotify;
                    return Ok(None);
                }
                let code = content.get(1).copied().unwrap_or(0);
                return Err(TlsError::Received(code));
            }
            return Ok(Some((kind, content)));
        }
    }

    /// The next handshake message, which must be of type `want`.
    pub fn expect(
        &mut self,
        want: u8,
        log: &mut dyn FnMut(String),
    ) -> Result<Vec<u8>, TlsError> {
        loop {
            if let Some(msg) = self.pending.next_message()? {
                if msg[0] != want {
                    let got = hs::type_name(msg[0]);
                    log(format!("<- {got}, expected {}", hs::type_name(want)));
                    return fail(alert::UNEXPECTED_MESSAGE, "message order");
                }
                return Ok(msg);
            }
            match self.read_record()? {
                Some((record::HANDSHAKE, bytes)) => self.pending.push(&bytes),
                Some(_) => {
                    return fail(alert::UNEXPECTED_MESSAGE, "not a handshake");
                }
                None => {
                    return Err(TlsError::Io(
                        io::ErrorKind::UnexpectedEof.into(),
                    ));
                }
            }
        }
    }

    /// Seal `data` as application data (at most 2^14 bytes a record).
    pub fn send(&mut self, data: &[u8]) -> io::Result<()> {
        for piece in data.chunks(record::MAX_PLAIN) {
            self.send_record(record::APPLICATION_DATA, piece)?;
        }
        Ok(())
    }

    /// The next piece of application data, or None at the end. Handshake
    /// messages may still arrive between pieces (RFC 9846 4.7).
    pub fn receive(&mut self) -> Result<Option<Vec<u8>>, TlsError> {
        loop {
            while let Some(msg) = self.pending.next_message()? {
                self.after_handshake(&msg)?;
            }
            match self.read_record()? {
                Some((record::APPLICATION_DATA, data)) => {
                    self.seen.data_records += 1;
                    self.seen.data_bytes += data.len();
                    return Ok(Some(data));
                }
                Some((record::HANDSHAKE, bytes)) => self.pending.push(&bytes),
                Some(_) => {
                    return fail(alert::UNEXPECTED_MESSAGE, "record type");
                }
                None => return Ok(None),
            }
        }
    }

    /// A handshake message after the handshake.
    fn after_handshake(&mut self, msg: &[u8]) -> Result<(), TlsError> {
        match msg[0] {
            // RFC 9846 4.7.1: a ticket for a later, faster reconnection.
            // veil does not reconnect that way, so it reads the ticket and
            // sets it aside, as the RFC allows.
            hs::NEW_SESSION_TICKET => self.seen.tickets += 1,
            // RFC 9846 4.7.3: the sender moved to its next key
            hs::KEY_UPDATE => {
                let Some((read, write)) = self.secrets.take() else {
                    return fail(alert::UNEXPECTED_MESSAGE, "KeyUpdate");
                };
                let asked = match msg.get(4..) {
                    Some([0]) => false,
                    Some([1]) => true,
                    _ => return fail(alert::DECODE_ERROR, "KeyUpdate"),
                };
                let read = next_secret(&read);
                self.set_read_keys(&read);
                let write = if asked {
                    // answer, under the old key, then move on too
                    let answer = hs::message(hs::KEY_UPDATE, &[0]);
                    self.send_record(record::HANDSHAKE, &answer)?;
                    let next = next_secret(&write);
                    self.set_write_keys(&next);
                    next
                } else {
                    write
                };
                self.secrets = Some((read, write));
                self.seen.key_updates += 1;
            }
            t => {
                let why = format!("{} after the handshake", hs::type_name(t));
                return fail(alert::UNEXPECTED_MESSAGE, &why);
            }
        }
        Ok(())
    }

    /// RFC 9846 6.1: say we are done writing (close_notify, level 1).
    pub fn close(&mut self) -> io::Result<()> {
        self.send_record(record::ALERT, &[1, 0])?;
        self.stream.flush()
    }

    pub fn peer(&self) -> io::Result<std::net::SocketAddr> {
        self.stream.peer_addr()
    }
}

/// RFC 9846 7.2: application_traffic_secret_N+1 =
/// HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "", 32)
fn next_secret(secret: &[u8]) -> Secret {
    let next = expand_label(secret, "traffic upd", b"", 32);
    next.try_into().expect("32 bytes")
}

/// Read and Write make the connection look like any byte stream, so
/// chapter 11's HTTP code reads it the way it reads a file. A line of
/// HTTP may end in one record and go on in the next: `unread` holds the
/// rest of the last record until it is asked for.
impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.unread.is_empty() {
            match self.receive().map_err(io::Error::other)? {
                Some(data) => self.unread = data,
                None if self.end == End::CloseNotify => return Ok(0),
                // RFC 9112 9.8: without close_notify the data may have
                // been cut short; say so instead of a quiet end
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "closed without close_notify",
                    ));
                }
            }
        }
        let n = buf.len().min(self.unread.len());
        buf[..n].copy_from_slice(&self.unread[..n]);
        self.unread.drain(..n);
        Ok(n)
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.send(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
