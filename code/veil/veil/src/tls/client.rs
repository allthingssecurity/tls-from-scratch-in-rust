//! A TLS 1.3 client: one handshake with X25519 and AES-128-GCM, then
//! sealed application data both ways.

use crate::random::random_bytes;
use crate::tls::alert;
use crate::tls::handshake::{self as hs, Assembler};
use crate::tls::keys::{
    Schedule, TrafficKeys, Transcript, certificate_verify_content, verify_data,
};
use crate::tls::record::{self, Protection, Record, RecordError};
use crate::tls::verify::{self, Trust};
use crate::tls::wire::DecodeError;
use crate::x25519;
use std::fmt;
use std::io::{self, Write};
use std::net::TcpStream;

#[derive(Debug)]
pub enum TlsError {
    Io(io::Error),
    /// veil found a problem and sent the server this alert.
    Sent(u8, String),
    /// The server sent this alert.
    Received(u8),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            TlsError::Io(e) => write!(f, "{e}"),
            TlsError::Sent(_, why) => write!(f, "{why}"),
            TlsError::Received(code) => {
                write!(f, "server sent alert {} ({code})", alert::name(*code))
            }
        }
    }
}

impl From<io::Error> for TlsError {
    fn from(e: io::Error) -> Self {
        TlsError::Io(e)
    }
}

fn bad(code: u8, why: &str) -> TlsError {
    TlsError::Sent(code, why.into())
}

fn fail<T>(code: u8, why: &str) -> Result<T, TlsError> {
    Err(bad(code, why))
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

/// The connection's state: the socket, the keys each way (none until
/// ServerHello), and handshake bytes not yet made into messages.
pub struct Client {
    stream: TcpStream,
    read: Option<Protection>,
    write: Option<Protection>,
    pending: Assembler,
    /// Types of the handshake messages that came after the handshake.
    pub skipped: Vec<u8>,
}

impl Client {
    /// Run the handshake with the server at the other end of `stream`.
    /// `log` hears one line per step.
    pub fn connect(
        stream: TcpStream,
        host: &str,
        trust: &Trust,
        log: &mut dyn FnMut(String),
    ) -> Result<Client, TlsError> {
        let mut c = Client {
            stream,
            read: None,
            write: None,
            pending: Assembler::default(),
            skipped: Vec::new(),
        };
        match c.handshake(host, trust, log) {
            Ok(()) => Ok(c),
            Err(TlsError::Sent(code, why)) => {
                // tell the server why, sealed if keys are in place
                log(format!("-> Alert: {} ({code})", alert::name(code)));
                let _ = c.send_record(record::ALERT, &alert::fatal(code));
                Err(TlsError::Sent(code, why))
            }
            Err(e) => Err(e),
        }
    }
}

impl Client {
    fn handshake(
        &mut self,
        host: &str,
        trust: &Trust,
        log: &mut dyn FnMut(String),
    ) -> Result<(), TlsError> {
        // 1. hello with my key share
        let private: [u8; 32] = random_32()?;
        let public = x25519::public_key(&private);
        let random = random_32()?;
        // a 32-byte session id: middlebox compatibility (RFC 9846 E.4)
        let session_id = random_32()?;
        let hello = hs::client_hello(&random, &session_id, &public, host);
        self.send_record(record::HANDSHAKE, &hello)?;
        let mut transcript = Transcript::default();
        transcript.add(&hello);
        log(format!("-> ClientHello, {} bytes", hello.len()));

        // 2. hello with yours
        let msg = self.expect(hs::SERVER_HELLO, log)?;
        let sh = hs::parse_server_hello(&msg[4..])?;
        if sh.session_id != session_id {
            return fail(alert::ILLEGAL_PARAMETER, "session id not echoed");
        }
        if sh.version != hs::TLS13 {
            return fail(alert::PROTOCOL_VERSION, "not TLS 1.3");
        }
        if sh.cipher_suite != hs::TLS_AES_128_GCM_SHA256
            || sh.key_share.0 != hs::X25519
        {
            return fail(
                alert::ILLEGAL_PARAMETER,
                "suite or group not offered",
            );
        }
        let theirs: [u8; 32] =
            sh.key_share.1.as_slice().try_into().map_err(|_| {
                bad(alert::ILLEGAL_PARAMETER, "X25519 key is 32 bytes")
            })?;
        let shared = x25519::shared_secret(&private, &theirs)
            .map_err(|_| bad(alert::ILLEGAL_PARAMETER, "zero shared secret"))?;
        transcript.add(&msg);
        log("<- ServerHello: TLS_AES_128_GCM_SHA256, x25519".into());

        // 3. from now on everything is sealed
        let schedule = Schedule::new(&shared, &transcript.hash());
        let server_keys = TrafficKeys::from_secret(&schedule.server_handshake);
        let client_keys = TrafficKeys::from_secret(&schedule.client_handshake);
        self.read = Some(Protection::new(server_keys));
        let msg = self.expect(hs::ENCRYPTED_EXTENSIONS, log)?;
        let exts = hs::parse_encrypted_extensions(&msg[4..])?;
        transcript.add(&msg);
        let names: Vec<String> =
            exts.into_iter().map(hs::extension_name).collect();
        let shown = if names.is_empty() { "(none)".to_string() } else { names.join(", ") };
        log(format!("<- EncryptedExtensions: {shown}"));

        // 4. here's my certificate
        let msg = self.expect(hs::CERTIFICATE, log)?;
        let certs = hs::parse_certificate(&msg[4..])?;
        let leaf = verify::chain(&certs, host, trust, log)?;
        transcript.add(&msg);

        // 5. here's proof I hold its key
        let msg = self.expect(hs::CERTIFICATE_VERIFY, log)?;
        let (scheme, signature) = hs::parse_certificate_verify(&msg[4..])?;
        let content = certificate_verify_content(&transcript.hash(), true);
        verify::signature(&leaf, scheme, &content, &signature)?;
        transcript.add(&msg);
        log(format!(
            "<- CertificateVerify: {}, valid",
            verify::name(scheme)
        ));

        // 6. here's proof we saw the same conversation
        let msg = self.expect(hs::FINISHED, log)?;
        let expected =
            verify_data(&schedule.server_handshake, &transcript.hash());
        if msg[4..] != expected {
            return fail(alert::DECRYPT_ERROR, "server Finished is wrong");
        }
        transcript.add(&msg);
        log("<- Finished: equal to veil's own".into());

        // the application keys come from the transcript up to here
        let (client_app, server_app) = schedule.application(&transcript.hash());
        // the dummy ChangeCipherSpec of compatibility mode, then my proof
        self.stream
            .write_all(&[record::CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1])?;
        self.write = Some(Protection::new(client_keys));
        let mine = verify_data(&schedule.client_handshake, &transcript.hash());
        self.send_record(record::HANDSHAKE, &hs::message(hs::FINISHED, &mine))?;
        log("-> Finished".into());
        self.read =
            Some(Protection::new(TrafficKeys::from_secret(&server_app)));
        self.write =
            Some(Protection::new(TrafficKeys::from_secret(&client_app)));
        Ok(())
    }
}

fn random_32() -> Result<[u8; 32], TlsError> {
    Ok(random_bytes(32)?.try_into().expect("32 bytes"))
}

impl Client {
    /// Write one record, sealed once there are keys for writing.
    fn send_record(&mut self, kind: u8, content: &[u8]) -> io::Result<()> {
        let record = match &mut self.write {
            Some(p) => p.seal(kind, content),
            None => Record {
                content_type: kind,
                body: content.to_vec(),
            },
        };
        self.stream.write_all(&record.to_bytes())
    }

    /// Read the next record that carries something: open it if there are
    /// keys, skip the dummy ChangeCipherSpec, and turn an alert into an
    /// error. Returns (type, content), or None when the server hung up.
    fn read_record(&mut self) -> Result<Option<(u8, Vec<u8>)>, TlsError> {
        loop {
            let r = match Record::read(&mut self.stream) {
                Ok(r) => r,
                Err(RecordError::Io(e))
                    if e.kind() == io::ErrorKind::UnexpectedEof =>
                {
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
                // before ServerHello, records are plain (and alerts may be)
                None if r.content_type != record::APPLICATION_DATA => {
                    (r.content_type, r.body)
                }
                _ => return fail(alert::UNEXPECTED_MESSAGE, "record type"),
            };
            if kind == record::ALERT {
                let code = content.get(1).copied().unwrap_or(0);
                return Err(TlsError::Received(code));
            }
            return Ok(Some((kind, content)));
        }
    }

    /// The next handshake message, which must be of type `want`.
    fn expect(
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
    /// messages after the handshake are read and skipped: they serve a
    /// later reconnection, which veil does not do.
    pub fn receive(&mut self) -> Result<Option<Vec<u8>>, TlsError> {
        loop {
            match self.read_record() {
                Ok(Some((record::APPLICATION_DATA, data))) => {
                    return Ok(Some(data));
                }
                Ok(Some((record::HANDSHAKE, msg))) => {
                    self.skipped.push(msg.first().copied().unwrap_or(0));
                }
                Ok(Some(_)) => {
                    return fail(alert::UNEXPECTED_MESSAGE, "record type");
                }
                Ok(None) | Err(TlsError::Received(0)) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }
}
