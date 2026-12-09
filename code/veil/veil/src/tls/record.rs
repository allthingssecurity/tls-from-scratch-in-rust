//! Records (RFC 9846 section 5): TLS's envelopes. A 5-byte header (type,
//! version, length) and then the bytes, sealed with AES-GCM once both
//! sides have keys.

use crate::gcm;
use crate::tls::keys::TrafficKeys;
use std::fmt;
use std::io::{self, Read};

pub const CHANGE_CIPHER_SPEC: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const APPLICATION_DATA: u8 = 23;

/// RFC 9846 5.1 and 5.2: at most 2^14 bytes of content, plus the type
/// byte and up to 255 bytes the cipher adds.
pub const MAX_PLAIN: usize = 1 << 14;
pub const MAX_SEALED: usize = MAX_PLAIN + 256;

pub fn type_name(t: u8) -> &'static str {
    match t {
        CHANGE_CIPHER_SPEC => "ChangeCipherSpec",
        ALERT => "Alert",
        HANDSHAKE => "Handshake",
        APPLICATION_DATA => "ApplicationData",
        _ => "unknown",
    }
}

#[derive(Debug)]
pub enum RecordError {
    Io(io::Error),
    TooLong(usize),
    BadTag,        // a changed byte, or the wrong key: bad_record_mac
    NoContentType, // all zeros inside: unexpected_message
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            RecordError::Io(e) => write!(f, "{e}"),
            RecordError::TooLong(n) => write!(f, "record of {n} bytes"),
            RecordError::BadTag => write!(f, "record does not open (tag)"),
            RecordError::NoContentType => write!(f, "record has no type"),
        }
    }
}

impl From<io::Error> for RecordError {
    fn from(e: io::Error) -> Self {
        RecordError::Io(e)
    }
}

/// One record as it travels: header and body.
#[derive(Debug, Clone)]
pub struct Record {
    pub content_type: u8,
    pub body: Vec<u8>,
}

impl Record {
    pub fn header(content_type: u8, len: usize) -> [u8; 5] {
        // legacy_record_version: always 03 03 on the wire (RFC 9846 5.1)
        let [hi, lo] = (len as u16).to_be_bytes();
        [content_type, 3, 3, hi, lo]
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Record::header(self.content_type, self.body.len()).to_vec();
        out.extend_from_slice(&self.body);
        out
    }

    /// Read exactly one record from the connection.
    pub fn read(r: &mut impl Read) -> Result<Record, RecordError> {
        let mut h = [0u8; 5];
        r.read_exact(&mut h)?;
        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
        if len > MAX_SEALED {
            return Err(RecordError::TooLong(len)); // record_overflow
        }
        let mut body = vec![0; len];
        r.read_exact(&mut body)?;
        Ok(Record {
            content_type: h[0],
            body,
        })
    }
}

/// RFC 9846 5.3: the record's number, 8 bytes, padded on the left to 12
/// and XORed into the IV. A fresh nonce for every record, and both sides
/// count, so the number never travels.
pub fn nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *iv;
    for (b, s) in n[4..].iter_mut().zip(seq.to_be_bytes()) {
        *b ^= s;
    }
    n
}

/// One direction of a protected connection: its keys and the number of
/// records it has sealed or opened so far.
pub struct Protection {
    pub keys: TrafficKeys,
    pub seq: u64,
}

impl Protection {
    pub fn new(keys: TrafficKeys) -> Self {
        Protection { keys, seq: 0 }
    }

    /// RFC 9846 5.2: content, then its real type, sealed; the outside says
    /// "application data", and the header is the associated data.
    pub fn seal(&mut self, content_type: u8, content: &[u8]) -> Record {
        let mut inner = content.to_vec();
        inner.push(content_type);
        let header = Record::header(APPLICATION_DATA, inner.len() + 16);
        let nonce = nonce(&self.keys.iv, self.seq);
        let body = gcm::seal(&self.keys.key, &nonce, &header, &inner)
            .expect("a record is far below GCM's limit");
        self.seq += 1;
        Record {
            content_type: APPLICATION_DATA,
            body,
        }
    }

    /// Check and decrypt a sealed record: (real type, content).
    pub fn open(&mut self, r: &Record) -> Result<(u8, Vec<u8>), RecordError> {
        let header = Record::header(r.content_type, r.body.len());
        let nonce = nonce(&self.keys.iv, self.seq);
        let mut inner = gcm::open(&self.keys.key, &nonce, &header, &r.body)
            .map_err(|_| RecordError::BadTag)?;
        self.seq += 1;
        // RFC 9846 5.4: the last non-zero byte is the type; zeros after it
        // are padding
        while inner.last() == Some(&0) {
            inner.pop();
        }
        let content_type = inner.pop().ok_or(RecordError::NoContentType)?;
        if inner.len() > MAX_PLAIN {
            return Err(RecordError::TooLong(inner.len()));
        }
        Ok((content_type, inner))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 8448 section 3: the client's Finished, sealed with the client's
    // handshake key, record number 0
    fn client_keys() -> TrafficKeys {
        TrafficKeys {
            key: hex("dbfaa693d1762c5b666af5d950258d01").try_into().unwrap(),
            iv: hex("5bd3c71b836e0b76bb73265f").try_into().unwrap(),
        }
    }
    const FINISHED: &str = "14000020a8ec436d677634ae525ac1fcebe11a03
                            9ec17694fac6e98527b642f2edd5ce61";
    const RECORD: &str = "170303003575ec4dc238cce60b298044a71e219c
                          56cc77b0517fe9b93c7a4bfc44d87f38f80338ac
                          98fc46deb384bd1caeacab6867d726c40546";

    #[test]
    fn seal_rfc8448_client_finished() {
        let sealed =
            Protection::new(client_keys()).seal(HANDSHAKE, &hex(FINISHED));
        // 5 header + 36 content + 1 type + 16 tag = 58 bytes
        assert_eq!(sealed.to_bytes(), hex(RECORD));
    }

    #[test]
    fn open_rfc8448_client_finished() {
        let bytes = hex(RECORD);
        let r = Record::read(&mut &bytes[..]).unwrap();
        let (t, content) = Protection::new(client_keys()).open(&r).unwrap();
        assert_eq!((t, content), (HANDSHAKE, hex(FINISHED)));
    }

    #[test]
    fn a_changed_header_byte_is_refused() {
        // the header is the associated data: a different length field
        // breaks the tag even though the body is untouched
        let bytes = hex(RECORD);
        let mut r = Record::read(&mut &bytes[..]).unwrap();
        r.content_type = HANDSHAKE;
        let opened = Protection::new(client_keys()).open(&r);
        assert!(matches!(opened, Err(RecordError::BadTag)));
    }

    #[test]
    fn nonce_is_iv_xor_number() {
        let iv = [0x5b; 12];
        assert_eq!(nonce(&iv, 0), iv);
        let n = nonce(&iv, 1);
        assert_eq!(n[11], 0x5a);
        assert_eq!(n[..11], iv[..11]);
    }
}
