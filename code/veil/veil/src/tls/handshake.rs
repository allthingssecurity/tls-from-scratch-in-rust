//! Handshake messages (RFC 9846 section 4): a type byte, a 3-byte length,
//! then the message. veil writes one ClientHello and reads the server's
//! replies.

use crate::tls::wire::{DecodeError, Reader, put_list};

pub const CLIENT_HELLO: u8 = 1;
pub const SERVER_HELLO: u8 = 2;
pub const NEW_SESSION_TICKET: u8 = 4;
pub const ENCRYPTED_EXTENSIONS: u8 = 8;
pub const CERTIFICATE: u8 = 11;
pub const CERTIFICATE_VERIFY: u8 = 15;
pub const FINISHED: u8 = 20;
pub const KEY_UPDATE: u8 = 24;

pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub const X25519: u16 = 0x001d;
pub const TLS13: u16 = 0x0304;

/// RFC 9846 4.2.3: a ServerHello with this random, SHA-256 of
/// "HelloRetryRequest", is a request to say hello again.
pub const HELLO_RETRY_REQUEST: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02,
    0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
    0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

// extension numbers (RFC 9846 4.3)
pub const SERVER_NAME: u16 = 0;
pub const SUPPORTED_GROUPS: u16 = 10;
pub const SIGNATURE_ALGORITHMS: u16 = 13;
pub const ALPN: u16 = 16;
pub const SUPPORTED_VERSIONS: u16 = 43;
pub const KEY_SHARE: u16 = 51;

/// The signatures chapter 8's code can check, in the order veil prefers.
pub const SIGNATURE_SCHEMES: [u16; 6] = [
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0401, // rsa_pkcs1_sha256 (only inside certificates)
    0x0501, // rsa_pkcs1_sha384 (only inside certificates)
];

pub fn type_name(t: u8) -> &'static str {
    match t {
        CLIENT_HELLO => "ClientHello",
        SERVER_HELLO => "ServerHello",
        ENCRYPTED_EXTENSIONS => "EncryptedExtensions",
        CERTIFICATE => "Certificate",
        CERTIFICATE_VERIFY => "CertificateVerify",
        FINISHED => "Finished",
        NEW_SESSION_TICKET => "NewSessionTicket",
        KEY_UPDATE => "KeyUpdate",
        _ => "a message veil does not use",
    }
}

pub fn extension_name(t: u16) -> String {
    match t {
        SERVER_NAME => "server_name".into(),
        SUPPORTED_GROUPS => "supported_groups".into(),
        SIGNATURE_ALGORITHMS => "signature_algorithms".into(),
        SUPPORTED_VERSIONS => "supported_versions".into(),
        KEY_SHARE => "key_share".into(),
        ALPN => "application_layer_protocol_negotiation".into(),
        _ => format!("extension {t}"),
    }
}

/// Put the 4-byte handshake header in front of a message body.
pub fn message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![msg_type];
    put_list(&mut out, 3, body);
    out
}

pub fn extension(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    put_list(out, 2, data);
}

/// RFC 9846 4.2.2: the smallest ClientHello a TLS 1.3 server accepts:
/// one cipher suite, one group, one key share, and the server's name.
pub fn client_hello(
    random: &[u8; 32],
    session_id: &[u8],
    x25519_public: &[u8; 32],
    host: &str,
    protocols: &[&str],
) -> Vec<u8> {
    let mut body = vec![0x03, 0x03]; // legacy_version: an old number, 3.3
    body.extend_from_slice(random);
    put_list(&mut body, 1, session_id);
    put_list(&mut body, 2, &TLS_AES_128_GCM_SHA256.to_be_bytes());
    put_list(&mut body, 1, &[0]); // compression: "none", the only choice

    let mut ext = Vec::new();
    let mut versions = Vec::new();
    put_list(&mut versions, 1, &TLS13.to_be_bytes());
    extension(&mut ext, SUPPORTED_VERSIONS, &versions);
    let mut groups = Vec::new();
    put_list(&mut groups, 2, &X25519.to_be_bytes());
    extension(&mut ext, SUPPORTED_GROUPS, &groups);
    let mut entry = X25519.to_be_bytes().to_vec();
    put_list(&mut entry, 2, x25519_public);
    let mut shares = Vec::new();
    put_list(&mut shares, 2, &entry);
    extension(&mut ext, KEY_SHARE, &shares);
    let schemes: Vec<u8> = SIGNATURE_SCHEMES
        .iter()
        .flat_map(|s| s.to_be_bytes())
        .collect();
    let mut algorithms = Vec::new();
    put_list(&mut algorithms, 2, &schemes);
    extension(&mut ext, SIGNATURE_ALGORITHMS, &algorithms);
    let mut name = vec![0]; // name_type: host_name
    put_list(&mut name, 2, host.as_bytes());
    let mut names = Vec::new();
    put_list(&mut names, 2, &name);
    extension(&mut ext, SERVER_NAME, &names);
    if !protocols.is_empty() {
        extension(&mut ext, ALPN, &protocol_list(protocols));
    }

    put_list(&mut body, 2, &ext);
    message(CLIENT_HELLO, &body)
}

/// RFC 7301 3.1: ALPN's list of names, each with a 1-byte length.
pub fn protocol_list(protocols: &[&str]) -> Vec<u8> {
    let mut names = Vec::new();
    for p in protocols {
        put_list(&mut names, 1, p.as_bytes());
    }
    let mut list = Vec::new();
    put_list(&mut list, 2, &names);
    list
}

/// What veil needs from a ServerHello.
#[derive(Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub version: u16,
    pub key_share: (u16, Vec<u8>),
}

/// RFC 9846 4.2.3, the body after the 4-byte header.
pub fn parse_server_hello(body: &[u8]) -> Result<ServerHello, DecodeError> {
    let mut r = Reader::new(body);
    r.u16("legacy_version")?;
    let random = r.take(32, "random")?.try_into().expect("32 bytes");
    let session_id = r.list(1, "legacy_session_id_echo")?;
    let session_id = session_id.rest().to_vec();
    let cipher_suite = r.u16("cipher_suite")?;
    r.u8("legacy_compression_method")?;
    let mut exts = r.list(2, "extensions")?;
    r.end("ServerHello")?;
    let (mut version, mut key_share) = (0, (0, Vec::new()));
    while !exts.is_empty() {
        let ext_type = exts.u16("extension type")?;
        let mut data = exts.list(2, "extension data")?;
        match ext_type {
            SUPPORTED_VERSIONS => version = data.u16("selected_version")?,
            KEY_SHARE => {
                let group = data.u16("key share group")?;
                let key = data.list(2, "key_exchange")?.rest().to_vec();
                key_share = (group, key);
            }
            _ => {} // the caller checks what it needs; nothing else is used
        }
        data.end("extension")?;
    }
    Ok(ServerHello {
        random,
        session_id,
        cipher_suite,
        version,
        key_share,
    })
}

/// RFC 9846 4.3.1: EncryptedExtensions is a list of extensions; veil
/// asked for none that need an answer, so it only lists their numbers.
pub fn parse_encrypted_extensions(
    body: &[u8],
) -> Result<Vec<u16>, DecodeError> {
    let mut r = Reader::new(body);
    let mut exts = r.list(2, "extensions")?;
    r.end("EncryptedExtensions")?;
    let mut types = Vec::new();
    while !exts.is_empty() {
        types.push(exts.u16("extension type")?);
        exts.list(2, "extension data")?;
    }
    Ok(types)
}

/// RFC 7301 3.1: the one protocol the server picked from the client's
/// ALPN list, if it answered at all.
pub fn chosen_protocol(body: &[u8]) -> Result<Option<String>, DecodeError> {
    let mut r = Reader::new(body);
    let mut exts = r.list(2, "extensions")?;
    while !exts.is_empty() {
        let ext_type = exts.u16("extension type")?;
        let mut data = exts.list(2, "extension data")?;
        if ext_type == ALPN {
            let mut list = data.list(2, "protocol_name_list")?;
            let name = list.list(1, "protocol_name")?.rest();
            list.end("ALPN: exactly one name")?;
            return Ok(Some(String::from_utf8_lossy(name).into_owned()));
        }
    }
    Ok(None)
}

/// RFC 9846 4.5.1: the server's certificates, its own first, as DER.
pub fn parse_certificate(body: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
    let mut r = Reader::new(body);
    r.list(1, "certificate_request_context")?;
    let mut list = r.list(3, "certificate_list")?;
    r.end("Certificate")?;
    let mut certs = Vec::new();
    while !list.is_empty() {
        certs.push(list.list(3, "cert_data")?.rest().to_vec());
        list.list(2, "certificate extensions")?;
    }
    Ok(certs)
}

/// RFC 9846 4.5.2: the signature scheme and the signature.
pub fn parse_certificate_verify(
    body: &[u8],
) -> Result<(u16, Vec<u8>), DecodeError> {
    let mut r = Reader::new(body);
    let scheme = r.u16("algorithm")?;
    let signature = r.list(2, "signature")?.rest().to_vec();
    r.end("CertificateVerify")?;
    Ok((scheme, signature))
}

/// Handshake messages arrive in records, several to a record or one
/// split over several. This collects bytes and hands out whole messages.
#[derive(Default)]
pub struct Assembler {
    buf: Vec<u8>,
}

/// No handshake message veil reads comes near this.
const MAX_MESSAGE: usize = 1 << 16;

impl Assembler {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The next whole message (header included), if one has arrived.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, DecodeError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = Reader::new(&self.buf[1..4]).number(3, "length")?;
        if len > MAX_MESSAGE {
            return Err(DecodeError {
                what: "handshake message length",
                at: 1,
            });
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        Ok(Some(self.buf.drain(..4 + len).collect()))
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

    #[test]
    fn rfc8448_server_hello() {
        let sh = hex(
            "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155
             772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdb
             f7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304",
        );
        let h = parse_server_hello(&sh[4..]).unwrap();
        assert_eq!(h.cipher_suite, TLS_AES_128_GCM_SHA256);
        assert_eq!(h.version, TLS13);
        assert_eq!(h.key_share.0, X25519);
        assert_eq!(h.key_share.1[..4], hex("c9828876")[..]);
        assert!(h.session_id.is_empty());
    }

    #[test]
    fn a_short_message_is_an_error_not_a_panic() {
        let e = parse_server_hello(&[3, 3, 1, 2]).unwrap_err();
        assert_eq!(e.what, "random");
    }

    #[test]
    fn client_hello_length() {
        let ch = client_hello(&[0; 32], &[0; 32], &[9; 32], "localhost", &[]);
        // 4 header + 2 + 32 + 33 + 4 + 2 + 2 extension list length,
        // then the five extensions: 7 + 8 + 42 + 18 + 18
        assert_eq!(
            ch.len(),
            4 + 2 + 32 + 33 + 4 + 2 + 2 + 7 + 8 + 42 + 18 + 18
        );
        assert_eq!(ch[..4], [1, 0, 0, (ch.len() - 4) as u8]);
    }

    #[test]
    fn messages_split_and_joined() {
        let mut a = Assembler::default();
        a.push(&[8, 0, 0, 2, 0]);
        assert_eq!(a.next_message().unwrap(), None); // half a message: wait
        a.push(&[0, 20, 0, 0, 1, 7]);
        assert_eq!(a.next_message().unwrap(), Some(vec![8, 0, 0, 2, 0, 0]));
        assert_eq!(a.next_message().unwrap(), Some(vec![20, 0, 0, 1, 7]));
        assert!(a.is_empty());
    }
}
