//! A TLS 1.3 server: the other side of chapter 10's handshake. It reads
//! a ClientHello, picks what veil speaks, and sends ServerHello,
//! EncryptedExtensions, its certificates, a signature over the
//! transcript and Finished.

use crate::bignum::Big;
use crate::curve::Curve;
use crate::ecdsa;
use crate::hashalg::HashAlg;
use crate::sha256::sha256;
use crate::tls::alert;
use crate::tls::client::random_32;
use crate::tls::conn::{Connection, TlsError, bad, fail};
use crate::tls::handshake::{self as hs, extension, protocol_list};
use crate::tls::keys::{
    Schedule, Transcript, certificate_verify_content, verify_data,
};
use crate::tls::record;
use crate::tls::wire::{DecodeError, Reader, put_list};
use crate::x25519;
use std::net::TcpStream;

/// ecdsa_secp256r1_sha256: the one signature veil's server makes.
pub const ECDSA_P256_SHA256: u16 = 0x0403;

/// What the server proves itself with: its chain (its own certificate
/// first, as DER) and the P-256 private number of the first one.
pub struct Identity {
    pub chain: Vec<Vec<u8>>,
    pub key: Big,
}

/// What a ClientHello offers, as far as veil's server cares.
#[derive(Debug, Default)]
pub struct ClientHello {
    pub session_id: Vec<u8>,
    pub suites: Vec<u16>,
    pub versions: Vec<u16>,
    pub groups: Vec<u16>,
    pub shares: Vec<(u16, Vec<u8>)>,
    pub schemes: Vec<u16>,
    pub name: Option<String>,
    pub protocols: Vec<String>,
}

fn u16s(mut r: Reader, what: &'static str) -> Result<Vec<u16>, DecodeError> {
    let mut out = Vec::new();
    while !r.is_empty() {
        out.push(r.u16(what)?);
    }
    Ok(out)
}

/// RFC 9846 4.2.2, the body after the 4-byte header. Extensions veil
/// does not use are skipped (RFC 9846 4.3: never an error).
pub fn parse_client_hello(body: &[u8]) -> Result<ClientHello, DecodeError> {
    let mut r = Reader::new(body);
    let mut h = ClientHello::default();
    r.u16("legacy_version")?;
    r.take(32, "random")?;
    h.session_id = r.list(1, "legacy_session_id")?.rest().to_vec();
    h.suites = u16s(r.list(2, "cipher_suites")?, "cipher suite")?;
    r.list(1, "legacy_compression_methods")?;
    let mut exts = r.list(2, "extensions")?;
    r.end("ClientHello")?;
    while !exts.is_empty() {
        let ext_type = exts.u16("extension type")?;
        let mut d = exts.list(2, "extension data")?;
        match ext_type {
            hs::SUPPORTED_VERSIONS => {
                h.versions = u16s(d.list(1, "versions")?, "version")?;
            }
            hs::SUPPORTED_GROUPS => {
                h.groups = u16s(d.list(2, "named_group_list")?, "group")?;
            }
            hs::SIGNATURE_ALGORITHMS => {
                let list = d.list(2, "supported_signature_algorithms")?;
                h.schemes = u16s(list, "signature scheme")?;
            }
            hs::KEY_SHARE => {
                let mut list = d.list(2, "client_shares")?;
                while !list.is_empty() {
                    let group = list.u16("key share group")?;
                    let key = list.list(2, "key_exchange")?.rest().to_vec();
                    h.shares.push((group, key));
                }
            }
            hs::SERVER_NAME => {
                let mut list = d.list(2, "server_name_list")?;
                if list.u8("name_type")? == 0 {
                    let name = list.list(2, "host_name")?.rest();
                    h.name = Some(String::from_utf8_lossy(name).into());
                }
            }
            hs::ALPN => {
                let mut list = d.list(2, "protocol_name_list")?;
                while !list.is_empty() {
                    let name = list.list(1, "protocol_name")?.rest();
                    h.protocols.push(String::from_utf8_lossy(name).into());
                }
            }
            _ => continue, // not read: its data is skipped whole
        }
        d.end("extension")?;
    }
    Ok(h)
}

/// RFC 9846 4.2.3 and 4.2.4: ServerHello, and HelloRetryRequest, a
/// ServerHello with the special random and a key_share that names only
/// the group the server wants.
fn server_hello(random: &[u8; 32], session_id: &[u8], share: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03]; // legacy_version, as in ClientHello
    body.extend_from_slice(random);
    put_list(&mut body, 1, session_id); // echoed: compatibility mode
    body.extend_from_slice(&hs::TLS_AES_128_GCM_SHA256.to_be_bytes());
    body.push(0); // legacy_compression_method
    let mut ext = Vec::new();
    extension(&mut ext, hs::SUPPORTED_VERSIONS, &hs::TLS13.to_be_bytes());
    extension(&mut ext, hs::KEY_SHARE, share);
    put_list(&mut body, 2, &ext);
    hs::message(hs::SERVER_HELLO, &body)
}

/// RFC 9846 4.5.1: an empty request context, then each certificate with
/// an empty list of extensions.
fn certificate_body(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for cert in chain {
        put_list(&mut list, 3, cert);
        put_list(&mut list, 2, &[]);
    }
    let mut body = vec![0]; // certificate_request_context: empty
    put_list(&mut body, 3, &list);
    body
}

/// RFC 9846 4.1: after a HelloRetryRequest the transcript starts with
/// a stand-in for the first ClientHello: type 254 and its hash.
fn message_hash(first_hello: &[u8]) -> Vec<u8> {
    let mut out = vec![254, 0, 0, 32];
    out.extend_from_slice(&sha256(first_hello));
    out
}

/// What the handshake settled, for the log and the page.
#[derive(Debug, Default)]
pub struct Agreed {
    pub name: Option<String>,
    pub protocol: Option<String>,
}

/// Run the server's side of the handshake on a new connection.
pub fn accept(
    stream: TcpStream,
    id: &Identity,
    log: &mut dyn FnMut(String),
) -> Result<(Connection, Agreed), TlsError> {
    let mut c = Connection::new(stream);
    match handshake(&mut c, id, log) {
        Ok(agreed) => Ok((c, agreed)),
        Err(TlsError::Sent(code, why)) => {
            log(format!("-> Alert: {} ({code})", alert::name(code)));
            c.send_alert(code);
            Err(TlsError::Sent(code, why))
        }
        Err(e) => Err(e),
    }
}

/// Is there anything both sides speak? If not, say which alert.
fn check_offer(h: &ClientHello) -> Result<(), TlsError> {
    if !h.versions.contains(&hs::TLS13) {
        return fail(alert::PROTOCOL_VERSION, "client lacks TLS 1.3");
    }
    if !h.suites.contains(&hs::TLS_AES_128_GCM_SHA256) {
        return fail(alert::HANDSHAKE_FAILURE, "no suite in common");
    }
    if !h.groups.contains(&hs::X25519) {
        return fail(alert::HANDSHAKE_FAILURE, "no group in common");
    }
    if !h.schemes.contains(&ECDSA_P256_SHA256) {
        return fail(alert::HANDSHAKE_FAILURE, "no signature in common");
    }
    Ok(())
}

fn x25519_share(h: &ClientHello) -> Option<[u8; 32]> {
    let (_, key) = h.shares.iter().find(|(g, _)| *g == hs::X25519)?;
    key.as_slice().try_into().ok()
}

fn handshake(
    c: &mut Connection,
    id: &Identity,
    log: &mut dyn FnMut(String),
) -> Result<Agreed, TlsError> {
    // 1. the client's offer
    let mut msg = c.expect(hs::CLIENT_HELLO, log)?;
    let mut hello = parse_client_hello(&msg[4..])?;
    log(describe(&hello));
    check_offer(&hello)?;
    let mut transcript = Transcript::default();
    let mut agreed = Agreed::default();
    let mut ccs_sent = false;
    let theirs = match x25519_share(&hello) {
        Some(key) => key,
        None => {
            // X25519 is listed but has no key share: ask again, once
            let hrr = server_hello(
                &hs::HELLO_RETRY_REQUEST,
                &hello.session_id,
                &hs::X25519.to_be_bytes(),
            );
            transcript.add(&message_hash(&msg));
            transcript.add(&hrr);
            c.send_record(record::HANDSHAKE, &hrr)?;
            log("-> HelloRetryRequest: x25519, please".into());
            if !hello.session_id.is_empty() {
                c.send_dummy_ccs()?;
                ccs_sent = true;
            }
            msg = c.expect(hs::CLIENT_HELLO, log)?;
            hello = parse_client_hello(&msg[4..])?;
            log(describe(&hello));
            check_offer(&hello)?;
            x25519_share(&hello).ok_or_else(|| {
                bad(alert::ILLEGAL_PARAMETER, "still no x25519 share")
            })?
        }
    };
    transcript.add(&msg);
    // ALPN (RFC 7301 3.2): http/1.1 if offered; offered but absent is an
    // error; not offered at all is fine
    if !hello.protocols.is_empty() {
        if !hello.protocols.iter().any(|p| p == "http/1.1") {
            return fail(alert::NO_APPLICATION_PROTOCOL, "no http/1.1");
        }
        agreed.protocol = Some("http/1.1".into());
    }
    agreed.name = hello.name.clone();

    // 2. my hello, with my half of the key exchange
    let private = random_32()?;
    let mut share = hs::X25519.to_be_bytes().to_vec();
    put_list(&mut share, 2, &x25519::public_key(&private));
    let sh = server_hello(&random_32()?, &hello.session_id, &share);
    c.send_record(record::HANDSHAKE, &sh)?;
    transcript.add(&sh);
    log("-> ServerHello: TLS_AES_128_GCM_SHA256, x25519".into());
    // RFC 9846 E.4: a client that sent a session id gets the dummy
    // ChangeCipherSpec right after the server's first message
    if !hello.session_id.is_empty() && !ccs_sent {
        c.send_dummy_ccs()?;
        log("-> ChangeCipherSpec (compatibility mode)".into());
    }
    let shared = x25519::shared_secret(&private, &theirs)
        .map_err(|_| bad(alert::ILLEGAL_PARAMETER, "zero shared secret"))?;

    // 3. the rest of my flight, sealed with my handshake key
    let schedule = Schedule::new(&shared, &transcript.hash());
    c.set_write_keys(&schedule.server_handshake);
    c.set_read_keys(&schedule.client_handshake);
    let mut ext = Vec::new();
    if let Some(p) = &agreed.protocol {
        extension(&mut ext, hs::ALPN, &protocol_list(&[p]));
    }
    let mut body = Vec::new();
    put_list(&mut body, 2, &ext);
    send(c, &mut transcript, hs::ENCRYPTED_EXTENSIONS, &body)?;
    log(format!(
        "-> EncryptedExtensions: ALPN {}",
        agreed.protocol.as_deref().unwrap_or("(none asked)")
    ));
    let chain = certificate_body(&id.chain);
    send(c, &mut transcript, hs::CERTIFICATE, &chain)?;
    log(format!("-> Certificate: {} certificate(s)", id.chain.len()));
    sign(c, &mut transcript, id)?;
    log("-> CertificateVerify: ecdsa_secp256r1_sha256".into());
    let mine = verify_data(&schedule.server_handshake, &transcript.hash());
    send(c, &mut transcript, hs::FINISHED, &mine)?;
    log("-> Finished".into());

    // 4. the client's proof, over the transcript up to my Finished
    let (client_app, server_app) = schedule.application(&transcript.hash());
    let expected = verify_data(&schedule.client_handshake, &transcript.hash());
    let msg = c.expect(hs::FINISHED, log)?;
    if !crate::ct::eq(&msg[4..], &expected) {
        return fail(alert::DECRYPT_ERROR, "client Finished is wrong");
    }
    log("<- Finished: equal to veil's own".into());
    c.start_application(client_app, server_app);
    Ok(agreed)
}

/// One handshake message: sealed, sent, and added to the transcript.
fn send(
    c: &mut Connection,
    transcript: &mut Transcript,
    msg_type: u8,
    body: &[u8],
) -> Result<(), TlsError> {
    let msg = hs::message(msg_type, body);
    c.send_record(record::HANDSHAKE, &msg)?;
    transcript.add(&msg);
    Ok(())
}

/// RFC 9846 4.5.2: sign 64 spaces, the server's context string, a zero
/// byte and the transcript hash, with chapter 8's ECDSA and SHA-256.
fn sign(
    c: &mut Connection,
    transcript: &mut Transcript,
    id: &Identity,
) -> Result<(), TlsError> {
    let content = certificate_verify_content(&transcript.hash(), true);
    let sig = ecdsa::sign(&Curve::p256(), HashAlg::Sha256, &id.key, &content);
    let mut body = ECDSA_P256_SHA256.to_be_bytes().to_vec();
    put_list(&mut body, 2, &sig.to_der());
    send(c, transcript, hs::CERTIFICATE_VERIFY, &body)
}

/// One line for the log: what the client offered.
fn describe(h: &ClientHello) -> String {
    let groups: Vec<String> = h.shares.iter().map(|(g, _)| group(*g)).collect();
    format!(
        "<- ClientHello: name {}, ALPN {}, session id {} bytes, \
         key shares {}",
        h.name.as_deref().unwrap_or("(none)"),
        if h.protocols.is_empty() {
            "(none)".to_string()
        } else {
            h.protocols.join(" ")
        },
        h.session_id.len(),
        if groups.is_empty() {
            "(none)".to_string()
        } else {
            groups.join(" ")
        }
    )
}

fn group(g: u16) -> String {
    match g {
        0x001d => "x25519".into(),
        0x0017 => "P-256".into(),
        0x0018 => "P-384".into(),
        0x11ec => "X25519MLKEM768".into(),
        // RFC 8701: values like 0x8a8a mean nothing; browsers send them
        // to check that servers skip what they do not know
        g if g & 0x0f0f == 0x0a0a && g >> 8 == g & 0xff => "GREASE".into(),
        _ => format!("{g:#06x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_its_own_client_hello() {
        let ch = hs::client_hello(
            &[1; 32],
            &[2; 32],
            &[9; 32],
            "localhost",
            &["http/1.1"],
        );
        let h = parse_client_hello(&ch[4..]).unwrap();
        assert_eq!(h.session_id, [2; 32]);
        assert_eq!(h.suites, [hs::TLS_AES_128_GCM_SHA256]);
        assert_eq!(h.versions, [hs::TLS13]);
        assert_eq!(h.groups, [hs::X25519]);
        assert_eq!(h.shares, [(hs::X25519, vec![9; 32])]);
        assert!(h.schemes.contains(&ECDSA_P256_SHA256));
        assert_eq!(h.name.as_deref(), Some("localhost"));
        assert_eq!(h.protocols, ["http/1.1"]);
        assert!(check_offer(&h).is_ok());
    }

    #[test]
    fn server_hello_reads_back() {
        let mut share = hs::X25519.to_be_bytes().to_vec();
        put_list(&mut share, 2, &[7; 32]);
        let sh = server_hello(&[5; 32], &[2; 32], &share);
        let back = hs::parse_server_hello(&sh[4..]).unwrap();
        assert_eq!(back.session_id, [2; 32]);
        assert_eq!(back.version, hs::TLS13);
        assert_eq!(back.key_share, (hs::X25519, vec![7; 32]));
    }

    #[test]
    fn alpn_bytes() {
        // research/facts.md: the extension for http/1.1 alone
        let mut ext = Vec::new();
        extension(&mut ext, hs::ALPN, &protocol_list(&["http/1.1"]));
        let want = [
            0x00, 0x10, 0x00, 0x0b, 0x00, 0x09, 0x08, b'h', b't', b't', b'p',
            b'/', b'1', b'.', b'1',
        ];
        assert_eq!(ext, want);
    }
}
