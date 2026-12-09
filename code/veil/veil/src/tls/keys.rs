//! The key schedule (RFC 9846 section 7): every key of a connection,
//! grown from the X25519 shared secret with HKDF, each with a label.

use crate::hkdf::{self, HASH_LEN};
use crate::hmac::hmac_sha256;
use crate::sha256::{Sha256, sha256};
use crate::tls::wire::put_list;

pub type Secret = [u8; HASH_LEN];

/// RFC 9846 7.1, HkdfLabel: the output length, "tls13 " + label, and a
/// context (usually a transcript hash), each list with its length.
pub fn hkdf_label(label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let mut info = (len as u16).to_be_bytes().to_vec();
    put_list(&mut info, 1, format!("tls13 {label}").as_bytes());
    put_list(&mut info, 1, context);
    info
}

/// RFC 9846 7.1: HKDF-Expand-Label, HKDF's expand with that label as
/// its `info`, so every output says what it is for.
pub fn expand_label(
    secret: &[u8],
    label: &str,
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    hkdf::expand(secret, &hkdf_label(label, context, len), len)
}

/// RFC 9846 7.1: Derive-Secret(Secret, Label, Messages), with the
/// transcript hash of the messages already computed.
pub fn derive_secret(secret: &[u8], label: &str, hash: &[u8]) -> Secret {
    let out = expand_label(secret, label, hash, HASH_LEN);
    out.try_into().expect("32 bytes")
}

/// A running fingerprint of the handshake: every message so far, header
/// included, fed into one SHA-256 that can be read at any moment.
#[derive(Clone, Default)]
pub struct Transcript(Sha256);

impl Transcript {
    pub fn add(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    /// The hash of everything added so far; adding more goes on from here.
    pub fn hash(&self) -> Secret {
        self.0.clone().finish()
    }
}

/// The ladder of secrets for one connection without a pre-shared key.
#[derive(Debug)]
pub struct Schedule {
    pub early: Secret,
    pub derived_for_handshake: Secret,
    pub handshake: Secret,
    pub client_handshake: Secret,
    pub server_handshake: Secret,
    pub derived_for_master: Secret,
    pub master: Secret,
}

impl Schedule {
    /// The first rungs: from the shared secret and the transcript hash of
    /// ClientHello and ServerHello to the two handshake secrets.
    pub fn new(shared_secret: &[u8], hello_hash: &[u8]) -> Schedule {
        let zeros = [0u8; HASH_LEN];
        let empty_hash = sha256(b""); // Transcript-Hash of no messages
        // no pre-shared key: the early secret is HKDF-Extract(0, 0)
        let early = hkdf::extract(&zeros, &zeros);
        let derived_for_handshake =
            derive_secret(&early, "derived", &empty_hash);
        let handshake = hkdf::extract(&derived_for_handshake, shared_secret);
        let client_handshake =
            derive_secret(&handshake, "c hs traffic", hello_hash);
        let server_handshake =
            derive_secret(&handshake, "s hs traffic", hello_hash);
        let derived_for_master =
            derive_secret(&handshake, "derived", &empty_hash);
        let master = hkdf::extract(&derived_for_master, &zeros);
        Schedule {
            early,
            derived_for_handshake,
            handshake,
            client_handshake,
            server_handshake,
            derived_for_master,
            master,
        }
    }

    /// The application secrets, once the transcript runs through the
    /// server's Finished: (client, server).
    pub fn application(&self, hash: &[u8]) -> (Secret, Secret) {
        let client = derive_secret(&self.master, "c ap traffic", hash);
        let server = derive_secret(&self.master, "s ap traffic", hash);
        (client, server)
    }
}

/// The AES-128-GCM key and IV one side writes with (RFC 9846 7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
}

impl TrafficKeys {
    pub fn from_secret(secret: &[u8]) -> TrafficKeys {
        let key = expand_label(secret, "key", b"", 16);
        let iv = expand_label(secret, "iv", b"", 12);
        TrafficKeys {
            key: key.try_into().expect("16 bytes"),
            iv: iv.try_into().expect("12 bytes"),
        }
    }
}

/// RFC 9846 4.5.3: the key for one side's Finished, from its handshake
/// secret.
pub fn finished_key(handshake_secret: &[u8]) -> Secret {
    derive_secret(handshake_secret, "finished", b"")
}

/// RFC 9846 4.5.3: Finished is an HMAC over the transcript hash.
pub fn verify_data(handshake_secret: &[u8], hash: &[u8]) -> Secret {
    hmac_sha256(&finished_key(handshake_secret), hash)
}

/// RFC 9846 4.5.2: what a CertificateVerify signs. 64 spaces, a context
/// string, a zero byte, then the transcript hash.
pub fn certificate_verify_content(hash: &[u8], server: bool) -> Vec<u8> {
    let mut out = vec![0x20; 64];
    let side = if server { "server" } else { "client" };
    out.extend_from_slice(
        format!("TLS 1.3, {side} CertificateVerify").as_bytes(),
    );
    out.push(0);
    out.extend_from_slice(hash);
    out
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
    fn hkdf_label_bytes() {
        // RFC 8448 section 3, "key info" and "iv info"
        assert_eq!(
            hkdf_label("key", b"", 16),
            hex("00 10 09 74 6c 73 31 33 20 6b 65 79 00")
        );
        assert_eq!(
            hkdf_label("iv", b"", 12),
            hex("00 0c 08 74 6c 73 31 33 20 69 76 00")
        );
    }

    #[test]
    fn rfc8448_schedule() {
        // RFC 8448 section 3: the shared secret and the hash of the two
        // hellos in, every rung of the ladder out
        let shared = hex("8bd4054fb55b9d63fdfbacf9f04b9f0d
                          35e6d63f537563efd46272900f89492d");
        let hello_hash = hex("860c06edc07858ee8e78f0e7428c58ed
                              d6b43f2ca3e6e95f02ed063cf0e1cad8");
        let k = Schedule::new(&shared, &hello_hash);
        let want = [
            (k.early, "33ad0a1c607ec03b09e6cd9893680ce2"),
            (k.handshake, "1dc826e93606aa6fdc0aadc12f741b01"),
            (k.client_handshake, "b3eddb126e067f35a780b3abf45e2d8f"),
            (k.server_handshake, "b67b7d690cc16c4e75e54213cb2d37b4"),
            (k.master, "18df06843d13a08bf2a449844c5f8a47"),
        ];
        for (got, start) in want {
            assert_eq!(&got[..16], &hex(start)[..]);
        }
        let keys = TrafficKeys::from_secret(&k.server_handshake);
        assert_eq!(keys.key.to_vec(), hex("3fce516009c21727d0f2e4e86ee403bc"));
        assert_eq!(keys.iv.to_vec(), hex("5d313eb2671276ee13000b30"));
        // the server's Finished over the transcript up to its
        // CertificateVerify (that hash is not printed in the RFC, so
        // check the key instead)
        assert_eq!(
            finished_key(&k.server_handshake).to_vec(),
            hex("008d3b66f816ea559f96b537e885c31f
                 c068bf492c652f01f288a1d8cdc19fc8")
        );
        let full = hex("9608102a0f1ccc6db6250b7b7e417b1a
                        000eaada3daae4777a7686c9ff83df13");
        let (client, server) = k.application(&full);
        assert_eq!(&client[..4], &hex("9e40646c")[..]);
        assert_eq!(&server[..4], &hex("a11af9f0")[..]);
    }

    #[test]
    fn certificate_verify_content_layout() {
        // RFC 9846 4.5.2's own example: a transcript hash of 32 bytes of 01
        let content = certificate_verify_content(&[1; 32], true);
        assert_eq!(content.len(), 64 + 33 + 1 + 32);
        assert_eq!(&content[..64], &[0x20; 64]);
        assert_eq!(&content[64..97], b"TLS 1.3, server CertificateVerify");
        assert_eq!(content[97], 0);
    }

    #[test]
    fn transcript_reads_without_stopping() {
        let mut t = Transcript::default();
        t.add(b"ab");
        let first = t.hash();
        t.add(b"c");
        assert_eq!(first, sha256(b"ab"));
        assert_eq!(t.hash(), sha256(b"abc"));
    }
}
