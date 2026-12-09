//! veil as a certificate authority: P-256 keys in files, and certificates
//! written in DER, field by field, then signed with chapter 8's ECDSA.
//! Writing is reading in reverse: each field is a TLV, and a container's
//! value is the items inside it, written first.

use crate::bignum::Big;
use crate::curve::Curve;
use crate::der::{self, Reader, seq, tlv};
use crate::ecdsa;
use crate::hashalg::HashAlg;
use crate::sha256::sha256;
use crate::time::Time;

pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub const P256: &str = "1.2.840.10045.3.1.7";
pub const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";

/// A P-256 private number and its public point (04 x y).
pub struct KeyPair {
    pub d: Big,
    pub point: Vec<u8>,
}

impl KeyPair {
    /// The public point is d times the curve's starting point G.
    pub fn from_private(d: Big) -> Result<KeyPair, String> {
        let curve = Curve::p256();
        if d.is_zero() || d >= curve.n {
            return Err("private number must be between 1 and n - 1".into());
        }
        let point = curve.encode(&curve.mul(&d, &curve.g));
        Ok(KeyPair { d, point })
    }

    /// A fresh key from the OS's random source: 32 bytes, drawn again
    /// in the rare case they are not below n.
    pub fn random() -> Result<KeyPair, String> {
        loop {
            let bytes =
                crate::random::random_bytes(32).map_err(|e| e.to_string())?;
            if let Ok(key) = KeyPair::from_private(Big::from_be_bytes(&bytes)) {
                return Ok(key);
            }
        }
    }

    /// RFC 5915 3, "EC PRIVATE KEY": version 1, the private number,
    /// [0] the curve, [1] the public point.
    pub fn to_der(&self) -> Vec<u8> {
        let d = self.d.to_be_bytes(32).expect("d is below n");
        seq(
            der::SEQUENCE,
            &[
                der::integer(&[1]),
                tlv(der::OCTET_STRING, &d),
                seq(0xa0, &[der::oid(P256)]),
                seq(0xa1, &[der::bit_string(&self.point)]),
            ],
        )
    }

    /// Read a key file's block: RFC 5915's "EC PRIVATE KEY", or the same
    /// thing wrapped in PKCS #8's "PRIVATE KEY" (RFC 5958), which
    /// openssl 3 writes by default.
    pub fn from_pem_block(
        label: &str,
        bytes: &[u8],
    ) -> Result<KeyPair, String> {
        let e = |e: der::Error| e.to_string();
        let inner = match label {
            "EC PRIVATE KEY" => bytes.to_vec(),
            "PRIVATE KEY" => {
                let mut r = Reader::new(bytes)
                    .expect(der::SEQUENCE)
                    .map_err(e)?
                    .reader();
                r.expect(der::INTEGER).map_err(e)?; // version 0
                let mut alg = r.expect(der::SEQUENCE).map_err(e)?.reader();
                let kind =
                    der::oid_to_string(&alg.expect(der::OID).map_err(e)?)
                        .map_err(e)?;
                let curve =
                    der::oid_to_string(&alg.expect(der::OID).map_err(e)?)
                        .map_err(e)?;
                if kind != EC_PUBLIC_KEY || curve != P256 {
                    return Err(format!("not a P-256 key: {kind} {curve}"));
                }
                r.expect(der::OCTET_STRING).map_err(e)?.value.to_vec()
            }
            _ => return Err(format!("not a private key: {label}")),
        };
        let mut k = Reader::new(&inner)
            .expect(der::SEQUENCE)
            .map_err(e)?
            .reader();
        k.expect(der::INTEGER).map_err(e)?; // version 1
        let d =
            Big::from_be_bytes(k.expect(der::OCTET_STRING).map_err(e)?.value);
        if let Some(params) = k.optional(0xa0).map_err(e)? {
            let curve = params.reader().expect(der::OID).map_err(e)?;
            if der::oid_to_string(&curve).map_err(e)? != P256 {
                return Err("veil's keys are P-256 only".into());
            }
        }
        KeyPair::from_private(d)
    }
}

/// SubjectPublicKeyInfo for a P-256 point.
pub fn public_key_info(point: &[u8]) -> Vec<u8> {
    let alg = seq(der::SEQUENCE, &[der::oid(EC_PUBLIC_KEY), der::oid(P256)]);
    seq(der::SEQUENCE, &[alg, der::bit_string(point)])
}

/// A name with one part, CN (2.5.4.3), as a UTF8String.
pub fn common_name(cn: &str) -> Vec<u8> {
    let pair = seq(
        der::SEQUENCE,
        &[der::oid("2.5.4.3"), tlv(der::UTF8_STRING, cn.as_bytes())],
    );
    seq(der::SEQUENCE, &[seq(der::SET, &[pair])])
}

/// RFC 7093 2, method 1: a key's identifier is the first 20 bytes of the
/// SHA-256 of its bytes (RFC 5280 suggests SHA-1, which veil lacks).
pub fn key_id(point: &[u8]) -> Vec<u8> {
    sha256(point)[..20].to_vec()
}

/// Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE,
/// extnValue OCTET STRING }. DER leaves out a FALSE critical (X.690 11.5).
fn extension(oid: &str, critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut parts = vec![der::oid(oid)];
    if critical {
        parts.push(der::boolean(true));
    }
    parts.push(tlv(der::OCTET_STRING, &value));
    seq(der::SEQUENCE, &parts)
}

/// keyUsage as a BIT STRING of up to 8 named bits; DER drops the unused
/// zero bits at the end and says how many (X.690 11.2.2).
fn key_usage(bits: u8) -> Vec<u8> {
    tlv(der::BIT_STRING, &[bits.trailing_zeros().min(7) as u8, bits])
}

/// What a certificate says, before it is signed.
pub struct Request<'a> {
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub not_before: Time,
    pub days: i64,
    pub point: &'a [u8],
    pub extensions: Vec<Vec<u8>>,
}

/// TBSCertificate, then the signature over its bytes (RFC 5280 4.1).
/// The serial is made from the key and the date, so the bytes repeat;
/// a real CA draws it at random.
pub fn sign(req: &Request, issuer_key: &KeyPair) -> Vec<u8> {
    let alg = seq(der::SEQUENCE, &[der::oid(ECDSA_SHA256)]);
    let mut serial =
        sha256(&[req.point, req.not_before.digits().as_bytes()].concat())[..16]
            .to_vec();
    serial[0] = serial[0] & 0x7f | 0x10; // positive, 16 bytes
    let validity = seq(
        der::SEQUENCE,
        &[
            req.not_before.to_der(),
            req.not_before.add_days(req.days).to_der(),
        ],
    );
    let tbs = seq(
        der::SEQUENCE,
        &[
            seq(0xa0, &[der::integer(&[2])]), // version 3
            der::integer(&serial),
            alg.clone(),
            req.issuer.to_vec(),
            validity,
            req.subject.to_vec(),
            public_key_info(req.point),
            seq(0xa3, &[seq(der::SEQUENCE, &req.extensions)]),
        ],
    );
    let curve = Curve::p256();
    let sig = ecdsa::sign(&curve, HashAlg::Sha256, &issuer_key.d, &tbs);
    seq(der::SEQUENCE, &[tbs, alg, der::bit_string(&sig.to_der())])
}

/// A root: a certificate that signs itself. CA:TRUE, and its key may
/// sign certificates and revocation lists.
pub fn make_root(key: &KeyPair, cn: &str, now: Time, days: i64) -> Vec<u8> {
    let name = common_name(cn);
    let extensions = vec![
        extension("2.5.29.19", true, seq(der::SEQUENCE, &[der::boolean(true)])),
        extension("2.5.29.15", true, key_usage(0x06)), // keyCertSign, cRLSign
        extension(
            "2.5.29.14",
            false,
            tlv(der::OCTET_STRING, &key_id(&key.point)),
        ),
    ];
    let req = Request {
        issuer: &name,
        subject: &name,
        not_before: now,
        days,
        point: &key.point,
        extensions,
    };
    sign(&req, key)
}

/// A server's certificate: CA:FALSE, a key for signing, serverAuth, and
/// its names: DNS names, and IP addresses for anything that parses as
/// one. The issuer's name is copied from its certificate, byte for byte.
pub fn issue(
    issuer_key: &KeyPair,
    issuer_name: &[u8],
    key: &KeyPair,
    names: &[&str],
    now: Time,
    days: i64,
) -> Vec<u8> {
    let alt: Vec<Vec<u8>> = names
        .iter()
        .map(|n| match n.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => tlv(0x87, &ip.octets()),
            Err(_) => tlv(0x82, n.as_bytes()),
        })
        .collect();
    let server_auth = der::oid(crate::x509::SERVER_AUTH);
    let aki = seq(der::SEQUENCE, &[tlv(0x80, &key_id(&issuer_key.point))]);
    let extensions = vec![
        extension("2.5.29.19", true, seq(der::SEQUENCE, &[])),
        extension("2.5.29.15", true, key_usage(0x80)), // digitalSignature
        extension("2.5.29.37", false, seq(der::SEQUENCE, &[server_auth])),
        extension("2.5.29.17", false, seq(der::SEQUENCE, &alt)),
        extension(
            "2.5.29.14",
            false,
            tlv(der::OCTET_STRING, &key_id(&key.point)),
        ),
        extension("2.5.29.35", false, aki),
    ];
    let subject = common_name(names[0]);
    let req = Request {
        issuer: issuer_name,
        subject: &subject,
        not_before: now,
        days,
        point: &key.point,
        extensions,
    };
    sign(&req, issuer_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{AltName, Certificate, PublicKey};

    #[test]
    fn root_and_leaf_read_back() {
        let root = KeyPair::from_private(Big::from_u64(7)).unwrap();
        let leaf = KeyPair::from_private(Big::from_u64(11)).unwrap();
        let now = Time::parse("20261209000000Z").unwrap();
        let r =
            Certificate::from_der(&make_root(&root, "Test Root", now, 3650))
                .unwrap();
        assert!(r.self_issued());
        assert_eq!(r.ca, Some((true, None)));
        assert_eq!(r.key_usage, Some(0x0600));
        r.signed_by(&r.key).unwrap();
        let der = issue(
            &root,
            &r.subject.der,
            &leaf,
            &["localhost", "127.0.0.1"],
            now,
            90,
        );
        let l = Certificate::from_der(&der).unwrap();
        assert_eq!(l.issuer.text, "CN=Test Root");
        assert_eq!(l.subject.text, "CN=localhost");
        assert_eq!(
            l.alt_names,
            [
                AltName::Dns("localhost".into()),
                AltName::Ip(vec![127, 0, 0, 1])
            ]
        );
        assert_eq!(l.not_after.digits(), "20270309000000Z");
        assert!(
            matches!(&l.key, PublicKey::Ec("P-256", p) if *p == leaf.point)
        );
        l.signed_by(&r.key).unwrap();
        assert!(l.signed_by(&l.key).is_err());
        // the key file round trip
        let k =
            KeyPair::from_pem_block("EC PRIVATE KEY", &root.to_der()).unwrap();
        assert_eq!(k.point, root.point);
    }
}
