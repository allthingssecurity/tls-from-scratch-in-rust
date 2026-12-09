//! X.509 certificates (RFC 5280, section 4.1), read from DER. A
//! certificate is three items in a SEQUENCE: the statement being signed
//! ("to be signed", TBSCertificate), the signature's algorithm, and the
//! signature. The statement's fields are read in the standard's order.

use crate::bignum::Big;
use crate::curve::Curve;
use crate::der::{self, Reader, Tlv};
use crate::ecdsa;
use crate::hashalg::HashAlg;
use crate::rsa;
use crate::time::Time;

/// How the issuer signed: a kind of signature and a hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigAlg {
    RsaPkcs1(HashAlg),
    RsaPss(HashAlg),
    Ecdsa(HashAlg),
    Other(String),
}

/// The key the certificate vouches for.
#[derive(Clone, Debug)]
pub enum PublicKey {
    Rsa(rsa::PublicKey),
    /// A curve's name ("P-256") and the point's bytes, 04 x y.
    Ec(&'static str, Vec<u8>),
    Other(String),
}

/// A name, as bytes (compared exactly) and as text (`C=US, CN=WE1`).
#[derive(Clone, Debug)]
pub struct Name {
    pub der: Vec<u8>,
    pub text: String,
}

/// One name in subjectAltName.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AltName {
    Dns(String),
    Ip(Vec<u8>),
    Other(u8),
}

/// One extension: what it is, whether a reader that does not know it
/// must refuse the certificate (RFC 5280 4.2), and whether veil read it.
#[derive(Clone, Debug)]
pub struct Extension {
    pub oid: String,
    pub critical: bool,
    pub known: bool,
}

#[derive(Clone, Debug)]
pub struct Certificate {
    pub der: Vec<u8>,
    pub tbs: Vec<u8>,
    pub version: u8,
    pub serial: Vec<u8>,
    pub sig_alg: SigAlg,
    pub issuer: Name,
    pub not_before: Time,
    pub not_after: Time,
    pub subject: Name,
    pub key: PublicKey,
    /// The key's bytes inside its BIT STRING (key identifiers hash them).
    pub key_bytes: Vec<u8>,
    pub extensions: Vec<Extension>,
    pub alt_names: Vec<AltName>,
    /// basicConstraints: may it sign certificates, and how many CAs may
    /// sit below it.
    pub ca: Option<(bool, Option<u64>)>,
    /// keyUsage bits, bit 0 (digitalSignature) as 0x8000.
    pub key_usage: Option<u16>,
    pub ext_key_usage: Option<Vec<String>>,
    pub subject_key_id: Option<Vec<u8>>,
    pub authority_key_id: Option<Vec<u8>>,
    pub signature: Vec<u8>,
}

pub const KEY_CERT_SIGN: u16 = 0x8000 >> 5;
pub const DIGITAL_SIGNATURE: u16 = 0x8000;
pub const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";

fn bad<T>(item: &Tlv, what: &str) -> Result<T, der::Error> {
    Err(der::Error {
        at: item.at,
        what: what.to_string(),
    })
}

impl Certificate {
    /// RFC 5280 4.1, field by field.
    pub fn from_der(bytes: &[u8]) -> Result<Certificate, der::Error> {
        let mut top = Reader::new(bytes);
        let cert = top.expect(der::SEQUENCE)?;
        top.finish()?;
        let mut c = cert.reader();
        let tbs = c.expect(der::SEQUENCE)?;
        let outer_alg = c.expect(der::SEQUENCE)?;
        let sig = c.expect(der::BIT_STRING)?;
        c.finish()?;

        let mut t = tbs.reader();
        // [0] EXPLICIT Version DEFAULT v1: 0 is v1, 2 is v3
        let version = match t.optional(0xa0)? {
            Some(v) => match v.reader().expect(der::INTEGER)?.value {
                [n @ 0..=2] => n + 1,
                _ => return bad(&v, "unknown version"),
            },
            None => 1,
        };
        let serial = t.expect(der::INTEGER)?.value.to_vec();
        let inner_alg = t.expect(der::SEQUENCE)?;
        // RFC 5280 4.1.1.2: the signed copy must name the same algorithm
        if inner_alg.raw != outer_alg.raw {
            return bad(&inner_alg, "the two signature algorithms differ");
        }
        let issuer = name(&t.expect(der::SEQUENCE)?)?;
        let mut validity = t.expect(der::SEQUENCE)?.reader();
        let not_before = Time::from_der(&validity.read()?)?;
        let not_after = Time::from_der(&validity.read()?)?;
        validity.finish()?;
        let subject = name(&t.expect(der::SEQUENCE)?)?;
        let (key, key_bytes) = public_key(&t.expect(der::SEQUENCE)?)?;
        t.optional(0x81)?; // issuerUniqueID and subjectUniqueID: unused
        t.optional(0x82)?;
        let exts = t.optional(0xa3)?;
        t.finish()?;

        let (_, signature) = der::bits(&sig)?;
        let mut cert = Certificate {
            der: bytes.to_vec(),
            tbs: tbs.raw.to_vec(),
            version,
            serial,
            sig_alg: sig_alg(&outer_alg)?,
            issuer,
            not_before,
            not_after,
            subject,
            key,
            key_bytes,
            extensions: Vec::new(),
            alt_names: Vec::new(),
            ca: None,
            key_usage: None,
            ext_key_usage: None,
            subject_key_id: None,
            authority_key_id: None,
            signature: signature.to_vec(),
        };
        if let Some(exts) = exts {
            let mut list = exts.reader().expect(der::SEQUENCE)?.reader();
            while !list.is_empty() {
                cert.extension(&list.expect(der::SEQUENCE)?)?;
            }
        }
        Ok(cert)
    }

    /// Extension ::= SEQUENCE { extnID, critical DEFAULT FALSE, extnValue }.
    /// The value is an OCTET STRING holding more DER.
    fn extension(&mut self, item: &Tlv) -> Result<(), der::Error> {
        let mut r = item.reader();
        let oid = der::oid_to_string(&r.expect(der::OID)?)?;
        let critical = match r.optional(der::BOOLEAN)? {
            Some(b) => b.value == [0xff],
            None => false,
        };
        let inner = r.expect(der::OCTET_STRING)?;
        r.finish()?;
        let mut v = inner.reader();
        match oid.as_str() {
            "2.5.29.17" => {
                // subjectAltName: [2] is a DNS name, [7] an IP address
                let mut names = v.expect(der::SEQUENCE)?.reader();
                while !names.is_empty() {
                    let n = names.read()?;
                    self.alt_names.push(match n.tag {
                        0x82 => AltName::Dns(ascii(&n)?),
                        0x87 => AltName::Ip(n.value.to_vec()),
                        tag => AltName::Other(tag),
                    });
                }
            }
            "2.5.29.19" => {
                // basicConstraints: cA DEFAULT FALSE, pathLen OPTIONAL
                let mut b = v.expect(der::SEQUENCE)?.reader();
                let ca = b.optional(der::BOOLEAN)?;
                let ca = ca.is_some_and(|x| x.value == [0xff]);
                let len = match b.optional(der::INTEGER)? {
                    Some(n) => Some(small(&n)?),
                    None => None,
                };
                b.finish()?;
                self.ca = Some((ca, len));
            }
            "2.5.29.15" => {
                let bits = v.expect(der::BIT_STRING)?;
                let (_, b) = der::bits(&bits)?;
                let first = *b.first().unwrap_or(&0) as u16;
                self.key_usage =
                    Some(first << 8 | *b.get(1).unwrap_or(&0) as u16);
            }
            "2.5.29.37" => {
                let mut list = v.expect(der::SEQUENCE)?.reader();
                let mut uses = Vec::new();
                while !list.is_empty() {
                    uses.push(der::oid_to_string(&list.expect(der::OID)?)?);
                }
                self.ext_key_usage = Some(uses);
            }
            "2.5.29.14" => {
                let id = v.expect(der::OCTET_STRING)?;
                self.subject_key_id = Some(id.value.to_vec());
            }
            "2.5.29.35" => {
                // authorityKeyIdentifier: [0] keyIdentifier OPTIONAL, ...
                let mut a = v.expect(der::SEQUENCE)?.reader();
                if let Some(id) = a.optional(0x80)? {
                    self.authority_key_id = Some(id.value.to_vec());
                }
            }
            _ => {
                self.extensions.push(Extension {
                    oid,
                    critical,
                    known: false,
                });
                return Ok(());
            }
        }
        v.finish()?;
        self.extensions.push(Extension {
            oid,
            critical,
            known: true,
        });
        Ok(())
    }

    /// The issuer's name and this certificate's subject are the same.
    pub fn self_issued(&self) -> bool {
        self.issuer.der == self.subject.der
    }

    /// Did the holder of `key` sign this certificate's statement?
    pub fn signed_by(&self, key: &PublicKey) -> Result<(), String> {
        verify(&self.sig_alg, key, &self.tbs, &self.signature)
    }
}

/// Check a signature over `message` with chapter 8's code: RSA (PKCS #1
/// v1.5 or PSS) or ECDSA, on whatever curve the key names.
pub fn verify(
    alg: &SigAlg,
    key: &PublicKey,
    message: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    match (alg, key) {
        (SigAlg::RsaPkcs1(hash), PublicKey::Rsa(k)) => k
            .verify_pkcs1(*hash, message, sig)
            .map_err(|e| e.to_string()),
        (SigAlg::RsaPss(hash), PublicKey::Rsa(k)) => k
            .verify_pss(*hash, message, sig)
            .map(|_| ())
            .map_err(|e| e.to_string()),
        (SigAlg::Ecdsa(hash), PublicKey::Ec(name, point)) => {
            let curve = Curve::by_name(name).ok_or("veil has no such curve")?;
            let q = curve.decode(point).map_err(|e| e.to_string())?;
            let s =
                ecdsa::Signature::from_der(sig).map_err(|e| e.to_string())?;
            ecdsa::verify_message(&curve, *hash, &q, message, &s)
                .map_err(|e| e.to_string())
        }
        (alg, key) => Err(format!(
            "veil cannot check {} with {}",
            alg.name(),
            key.describe()
        )),
    }
}

/// AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters }.
fn sig_alg(item: &Tlv) -> Result<SigAlg, der::Error> {
    let mut r = item.reader();
    let oid = der::oid_to_string(&r.expect(der::OID)?)?;
    let params = if r.is_empty() { None } else { Some(r.read()?) };
    r.finish()?;
    Ok(match oid.as_str() {
        "1.2.840.113549.1.1.11" => SigAlg::RsaPkcs1(HashAlg::Sha256),
        "1.2.840.113549.1.1.12" => SigAlg::RsaPkcs1(HashAlg::Sha384),
        "1.2.840.10045.4.3.2" => SigAlg::Ecdsa(HashAlg::Sha256),
        "1.2.840.10045.4.3.3" => SigAlg::Ecdsa(HashAlg::Sha384),
        "1.2.840.113549.1.1.10" => match params {
            Some(p) => pss_params(&p)?,
            None => SigAlg::Other(oid),
        },
        _ => SigAlg::Other(oid),
    })
}

/// RFC 8017 A.2.3: the hash in [0], and MGF1 with the same hash in [1].
/// Without them the defaults are SHA-1, which veil does not have.
fn pss_params(item: &Tlv) -> Result<SigAlg, der::Error> {
    let mut r = item.reader();
    let hash_of = |seq: &Tlv| -> Result<Option<HashAlg>, der::Error> {
        let mut a = seq.reader();
        Ok(match der::oid_to_string(&a.expect(der::OID)?)?.as_str() {
            "2.16.840.1.101.3.4.2.1" => Some(HashAlg::Sha256),
            "2.16.840.1.101.3.4.2.2" => Some(HashAlg::Sha384),
            _ => None,
        })
    };
    let hash = match r.optional(0xa0)? {
        Some(h) => hash_of(&h.reader().expect(der::SEQUENCE)?)?,
        None => None,
    };
    let mgf_hash = match r.optional(0xa1)? {
        Some(m) => {
            let mut mgf = m.reader().expect(der::SEQUENCE)?.reader();
            mgf.expect(der::OID)?; // id-mgf1
            hash_of(&mgf.expect(der::SEQUENCE)?)?
        }
        None => None,
    };
    Ok(match (hash, mgf_hash) {
        (Some(h), Some(m)) if h == m => SigAlg::RsaPss(h),
        _ => SigAlg::Other("RSASSA-PSS with other hashes".to_string()),
    })
}

/// SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey }.
fn public_key(item: &Tlv) -> Result<(PublicKey, Vec<u8>), der::Error> {
    let mut r = item.reader();
    let alg = r.expect(der::SEQUENCE)?;
    let bits = r.expect(der::BIT_STRING)?;
    r.finish()?;
    let (_, key) = der::bits(&bits)?;
    let mut a = alg.reader();
    let oid = der::oid_to_string(&a.expect(der::OID)?)?;
    let parsed = match oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            // RSAPublicKey ::= SEQUENCE { modulus n, publicExponent e }
            let mut k = Reader::new(key).expect(der::SEQUENCE)?.reader();
            let n =
                Big::from_be_bytes(der::unsigned(&k.expect(der::INTEGER)?)?);
            let e =
                Big::from_be_bytes(der::unsigned(&k.expect(der::INTEGER)?)?);
            k.finish()?;
            PublicKey::Rsa(rsa::PublicKey { n, e })
        }
        "1.2.840.10045.2.1" => {
            let curve = der::oid_to_string(&a.expect(der::OID)?)?;
            match curve_name(&curve) {
                Some(name) => PublicKey::Ec(name, key.to_vec()),
                None => PublicKey::Other(format!("EC key on {curve}")),
            }
        }
        _ => PublicKey::Other(oid),
    };
    Ok((parsed, key.to_vec()))
}

/// The curves' OIDs (RFC 5480 2.1.1.1).
pub fn curve_name(oid: &str) -> Option<&'static str> {
    match oid {
        "1.2.840.10045.3.1.7" => Some("P-256"),
        "1.3.132.0.34" => Some("P-384"),
        "1.3.132.0.35" => Some("P-521"),
        _ => None,
    }
}

/// Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value }.
fn name(item: &Tlv) -> Result<Name, der::Error> {
    let mut parts = Vec::new();
    let mut sets = item.reader();
    while !sets.is_empty() {
        let mut set = sets.expect(der::SET)?.reader();
        while !set.is_empty() {
            let mut pair = set.expect(der::SEQUENCE)?.reader();
            let oid = der::oid_to_string(&pair.expect(der::OID)?)?;
            let value = pair.read()?;
            let short = match oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                _ => oid.as_str(),
            };
            parts.push(format!("{short}={}", text(&value)));
        }
    }
    Ok(Name {
        der: item.raw.to_vec(),
        text: parts.join(", "),
    })
}

/// A string in a name: UTF-8, ASCII kinds, or BMPString (UTF-16).
fn text(item: &Tlv) -> String {
    if item.tag == 0x1e {
        let units = item
            .value
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
        return char::decode_utf16(units)
            .map(|c| c.unwrap_or('?'))
            .collect();
    }
    String::from_utf8_lossy(item.value).into_owned()
}

fn ascii(item: &Tlv) -> Result<String, der::Error> {
    match std::str::from_utf8(item.value) {
        Ok(s) if s.is_ascii() => Ok(s.to_string()),
        _ => bad(item, "DNS name is not ASCII"),
    }
}

fn small(item: &Tlv) -> Result<u64, der::Error> {
    let bytes = der::unsigned(item)?;
    if bytes.len() > 8 {
        return bad(item, "number too large");
    }
    Ok(bytes.iter().fold(0, |n, &b| n << 8 | b as u64))
}

impl SigAlg {
    /// The names openssl prints.
    pub fn name(&self) -> String {
        match self {
            SigAlg::RsaPkcs1(h) => format!("{}WithRSAEncryption", h.name()),
            SigAlg::RsaPss(h) => format!("rsassaPss ({})", h.name()),
            SigAlg::Ecdsa(h) => {
                format!("ecdsa-with-{}", h.name().to_uppercase())
            }
            SigAlg::Other(oid) => oid.clone(),
        }
    }
}

impl PublicKey {
    pub fn describe(&self) -> String {
        match self {
            PublicKey::Rsa(k) => format!("RSA-{}", k.n.bits()),
            PublicKey::Ec(name, _) => format!("EC {name}"),
            PublicKey::Other(what) => what.clone(),
        }
    }
}
