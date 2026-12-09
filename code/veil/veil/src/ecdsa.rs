//! ECDSA (FIPS 186-5, section 6.4): signing with points on a curve.
//! The private key is a number d; the public key is the point Q = d * G.
//! A signature is two numbers, r and s, on the clock of n hours.

use crate::bignum::Big;
use crate::curve::{Curve, Point};
use crate::hashalg::HashAlg;
use crate::rfc6979;
use std::fmt;

/// A signature: r is where the secret point k * G lands; s ties r, the
/// message and the private key together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub r: Big,
    pub s: Big,
}

/// Why a signature was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// r or s is 0 or not below n.
    Range,
    /// The check's point does not land on r.
    Mismatch,
    /// The bytes are not two numbers in openssl's layout.
    Layout,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Error::Range => "signature numbers out of range",
            Error::Mismatch => "signature does not match the message",
            Error::Layout => "not an ECDSA signature (30 .. 02 r 02 s)",
        })
    }
}

/// The fingerprint as a number below 2^(bits of n): FIPS 186-5 6.4.1
/// keeps the leftmost bits of the hash when it is longer than n.
pub fn hash_to_number(curve: &Curve, digest: &[u8]) -> Big {
    let extra = (8 * digest.len()).saturating_sub(curve.n.bits());
    // drop whole bytes from the right, then the last few bits
    let kept = &digest[..digest.len() - extra / 8];
    let z = Big::from_be_bytes(kept);
    let bits = Big::from_u64(1 << (extra % 8));
    z.divrem(&bits).expect("not zero").0
}

/// Arithmetic on the n-hour clock, where r, s, k and d live.
fn mod_n(curve: &Curve, x: &Big) -> Big {
    x.rem(&curve.n).expect("n is not zero")
}

/// n is prime, so chapter 7's inverse works on its clock too.
pub fn inverse_n(curve: &Curve, x: &Big) -> Big {
    let e = curve.n.sub(&Big::from_u64(2)).expect("n is at least 3");
    x.modpow(&e, &curve.n).expect("n is not zero")
}

/// FIPS 186-5 6.4.1 with the secret nonce k given:
///   r = x of k * G (on the n-clock),  s = (e + r * d) / k (on the n-clock)
pub fn sign_with_nonce(
    curve: &Curve,
    d: &Big,
    e: &Big,
    k: &Big,
) -> Option<Signature> {
    let Point::At(x, _) = curve.mul(k, &curve.g) else {
        return None;
    };
    let r = mod_n(curve, &x);
    let top = mod_n(curve, &e.add(&r.mul(d)));
    let s = mod_n(curve, &top.mul(&inverse_n(curve, k)));
    if r.is_zero() || s.is_zero() {
        return None; // FIPS 186-5 6.4.1: try another k
    }
    Some(Signature { r, s })
}

/// Sign a message with the nonce RFC 6979 derives from d and the hash.
pub fn sign(
    curve: &Curve,
    hash: HashAlg,
    d: &Big,
    message: &[u8],
) -> Signature {
    let digest = hash.hash(message);
    let e = hash_to_number(curve, &digest);
    let mut nonces = rfc6979::Nonces::new(curve, hash, d, &digest);
    loop {
        // RFC 6979 3.2 h.3: a k that gives r = 0 or s = 0 is skipped
        let k = nonces.next_k();
        if let Some(sig) = sign_with_nonce(curve, d, &e, &k) {
            return sig;
        }
    }
}

/// FIPS 186-5 6.4.2: with w = 1/s, the point (e * w) * G + (r * w) * Q
/// must land where k * G did, so its x gives r again.
pub fn verify(
    curve: &Curve,
    q: &Point,
    e: &Big,
    sig: &Signature,
) -> Result<(), Error> {
    let in_range = |x: &Big| !x.is_zero() && *x < curve.n;
    if !in_range(&sig.r) || !in_range(&sig.s) {
        return Err(Error::Range);
    }
    let w = inverse_n(curve, &sig.s);
    let u = mod_n(curve, &e.mul(&w));
    let v = mod_n(curve, &sig.r.mul(&w));
    let point = curve.add(&curve.mul(&u, &curve.g), &curve.mul(&v, q));
    match point {
        Point::At(x, _) if mod_n(curve, &x) == sig.r => Ok(()),
        _ => Err(Error::Mismatch),
    }
}

/// Hash the message, then `verify`.
pub fn verify_message(
    curve: &Curve,
    hash: HashAlg,
    q: &Point,
    message: &[u8],
    sig: &Signature,
) -> Result<(), Error> {
    let e = hash_to_number(curve, &hash.hash(message));
    verify(curve, q, &e, sig)
}

impl Signature {
    /// openssl's layout: 30 len, then 02 len r, then 02 len s. Each number
    /// in as few bytes as it needs, with a 00 in front when its top bit
    /// is set, so it is not read as negative (RFC 3279 2.2.3).
    pub fn to_der(&self) -> Vec<u8> {
        let int = |n: &Big| {
            let mut bytes = n.to_be_bytes(n.bits().div_ceil(8)).unwrap();
            if bytes.first().is_none_or(|&b| b >= 0x80) {
                bytes.insert(0, 0);
            }
            [vec![0x02, bytes.len() as u8], bytes].concat()
        };
        let body = [int(&self.r), int(&self.s)].concat();
        [vec![0x30, body.len() as u8], body].concat()
    }

    /// Read openssl's layout back, refusing anything else. The lengths
    /// here are always below 128, so each is one byte.
    pub fn from_der(bytes: &[u8]) -> Result<Signature, Error> {
        let [0x30, len, body @ ..] = bytes else {
            return Err(Error::Layout);
        };
        if *len as usize != body.len() || *len >= 0x80 {
            return Err(Error::Layout);
        }
        let (r, rest) = read_int(body)?;
        let (s, rest) = read_int(rest)?;
        if !rest.is_empty() {
            return Err(Error::Layout);
        }
        Ok(Signature { r, s })
    }
}

/// One `02 len bytes`: a whole number, positive, in as few bytes as it
/// needs; the rest of the input after it.
fn read_int(bytes: &[u8]) -> Result<(Big, &[u8]), Error> {
    let [0x02, len, rest @ ..] = bytes else {
        return Err(Error::Layout);
    };
    let len = *len as usize;
    if len == 0 || len >= 0x80 || rest.len() < len {
        return Err(Error::Layout);
    }
    let (num, rest) = rest.split_at(len);
    let negative = num[0] >= 0x80;
    let padded = len > 1 && num[0] == 0 && num[1] < 0x80;
    if negative || padded {
        return Err(Error::Layout);
    }
    Ok((Big::from_be_bytes(num), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(x: u64) -> Big {
        Big::from_u64(x)
    }

    #[test]
    fn tiny_signature_by_hand() {
        // Bob's private d = 7, so Q = 7G = (0, 6); fingerprint e = 5;
        // nonce k = 10, so kG = (7, 11) and r = 7;
        // s = (5 + 7 * 7) / 10 = 54 * 2 = 108 = 13 on the 19-clock
        let c = Curve::tiny();
        let q = c.mul(&n(7), &c.g);
        assert_eq!(q, Point::At(n(0), n(6)));
        assert_eq!(inverse_n(&c, &n(10)), n(2)); // 10 * 2 = 20 = 19 + 1
        let sig = sign_with_nonce(&c, &n(7), &n(5), &n(10)).unwrap();
        assert_eq!(sig, Signature { r: n(7), s: n(13) });
        // check: w = 1/13 = 3, u = 5 * 3 = 15, v = 7 * 3 = 21 = 2,
        // 15G + 2Q = 15G + 14G = 29G = 10G = (7, 11): x = 7 = r
        assert_eq!(verify(&c, &q, &n(5), &sig), Ok(()));
        assert_eq!(verify(&c, &q, &n(6), &sig), Err(Error::Mismatch));
    }

    #[test]
    fn tiny_nonce_reuse() {
        // the same k = 10 for e1 = 5 and e2 = 11: s1 = 13, s2 = 6;
        // k = (e1 - e2) / (s1 - s2) = -6 / 7 = 13 * 11 = 143 = 10
        // d = (s1 * k - e1) / r = 125 / 7 = 11 * 11 = 121 = 7
        let c = Curve::tiny();
        let s2 = sign_with_nonce(&c, &n(7), &n(11), &n(10)).unwrap();
        assert_eq!(s2, Signature { r: n(7), s: n(6) });
        assert_eq!(inverse_n(&c, &n(7)), n(11));
        let k = (13 * 11) % 19;
        let d = ((13 * k - 5) % 19) * 11 % 19;
        assert_eq!((k, d), (10, 7));
    }

    #[test]
    fn der_round_trip() {
        let sig = Signature {
            r: n(0x80),
            s: n(0x7f),
        };
        let der = sig.to_der();
        assert_eq!(der, [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x7f]);
        assert_eq!(Signature::from_der(&der), Ok(sig));
        // a needless 00 in front is refused, so is a negative number
        let padded = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x80];
        assert_eq!(Signature::from_der(&padded), Err(Error::Layout));
        let long = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
        assert_eq!(Signature::from_der(&long), Err(Error::Layout));
    }
}
