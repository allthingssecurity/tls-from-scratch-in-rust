//! RSA signatures, checked (RFC 8017). The public key is a clock of
//! n = p * q hours and a number e; the signer's private d undoes e, so
//! s^e mod n gives back the padded fingerprint the signer started from.
//! veil only verifies RSA: the keys it checks are made by others.

use crate::bignum::Big;
use crate::hashalg::HashAlg;
use std::fmt;

/// An RSA public key: the clock's size `n` and the public power `e`.
#[derive(Clone, Debug)]
pub struct PublicKey {
    pub n: Big,
    pub e: Big,
}

/// Why a signature was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The signature is not exactly as long as n.
    Length,
    /// The signature, read as a number, is not below n.
    Range,
    /// s^e mod n is not the layout the message's hash gives.
    Mismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Error::Length => "signature is not as long as the key",
            Error::Range => "signature is not a number below n",
            Error::Mismatch => "signature does not match the message",
        })
    }
}

/// RFC 8017 9.2, note 1: the fixed bytes that name the hash, in front of
/// the fingerprint: "a SEQUENCE of the hash's name and its 32 (or 48)
/// bytes", written once by the standard, copied here.
fn digest_info(hash: HashAlg) -> &'static [u8] {
    match hash {
        HashAlg::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
            0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        HashAlg::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
            0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
        ],
    }
}

/// RFC 8017 9.2 (EMSA-PKCS1-v1_5): the k bytes a v1.5 signature opens to,
/// 00 01 ff ff ... ff 00, the hash's name, the fingerprint.
pub fn pkcs1_layout(hash: HashAlg, digest: &[u8], k: usize) -> Vec<u8> {
    let name = digest_info(hash);
    let fill = k.saturating_sub(name.len() + digest.len() + 3).max(8);
    let mut em = vec![0x00, 0x01];
    em.extend(std::iter::repeat_n(0xff, fill));
    em.push(0x00);
    em.extend_from_slice(name);
    em.extend_from_slice(digest);
    em
}

/// RFC 8017 B.2.1, MGF1: stretch a seed to `len` bytes by hashing it
/// with a counter, 0, 1, 2, ..., and joining the fingerprints.
pub fn mgf1(hash: HashAlg, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + hash.size());
    let mut counter = 0u32;
    while out.len() < len {
        out.extend(hash.hash(&[seed, &counter.to_be_bytes()].concat()));
        counter += 1;
    }
    out.truncate(len);
    out
}

impl PublicKey {
    /// Bytes in n, and so in every signature: 256 for RSA-2048.
    pub fn size(&self) -> usize {
        self.n.bits().div_ceil(8)
    }

    /// RFC 8017 5.2.2 (RSAVP1): go round the clock e times from s.
    pub fn open(&self, sig: &[u8]) -> Result<Vec<u8>, Error> {
        if sig.len() != self.size() {
            return Err(Error::Length);
        }
        let s = Big::from_be_bytes(sig);
        if s >= self.n {
            return Err(Error::Range);
        }
        let m = s.modpow(&self.e, &self.n).ok_or(Error::Range)?;
        m.to_be_bytes(self.size()).ok_or(Error::Range)
    }

    /// RFC 8017 8.2.2: open the signature, build the layout the message
    /// should give, and compare every byte. Never parse what came out.
    pub fn verify_pkcs1(
        &self,
        hash: HashAlg,
        message: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let em = self.open(sig)?;
        let want = pkcs1_layout(hash, &hash.hash(message), self.size());
        if em == want {
            Ok(())
        } else {
            Err(Error::Mismatch)
        }
    }

    /// RFC 8017 8.1.2 and 9.1.2 (EMSA-PSS-VERIFY), with MGF1 on the same
    /// hash. The salt's length is read from the layout, as openssl does;
    /// a good signature returns it.
    pub fn verify_pss(
        &self,
        hash: HashAlg,
        message: &[u8],
        sig: &[u8],
    ) -> Result<usize, Error> {
        let em_bits = self.n.bits() - 1;
        let mut em = self.open(sig)?;
        if em.len() > em_bits.div_ceil(8) {
            // n's bit count is 1 more than a multiple of 8: drop the
            // leading byte, which must be zero (RFC 8017 8.1.2 step 2c)
            if em.remove(0) != 0 {
                return Err(Error::Mismatch);
            }
        }
        pss_check(hash, &hash.hash(message), &em, em_bits)
    }
}

/// RFC 8017 9.1.2, steps 3 to 14. The layout is
///   masked block | H | bc
/// where H = Hash(8 zero bytes | message hash | salt), the block is
/// 00 ... 00 01 salt, and it is XORed with MGF1(H).
fn pss_check(
    hash: HashAlg,
    m_hash: &[u8],
    em: &[u8],
    em_bits: usize,
) -> Result<usize, Error> {
    let h_len = hash.size();
    // step 3 and 4: room for H and the marker byte, which ends it
    if em.len() < h_len + 2 || em[em.len() - 1] != 0xbc {
        return Err(Error::Mismatch);
    }
    let (masked, h) = em[..em.len() - 1].split_at(em.len() - h_len - 1);
    // step 6: the top bits above em_bits (0 to 7 of them) must be zero
    let top_bits = 8 * em.len() - em_bits;
    if u16::from(masked[0]) >> (8 - top_bits) != 0 {
        return Err(Error::Mismatch);
    }
    // steps 7 to 9: unmask, and clear those top bits again
    let mask = mgf1(hash, h, masked.len());
    let mut block: Vec<u8> =
        masked.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
    block[0] &= 0xff >> top_bits;
    // step 10 and 11: zeros, a 01, and the rest is the salt
    let one = block.iter().position(|&b| b != 0).ok_or(Error::Mismatch)?;
    if block[one] != 0x01 {
        return Err(Error::Mismatch);
    }
    let salt = &block[one + 1..];
    // steps 12 to 14: the signer's H, recomputed
    let again = hash.hash(&[&[0u8; 8], m_hash, salt].concat());
    if again == h {
        Ok(salt.len())
    } else {
        Err(Error::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn big(n: u64) -> Big {
        Big::from_u64(n)
    }

    #[test]
    fn tiny_clock() {
        // p = 61, q = 53: the clock has 3233 hours; (p-1)(q-1) = 3120
        let n = big(61).mul(&big(53));
        assert_eq!(n, big(3233));
        // d undoes e = 17: 17 * 2753 = 46801 = 15 * 3120 + 1
        let (e, d) = (big(17), big(2753));
        assert_eq!(e.mul(&d).rem(&big(3120)), Some(big(1)));
        // Bob signs 123 with d; anyone goes back round with e
        let s = big(123).modpow(&d, &n).unwrap();
        assert_eq!(s, big(2746));
        assert_eq!(s.modpow(&e, &n), Some(big(123)));
        // the same round trip from 65, the other way: e first, then d
        let c = big(65).modpow(&e, &n).unwrap();
        assert_eq!(c, big(2790));
        assert_eq!(c.modpow(&d, &n), Some(big(65)));
    }

    #[test]
    fn powers_cycle_on_the_15_clock() {
        // 3 * 5 = 15, (3 - 1)(5 - 1) = 8: every cycle's length divides 8,
        // so 1 + 8 steps (or 1 + 16) brings every number back to itself
        for m in 0..15u64 {
            for j in [1, 2, 3] {
                let x = big(m).modpow(&big(1 + 8 * j), &big(15));
                assert_eq!(x, Some(big(m)));
            }
        }
        let twos: Vec<_> = (1..=5)
            .map(|i| big(2).modpow(&big(i), &big(15)).unwrap())
            .collect();
        assert_eq!(twos, [2, 4, 8, 1, 2].map(big));
    }

    #[test]
    fn raw_rsa_multiplies() {
        // signatures of 2 and 3 multiply to a signature of 6, which Bob
        // never made: why real signatures pad before they sign
        let (n, d, e) = (big(3233), big(2753), big(17));
        let s2 = big(2).modpow(&d, &n).unwrap();
        let s3 = big(3).modpow(&d, &n).unwrap();
        assert_eq!((s2.clone(), s3.clone()), (big(1027), big(1857)));
        let forged = s2.mul(&s3).rem(&n).unwrap();
        assert_eq!(forged, big(2902));
        assert_eq!(forged.modpow(&e, &n), Some(big(6)));
    }

    #[test]
    fn pkcs1_layout_for_abc() {
        // RFC 8017 9.2 note 1, and the SHA-256 of "abc" from chapter 4
        let em =
            pkcs1_layout(HashAlg::Sha256, &crate::sha256::sha256(b"abc"), 64);
        assert_eq!(em.len(), 64);
        assert_eq!(em[..3], [0x00, 0x01, 0xff]);
        assert_eq!(em[11..15], [0xff, 0x00, 0x30, 0x31]);
        assert_eq!(em[32..35], [0xba, 0x78, 0x16]);
    }

    #[test]
    fn mgf1_is_hashes_with_a_counter() {
        let m = mgf1(HashAlg::Sha256, b"seed", 40);
        let first = crate::sha256::sha256(b"seed\0\0\0\0");
        let second = crate::sha256::sha256(b"seed\0\0\0\x01");
        assert_eq!(m[..32], first);
        assert_eq!(m[32..], second[..8]);
    }
}
