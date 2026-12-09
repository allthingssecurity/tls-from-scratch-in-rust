//! Diffie-Hellman key exchange on a clock of prime size (Diffie and
//! Hellman, "New Directions in Cryptography", 1976), with the 2048-bit
//! clock of RFC 7919, Appendix A.1 (ffdhe2048).

use crate::bignum::Big;
use std::fmt;

/// RFC 7919 A.1: the prime of ffdhe2048, exactly as the RFC prints it.
const FFDHE2048_P: &str = "
    FFFFFFFF FFFFFFFF ADF85458 A2BB4A9A AFDC5620 273D3CF1
    D8B9C583 CE2D3695 A9E13641 146433FB CC939DCE 249B3EF9
    7D2FE363 630C75D8 F681B202 AEC4617A D3DF1ED5 D5FD6561
    2433F51F 5F066ED0 85636555 3DED1AF3 B557135E 7F57C935
    984F0C70 E0E68B77 E2A689DA F3EFE872 1DF158A1 36ADE735
    30ACCA4F 483A797A BC0AB182 B324FB61 D108A94B B2C8E3FB
    B96ADAB7 60D7F468 1D4F42A3 DE394DF4 AE56EDE7 6372BB19
    0B07A7C8 EE0A6D70 9E02FCE1 CDF7E2EC C03404CD 28342F61
    9172FE9C E98583FF 8E4F1232 EEF28183 C3FE3B1B 4C6FAD73
    3BB5FCBC 2EC22005 C58EF183 7D1683B2 C6F34A26 C1B2EFFA
    886B4238 61285C97 FFFFFFFF FFFFFFFF";

/// Bytes in an ffdhe2048 public key or shared secret: 2048 bits.
pub const LEN: usize = 256;

/// The public part both sides agree on: a clock of `p` hours (a prime)
/// and a starting hour `g`.
pub struct Group {
    p: Big,
    g: Big,
}

/// A public key that must be refused.
#[derive(Debug, PartialEq, Eq)]
pub struct BadPublicKey;

impl fmt::Display for BadPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "public key out of range: must be from 2 to p - 2")
    }
}

impl Group {
    /// A clock of `p` hours, starting from `g`: `Group::new(23, 5)` is
    /// the chapter's tiny example.
    pub fn new(p: u64, g: u64) -> Group {
        Group {
            p: Big::from_u64(p.max(3)),
            g: Big::from_u64(g),
        }
    }

    /// RFC 7919 A.1: ffdhe2048, the 2048-bit prime above, and g = 2.
    pub fn ffdhe2048() -> Group {
        let p = Big::from_hex(FFDHE2048_P).expect("the RFC's digits");
        Group {
            p,
            g: Big::from_u64(2),
        }
    }

    pub fn p(&self) -> &Big {
        &self.p
    }

    /// The public key for a private key: `g^private mod p`.
    pub fn public_key(&self, private: &Big) -> Big {
        self.g.modpow(private, &self.p).expect("p is at least 3")
    }

    /// The shared secret: the other side's public key to the power of my
    /// private key. Alice's (g^b)^a and Bob's (g^a)^b are both g^(a*b).
    pub fn shared_secret(
        &self,
        private: &Big,
        theirs: &Big,
    ) -> Result<Big, BadPublicKey> {
        // RFC 7919 5.1: refuse 0, 1 and p - 1 (and anything not below p):
        // their powers are only 0, 1 or p - 1, a secret anyone could guess.
        let p_minus_1 = self.p.sub(&Big::from_u64(1)).ok_or(BadPublicKey)?;
        if *theirs < Big::from_u64(2) || *theirs >= p_minus_1 {
            return Err(BadPublicKey);
        }
        Ok(theirs.modpow(private, &self.p).expect("p is at least 3"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_clock() {
        // The chapter's exchange by hand: p = 23, g = 5, a = 6, b = 15.
        let clock = Group::new(23, 5);
        let (a, b) = (Big::from_u64(6), Big::from_u64(15));
        let alice_public = clock.public_key(&a);
        let bob_public = clock.public_key(&b);
        assert_eq!(alice_public, Big::from_u64(8));
        assert_eq!(bob_public, Big::from_u64(19));
        let alice_secret = clock.shared_secret(&a, &bob_public);
        let bob_secret = clock.shared_secret(&b, &alice_public);
        assert_eq!(alice_secret, Ok(Big::from_u64(2)));
        assert_eq!(bob_secret, Ok(Big::from_u64(2)));
        // Eve multiplies what she heard: 8 * 19 mod 23 = 14, not 2.
        let eve = alice_public.mul(&bob_public).rem(clock.p());
        assert_eq!(eve, Some(Big::from_u64(14)));
    }

    #[test]
    fn bad_public_keys() {
        let clock = Group::new(23, 5);
        let a = Big::from_u64(6);
        for bad in [0, 1, 22, 23, 99] {
            let theirs = Big::from_u64(bad);
            assert_eq!(clock.shared_secret(&a, &theirs), Err(BadPublicKey));
        }
    }

    #[test]
    fn ffdhe2048_is_the_rfc_clock() {
        // RFC 7919 A.1: p has 2048 bits, and 2^q = 1 for q = (p - 1) / 2
        let group = Group::ffdhe2048();
        let p = group.p();
        assert_eq!(p.bits(), 2048);
        assert_eq!(p.to_be_bytes(LEN).unwrap()[..8], [0xff; 8]);
        let q = p.sub(&Big::from_u64(1)).unwrap().divrem(&Big::from_u64(2));
        let q = q.unwrap().0;
        assert_eq!(group.public_key(&q), Big::from_u64(1));
    }
}
