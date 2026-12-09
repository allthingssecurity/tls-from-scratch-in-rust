//! AES-GCM (NIST SP 800-38D): chapter 3's CTR hides the message, and GHASH,
//! a sum computed on the 128-bit clock, seals the ciphertext and the
//! associated data under the same key and nonce. One key, one nonce, one
//! tag of 16 bytes.

use crate::aes::Aes128;
use crate::ctr::{self, CtrError, counter_block};
use std::fmt;

/// The 128-bit clock's wrap pattern, R = 11100001 || 0^120 (SP 800-38D
/// 6.3): x^128 + x^7 + x^2 + x + 1 with its bits written in reverse.
const R: u128 = 0xe1 << 120;

/// Multiply two blocks on the 128-bit clock (SP 800-38D 6.3, Algorithm 1).
/// The bits are reflected: the clock's lowest bit is the top bit of byte 0,
/// so doubling is a shift to the right, and a bit that falls off the right
/// end wraps around as R.
pub fn mul(x: u128, y: u128) -> u128 {
    let mut product = 0;
    let mut v = y; // y, then y doubled, doubled again, ...
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            product ^= v; // adding is XOR, as on the byte clock
        }
        let fell_off = v & 1;
        v = (v >> 1) ^ (fell_off * R);
    }
    product
}

/// GHASH (SP 800-38D 6.4, Algorithm 2) over the associated data and the
/// ciphertext: feed each 16-byte block in, multiply by H, keep going. A
/// short last block is filled with zeros, and a last block holds both
/// lengths in bits, so that the zeros cannot be mistaken for data.
pub fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut y = 0;
    for data in [aad, ciphertext] {
        for piece in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..piece.len()].copy_from_slice(piece);
            y = mul(y ^ u128::from_be_bytes(block), h);
        }
    }
    let bits = |data: &[u8]| data.len() as u128 * 8;
    let lengths = (bits(aad) << 64) | bits(ciphertext);
    mul(y ^ lengths, h)
}

/// Why `seal` or `open` refused.
#[derive(Debug, PartialEq, Eq)]
pub enum GcmError {
    /// The message is too long for the 4-byte block number.
    TooLong(CtrError),
    /// Fewer than 16 bytes: not even a tag.
    TooShort,
    /// The tag does not match: changed, or sealed with another key,
    /// nonce or associated data. Nothing is decrypted.
    BadTag,
}

impl fmt::Display for GcmError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            GcmError::TooLong(e) => e.fmt(f),
            GcmError::TooShort => write!(f, "too short to hold a 16-byte tag"),
            GcmError::BadTag => write!(f, "tag does not match: refused"),
        }
    }
}

impl From<CtrError> for GcmError {
    fn from(e: CtrError) -> Self {
        GcmError::TooLong(e)
    }
}

/// The 16-byte tag for a ciphertext (SP 800-38D 7.1, steps 1, 2, 5, 6).
pub fn tag(aes: &Aes128, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let h = u128::from_be_bytes(aes.encrypt_block(&[0; 16]));
    // J0: the nonce and block number 1, kept back from the keystream to
    // make a fresh pad for each message's GHASH
    let j0 = counter_block(nonce, 1);
    let mask = u128::from_be_bytes(aes.encrypt_block(&j0));
    (ghash(h, aad, ct) ^ mask).to_be_bytes()
}

/// Encrypt `plaintext` and seal it together with `aad`, which stays
/// readable. Returns the ciphertext with the 16-byte tag after it.
pub fn seal(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, GcmError> {
    // chapter 3's CTR, starting at block number 2 (SP 800-38D 7.1 step 3)
    let mut out = ctr::apply(key, &counter_block(nonce, 2), plaintext)?;
    let t = tag(&Aes128::new(key), nonce, aad, &out);
    out.extend_from_slice(&t);
    Ok(out)
}

/// Check the tag, and only if it matches, decrypt (SP 800-38D 7.2).
pub fn open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, GcmError> {
    let split = sealed.len().checked_sub(16).ok_or(GcmError::TooShort)?;
    let (ct, received) = sealed.split_at(split);
    // every byte compared, every time (chapter 12): `!=` stopped at the
    // first difference, and its time told Mallory where that was
    if !crate::ct::eq(&tag(&Aes128::new(key), nonce, aad, ct), received) {
        return Err(GcmError::BadTag); // not one byte of plaintext leaves
    }
    Ok(ctr::apply(key, &counter_block(nonce, 2), ct)?)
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

    fn block(s: &str) -> u128 {
        u128::from_be_bytes(hex(s).try_into().unwrap())
    }

    /// Feed each block in, multiply by H, keep going, on a 13-hour clock.
    fn tiny_ghash(blocks: &[u32], h: u32) -> u32 {
        blocks.iter().fold(0, |y, b| (y + b) * h % 13)
    }

    #[test]
    fn tiny_clock() {
        // 3, 1, 4 at the secret hour 5: (0+3)*5 = 15 = 2, (2+1)*5 = 2,
        // (2+4)*5 = 30 = 4. The same as 3*5^3 + 1*5^2 + 4*5 = 420 = 4.
        assert_eq!(tiny_ghash(&[3, 1, 4], 5), 4);
        assert_eq!((3 * 125 + 25 + 4 * 5) % 13, 4);
        // a changed block moves the answer, by (5 - 4) * 5 here
        assert_eq!(tiny_ghash(&[3, 1, 5], 5), 9);
    }

    #[test]
    fn tiny_clock_reused_mask() {
        // two messages, one mask (6): the tags are 4+6 = 10 and 3+6 = 9.
        // Their difference, 1, no longer depends on the mask, and only
        // one hour of the 13 gives it: the secret H.
        let (a, b) = ([3, 1, 4], [2, 7, 4]);
        let (ta, tb) =
            ((tiny_ghash(&a, 5) + 6) % 13, (tiny_ghash(&b, 5) + 6) % 13);
        assert_eq!((ta, tb), (10, 9));
        let fits: Vec<u32> = (0..13)
            .filter(|&h| (tiny_ghash(&a, h) + 13 - tiny_ghash(&b, h)) % 13 == 1)
            .collect();
        assert_eq!(fits, [5]);
    }

    #[test]
    fn the_128_bit_clock() {
        // reflected bits: 1 is the block 80 00 .. 00, 2 is 40 00 .. 00
        let one = block("80000000000000000000000000000000");
        let two = block("40000000000000000000000000000000");
        let h = block("66e94bd4ef8a2c3b884cfa59ca342b2e");
        assert_eq!(mul(h, one), h);
        assert_eq!(mul(one, one), one);
        assert_eq!(mul(one, two), two);
        // the highest bit doubled falls off the end and wraps around to R
        let top = block("00000000000000000000000000000001");
        assert_eq!(mul(top, two), R);
        // order does not matter, as on any clock
        let x = block("0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(mul(x, h), mul(h, x));
    }

    // McGrew and Viega, "The Galois/Counter Mode of Operation", Appendix B
    const K3: &str = "feffe9928665731c6d6a8f9467308308";
    const IV3: &str = "cafebabefacedbaddecaf888";
    const P3: &str = "d9313225f88406e5a55909c5aff5269a
                      86a7a9531534f7da2e4c303d8a318a72
                      1c3c0c95956809532fcf0e2449a6b525
                      b16aedf5aa0de657ba637b391aafd255";
    const C3: &str = "42831ec2217774244b7221b784d0d49c
                      e3aa212f2c02a4e035c17e2329aca12e
                      21d514b25466931c7d8f6a5aac84aa05
                      1ba30b396a0aac973d58e091473f5985";
    const A4: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";

    fn check(k: &str, iv: &str, a: &str, p: &str, c: &str, t: &str) {
        let key: [u8; 16] = hex(k).try_into().unwrap();
        let nonce: [u8; 12] = hex(iv).try_into().unwrap();
        let sealed = seal(&key, &nonce, &hex(a), &hex(p)).unwrap();
        assert_eq!(sealed, [hex(c), hex(t)].concat());
        assert_eq!(open(&key, &nonce, &hex(a), &sealed).unwrap(), hex(p));
    }

    #[test]
    fn test_case_1_empty() {
        let (z, n) = ("00".repeat(16), "00".repeat(12));
        check(&z, &n, "", "", "", "58e2fccefa7e3061367f1d57a4e7455a");
    }

    #[test]
    fn test_case_2_one_block() {
        let (z, n) = ("00".repeat(16), "00".repeat(12));
        let c = "0388dace60b6a392f328c2b971b2fe78";
        check(&z, &n, "", &z, c, "ab6e47d42cec13bdf53a67b21257bddf");
        // the intermediate values the specification prints
        let h = block("66e94bd4ef8a2c3b884cfa59ca342b2e");
        let aes = Aes128::new(&[0; 16]);
        assert_eq!(u128::from_be_bytes(aes.encrypt_block(&[0; 16])), h);
        assert_eq!(mul(block(c), h), block("5e2ec746917062882c85b0685353deb7"));
        let g = block("f38cbb1ad69223dcc3457ae5b6b0f885");
        assert_eq!(ghash(h, &[], &hex(c)), g);
    }

    #[test]
    fn test_case_3_four_blocks() {
        check(K3, IV3, "", P3, C3, "4d5c2af327cd64a62cf35abd2ba6fab4");
        let h = block("b83b533708bf535d0aa6e52980d53b78");
        let g = block("7f1b32b81b820d02614f8895ac1d4eac");
        assert_eq!(ghash(h, &[], &hex(C3)), g);
    }

    #[test]
    fn test_case_4_with_aad() {
        // 60 bytes of plaintext and 20 of associated data: neither fills
        // its last block
        let (p, c) = (&hex(P3)[..60], &hex(C3)[..60]);
        let key: [u8; 16] = hex(K3).try_into().unwrap();
        let nonce: [u8; 12] = hex(IV3).try_into().unwrap();
        let sealed = seal(&key, &nonce, &hex(A4), p).unwrap();
        assert_eq!(sealed[..60], *c);
        assert_eq!(sealed[60..], hex("5bc94fbc3221a5db94fae95ae7121a47"));
        let h = block("b83b533708bf535d0aa6e52980d53b78");
        let g = block("698e57f70e6ecc7fd9463b7260a9ae5f");
        assert_eq!(ghash(h, &hex(A4), c), g);
        assert_eq!(open(&key, &nonce, &hex(A4), &sealed).unwrap(), p);
    }

    #[test]
    fn open_refuses_any_change() {
        let key: [u8; 16] = hex(K3).try_into().unwrap();
        let nonce: [u8; 12] = hex(IV3).try_into().unwrap();
        let aad = hex(A4);
        let sealed = seal(&key, &nonce, &aad, b"pay Carol 100").unwrap();
        let bad = Err(GcmError::BadTag);
        for i in 0..sealed.len() {
            let mut s = sealed.clone();
            s[i] ^= 0x08; // any byte: ciphertext or tag
            assert_eq!(open(&key, &nonce, &aad, &s), bad);
        }
        let mut a = aad.clone();
        a[19] ^= 0x08;
        assert_eq!(open(&key, &nonce, &a, &sealed), bad);
        let mut n = nonce;
        n[11] ^= 1;
        assert_eq!(open(&key, &n, &aad, &sealed), bad);
        assert_eq!(open(&key, &nonce, &aad, &[0; 15]), Err(GcmError::TooShort));
    }
}
