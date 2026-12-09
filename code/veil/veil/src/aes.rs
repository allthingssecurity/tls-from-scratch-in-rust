//! AES-128 (FIPS 197): encrypt and decrypt one 16-byte block, and a whole
//! message cut into blocks, each encrypted alone (ECB).
//!
//! Written to be read, not to be fast. The table lookups below take a time
//! that can depend on the bytes looked up, so this code is for learning only.

use std::fmt;

/// The 16 bytes being scrambled. FIPS 197 3.4: the grid is filled column by
/// column, so row `r`, column `c` is byte `r + 4 * c`.
pub type State = [u8; 16];

// ---- The byte clock ------------------------------------------------------

/// Multiply a byte by 2 on the byte clock (FIPS 197 4.2, xtime).
pub const fn xtime(b: u8) -> u8 {
    let fell_off = b >> 7; // the top bit, which a left shift pushes out
    // 0x1b is 0x11b without its ninth bit: what a fallen bit wraps to
    (b << 1) ^ (fell_off * 0x1b)
}

/// Multiply two bytes on the byte clock: for every 1 bit of `b`, add (XOR)
/// a copy of `a` doubled that many times, as in school multiplication.
pub const fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 == 1 {
            product ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    product
}

/// The byte that multiplies with `b` to give 1 (FIPS 197 4.4). We try all
/// 255 candidates: slow, but it runs once per byte, when the table is made.
/// Zero has no partner; FIPS 197 5.1.1 maps it to zero.
pub const fn inverse(b: u8) -> u8 {
    let mut c: u8 = 1;
    while c != 0 {
        if mul(b, c) == 1 {
            return c;
        }
        c = c.wrapping_add(1);
    }
    0
}

// ---- SubBytes: the S-box -------------------------------------------------

/// One S-box entry (FIPS 197 5.1.1): the inverse, then a fixed mixing of
/// its bits with themselves, then XOR 0x63.
pub const fn sbox_entry(b: u8) -> u8 {
    let x = inverse(b);
    x ^ x.rotate_left(1)
        ^ x.rotate_left(2)
        ^ x.rotate_left(3)
        ^ x.rotate_left(4)
        ^ 0x63
}

/// The whole table, computed by the compiler from `sbox_entry`.
pub const SBOX: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = sbox_entry(i as u8);
        i += 1;
    }
    table
};

/// The table run backwards: if SBOX maps x to y, INV_SBOX maps y to x.
pub const INV_SBOX: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        table[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    table
};

// ---- The four steps ------------------------------------------------------

/// AddRoundKey (FIPS 197 5.1.4): chapter 1's XOR, with the round key.
pub fn add_round_key(s: &mut State, round_key: &[u8; 16]) {
    for (b, k) in s.iter_mut().zip(round_key) {
        *b ^= k;
    }
}

/// SubBytes (FIPS 197 5.1.1): every byte through the table.
pub fn sub_bytes(s: &mut State) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

/// ShiftRows (FIPS 197 5.1.2): row r slides left by r places.
pub fn shift_rows(s: &mut State) {
    let old = *s;
    for r in 0..4 {
        for c in 0..4 {
            s[r + 4 * c] = old[r + 4 * ((c + r) % 4)];
        }
    }
}

/// MixColumns (FIPS 197 5.1.3): each new byte of a column is 2 times one
/// byte, 3 times the next, plus the other two, all on the byte clock.
pub fn mix_columns(s: &mut State) {
    for col in s.as_chunks_mut::<4>().0 {
        let [a, b, c, d] = *col;
        // 3 * x is 2 * x plus x
        col[0] = xtime(a) ^ (xtime(b) ^ b) ^ c ^ d;
        col[1] = a ^ xtime(b) ^ (xtime(c) ^ c) ^ d;
        col[2] = a ^ b ^ xtime(c) ^ (xtime(d) ^ d);
        col[3] = (xtime(a) ^ a) ^ b ^ c ^ xtime(d);
    }
}

// ---- The steps undone, for decryption (FIPS 197 5.3) ---------------------

/// Undo SubBytes: every byte through the reversed table.
pub fn inv_sub_bytes(s: &mut State) {
    for b in s.iter_mut() {
        *b = INV_SBOX[*b as usize];
    }
}

/// Undo ShiftRows: row r slides right by r places.
pub fn inv_shift_rows(s: &mut State) {
    let old = *s;
    for r in 0..4 {
        for c in 0..4 {
            s[r + 4 * ((c + r) % 4)] = old[r + 4 * c];
        }
    }
}

/// Undo MixColumns (FIPS 197 5.3.3): the multipliers 14, 11, 13 and 9 undo
/// 2, 3, 1 and 1.
pub fn inv_mix_columns(s: &mut State) {
    for col in s.as_chunks_mut::<4>().0 {
        let [a, b, c, d] = *col;
        col[0] = mul(a, 14) ^ mul(b, 11) ^ mul(c, 13) ^ mul(d, 9);
        col[1] = mul(a, 9) ^ mul(b, 14) ^ mul(c, 11) ^ mul(d, 13);
        col[2] = mul(a, 13) ^ mul(b, 9) ^ mul(c, 14) ^ mul(d, 11);
        col[3] = mul(a, 11) ^ mul(b, 13) ^ mul(c, 9) ^ mul(d, 14);
    }
}

// ---- Key expansion -------------------------------------------------------

/// FIPS 197 5.2, Table 5: the powers of 2 on the byte clock.
pub const RCON: [u8; 10] =
    [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Grow the 16-byte key into 11 round keys (FIPS 197 5.2, Algorithm 2).
/// Work in 4-byte words: 4 from the key, then 40 more, each the word four
/// back XOR the word just before it, stirred first at every fourth word.
pub fn expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut w = [[0u8; 4]; 44];
    w[..4].copy_from_slice(key.as_chunks::<4>().0);
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t.rotate_left(1); // RotWord
            for b in t.iter_mut() {
                *b = SBOX[*b as usize]; // SubWord
            }
            t[0] ^= RCON[i / 4 - 1];
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ t[j];
        }
    }
    let mut round_keys = [[0u8; 16]; 11];
    for (r, round_key) in round_keys.iter_mut().enumerate() {
        for c in 0..4 {
            round_key[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }
    round_keys
}

// ---- The cipher ----------------------------------------------------------

/// AES-128 with its round keys made once, ready for many blocks.
pub struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Aes128 {
        Aes128 {
            round_keys: expand_key(key),
        }
    }

    pub fn round_keys(&self) -> &[[u8; 16]; 11] {
        &self.round_keys
    }

    /// FIPS 197 5.1, Algorithm 1: a first AddRoundKey, nine full rounds,
    /// and a last round without MixColumns.
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        add_round_key(&mut s, &self.round_keys[0]);
        for round_key in &self.round_keys[1..10] {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, round_key);
        }
        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, &self.round_keys[10]);
        s
    }

    /// FIPS 197 5.3, Algorithm 3: the same steps undone, in reverse order,
    /// with the round keys from last to first.
    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        add_round_key(&mut s, &self.round_keys[10]);
        for round_key in self.round_keys[1..10].iter().rev() {
            inv_shift_rows(&mut s);
            inv_sub_bytes(&mut s);
            add_round_key(&mut s, round_key);
            inv_mix_columns(&mut s);
        }
        inv_shift_rows(&mut s);
        inv_sub_bytes(&mut s);
        add_round_key(&mut s, &self.round_keys[0]);
        s
    }

    /// ECB: cut the message into 16-byte blocks and encrypt each one alone.
    /// The message must be a whole number of blocks.
    pub fn ecb_encrypt(&self, msg: &[u8]) -> Result<Vec<u8>, NotWholeBlocks> {
        self.ecb(msg, Aes128::encrypt_block)
    }

    /// ECB decryption: each block decrypted alone.
    pub fn ecb_decrypt(&self, msg: &[u8]) -> Result<Vec<u8>, NotWholeBlocks> {
        self.ecb(msg, Aes128::decrypt_block)
    }

    fn ecb(
        &self,
        msg: &[u8],
        one_block: fn(&Aes128, &[u8; 16]) -> [u8; 16],
    ) -> Result<Vec<u8>, NotWholeBlocks> {
        if !msg.len().is_multiple_of(16) {
            return Err(NotWholeBlocks { len: msg.len() });
        }
        let mut out = Vec::with_capacity(msg.len());
        for block in msg.as_chunks::<16>().0 {
            out.extend_from_slice(&one_block(self, block));
        }
        Ok(out)
    }
}

/// ECB was given a message that does not split into 16-byte blocks.
#[derive(Debug, PartialEq)]
pub struct NotWholeBlocks {
    pub len: usize,
}

impl fmt::Display for NotWholeBlocks {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{} bytes is not a whole number of 16-byte blocks",
            self.len
        )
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

    fn block(s: &str) -> [u8; 16] {
        hex(s).try_into().unwrap()
    }

    // The chapter's hand examples on the byte clock.
    #[test]
    fn tiny_clock() {
        assert_eq!(xtime(0x57), 0xae); // no bit falls off
        assert_eq!(xtime(0xae), 0x47); // 0x15c wraps: 0x5c ^ 0x1b
        assert_eq!(xtime(0x80), 0x1b); // the clock wraps to 0x1b
        assert_eq!(mul(0x57, 0x13), 0xfe); // FIPS 197 4.2
        assert_eq!(mul(0x53, 0xca), 0x01); // partners
        assert_eq!(inverse(0x53), 0xca);
        assert_eq!(sbox_entry(0x53), 0xed); // FIPS 197 5.1.1
        assert_eq!(sbox_entry(0x00), 0x63);
    }

    // Rcon: each value is xtime of the one before.
    #[test]
    fn rcon_is_doubling() {
        let mut x = 1u8;
        for r in RCON {
            assert_eq!(r, x);
            x = xtime(x);
        }
    }

    // FIPS 197 5.1.1, Table 4, copied from the standard.
    const FIPS_SBOX: &str = "
        63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76
        ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0
        b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15
        04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75
        09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84
        53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf
        d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8
        51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2
        cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73
        60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db
        e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79
        e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08
        ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a
        70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e
        e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df
        8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16";

    #[test]
    fn sbox_matches_fips_table() {
        assert_eq!(SBOX.to_vec(), hex(FIPS_SBOX));
        for i in 0..256 {
            assert_eq!(INV_SBOX[SBOX[i] as usize] as usize, i);
            // no byte goes to itself, or to itself with every bit flipped
            assert!(SBOX[i] as usize != i && SBOX[i] as usize != i ^ 0xff);
        }
    }

    // FIPS 197 Appendix A.1: the first and the last round keys.
    #[test]
    fn key_expansion_appendix_a1() {
        let keys = expand_key(&block("2b7e1516 28aed2a6 abf71588 09cf4f3c"));
        assert_eq!(keys[1], block("a0fafe17 88542cb1 23a33939 2a6c7605"));
        assert_eq!(keys[10], block("d014f9a8 c9ee2589 e13f0cc8 b6630ca6"));
    }

    // FIPS 197 Appendix B: round 1, step by step, and the answer.
    #[test]
    fn appendix_b() {
        let key = block("2b7e151628aed2a6abf7158809cf4f3c");
        let input = block("3243f6a8885a308d313198a2e0370734");
        let aes = Aes128::new(&key);
        let mut s = input;
        add_round_key(&mut s, &aes.round_keys()[0]);
        assert_eq!(s, block("193de3bea0f4e22b9ac68d2ae9f84808"));
        sub_bytes(&mut s);
        assert_eq!(s, block("d42711aee0bf98f1b8b45de51e415230"));
        shift_rows(&mut s);
        assert_eq!(s, block("d4bf5d30e0b452aeb84111f11e2798e5"));
        mix_columns(&mut s);
        assert_eq!(s, block("046681e5e0cb199a48f8d37a2806264c"));
        let output = block("3925841d02dc09fbdc118597196a0b32");
        assert_eq!(aes.encrypt_block(&input), output);
        assert_eq!(aes.decrypt_block(&output), input);
    }

    // FIPS 197 (2001) Appendix C.1.
    #[test]
    fn appendix_c1() {
        let aes = Aes128::new(&block("000102030405060708090a0b0c0d0e0f"));
        let plain = block("00112233445566778899aabbccddeeff");
        let cipher = block("69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes.encrypt_block(&plain), cipher);
        assert_eq!(aes.decrypt_block(&cipher), plain);
    }

    // Each step undone gives back what went in.
    #[test]
    fn steps_undo() {
        let start = block("00112233445566778899aabbccddeeff");
        let mut s = start;
        shift_rows(&mut s);
        inv_shift_rows(&mut s);
        mix_columns(&mut s);
        inv_mix_columns(&mut s);
        sub_bytes(&mut s);
        inv_sub_bytes(&mut s);
        assert_eq!(s, start);
    }

    // ECB: equal blocks in, equal blocks out; and back again.
    #[test]
    fn ecb_round_trip() {
        let aes = Aes128::new(&[7; 16]);
        let msg = b"sixteen bytes!!!sixteen bytes!!!another block...";
        let c = aes.ecb_encrypt(msg).unwrap();
        assert_eq!(c[0..16], c[16..32]);
        assert_ne!(c[16..32], c[32..48]);
        assert_eq!(aes.ecb_decrypt(&c).unwrap(), msg);
        assert!(aes.ecb_encrypt(b"short").is_err());
    }
}
