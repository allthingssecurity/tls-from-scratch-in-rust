//! SHA-384 (FIPS 180-4 6.5): SHA-512's machine, with other starting
//! values and the answer cut to 48 bytes. Everything is SHA-256's design
//! made twice as wide: 64-bit words on the 2^64 clock, 128-byte blocks,
//! 80 rounds, a 16-byte length at the end of the padding.

/// FIPS 180-4 5.3.4: the first 64 bits of the fractional parts of the
/// square roots of the 9th to 16th numbers that only 1 and themselves
/// divide (23, 29, 31, 37, 41, 43, 47, 53).
const H0: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

/// FIPS 180-4 4.2.3: the first 64 bits of the fractional parts of the
/// cube roots of the first 80 such numbers. The first 64 begin with
/// SHA-256's constants.
const K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// SHA-512's compression function: SHA-256's rounds with 64-bit words,
/// other rotation amounts (FIPS 180-4 4.1.3) and 80 rounds.
fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (t, word) in block.as_chunks::<8>().0.iter().enumerate() {
        w[t] = u64::from_be_bytes(*word);
    }
    for t in 16..80 {
        let s0 = w[t - 15].rotate_right(1)
            ^ w[t - 15].rotate_right(8)
            ^ (w[t - 15] >> 7);
        let s1 = w[t - 2].rotate_right(19)
            ^ w[t - 2].rotate_right(61)
            ^ (w[t - 2] >> 6);
        w[t] = s1
            .wrapping_add(w[t - 7])
            .wrapping_add(s0)
            .wrapping_add(w[t - 16]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for t in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let choose = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(choose)
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(majority);
        (h, g, f, e) = (g, f, e, d.wrapping_add(t1));
        (d, c, b, a) = (c, b, a, t1.wrapping_add(t2));
    }
    for (s, x) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(x);
    }
}

/// SHA-384 fed a piece at a time.
#[derive(Clone)]
pub struct Sha384 {
    state: [u64; 8],
    buf: Vec<u8>,
    len: u128, // bytes fed so far
}

impl Sha384 {
    pub fn new() -> Self {
        Sha384 {
            state: H0,
            buf: Vec::new(),
            len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.len += data.len() as u128;
        self.buf.extend_from_slice(data);
        let whole = self.buf.len() / 128 * 128;
        for block in self.buf[..whole].as_chunks::<128>().0 {
            compress(&mut self.state, block);
        }
        self.buf.drain(..whole);
    }

    pub fn finish(mut self) -> [u8; 48] {
        // FIPS 180-4 5.1.2: 0x80, zeros, the length in bits as 16 bytes
        let bits = self.len * 8;
        let mut pad = vec![0x80];
        while (self.buf.len() + pad.len()) % 128 != 112 {
            pad.push(0);
        }
        pad.extend_from_slice(&bits.to_be_bytes());
        self.update(&pad);
        // the answer is the first 6 of the 8 words: 48 bytes
        let mut out = [0u8; 48];
        for (bytes, word) in
            out.as_chunks_mut::<8>().0.iter_mut().zip(self.state)
        {
            *bytes = word.to_be_bytes();
        }
        out
    }
}

impl Default for Sha384 {
    fn default() -> Self {
        Self::new()
    }
}

/// The SHA-384 fingerprint of `data`.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(data);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn fips_vectors() {
        // FIPS 180-2, Appendix D.1, D.2 and D.3
        assert_eq!(
            hex(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163\
             1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        let m = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklm\
                 ghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrs\
                 mnopqrstnopqrstu";
        assert_eq!(m.len(), 112); // 896 bits: padding needs a second block
        assert_eq!(
            hex(&sha384(m.as_bytes())),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d2\
             2fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
        );
        assert_eq!(
            hex(&sha384(&vec![b'a'; 1_000_000])),
            "9d0e1809716474cb086e834e310a4a1ced149e9c00f24852\
             7972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985"
        );
    }

    #[test]
    fn pieces_give_the_same_answer() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let mut h = Sha384::new();
        for piece in data.chunks(59) {
            h.update(piece);
        }
        assert_eq!(h.finish(), sha384(&data));
    }
}
