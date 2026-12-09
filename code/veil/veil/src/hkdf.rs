//! HKDF (RFC 5869): one secret in, as many keys out as you need. Two
//! steps, both chapter 4's HMAC with SHA-256: extract concentrates
//! whatever the input is into 32 even bytes, expand stretches those 32
//! bytes into any length, labelled by `info`.

use crate::hmac::hmac_sha256;

/// Bytes out of one HMAC-SHA-256.
pub const HASH_LEN: usize = 32;

/// RFC 5869 2.2: PRK = HMAC(salt, IKM). The input is the message and the
/// salt is the key, so an uneven input (a curve point, a password) comes
/// out as 32 bytes that look random.
pub fn extract(salt: &[u8], ikm: &[u8]) -> [u8; HASH_LEN] {
    // "if not provided, [the salt] is set to a string of HashLen zeros";
    // HMAC pads a short key with zeros anyway, so b"" gives the same.
    hmac_sha256(salt, ikm)
}

/// RFC 5869 2.3: T(i) = HMAC(PRK, T(i-1) | info | i), and the output is
/// T(1) | T(2) | ... cut to `len` bytes.
pub fn expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    assert!(len <= 255 * HASH_LEN, "HKDF can stretch to 8160 bytes");
    let mut out = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new(); // T(0) is empty
    let mut i = 1u8;
    while out.len() < len {
        let mut input = t.clone();
        input.extend_from_slice(info);
        input.push(i);
        t = hmac_sha256(prk, &input).to_vec();
        out.extend_from_slice(&t);
        i = i.wrapping_add(1);
    }
    out.truncate(len);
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
    fn rfc5869_test_case_1() {
        let ikm = [0x0b; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = extract(&salt, &ikm);
        assert_eq!(
            prk.to_vec(),
            hex("077709362c2e32df0ddc3f0dc47bba63
                 90b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        assert_eq!(
            expand(&prk, &info, 42),
            hex("3cb25f25faacd57a90434f64d0362f2a
                 2d2d0a90cf1a5a4c5db02d56ecc4c5bf
                 34007208d5b887185865")
        );
    }

    #[test]
    fn rfc5869_test_case_2() {
        // longer inputs: 80 bytes each, 82 bytes out (three HMACs)
        let ikm: Vec<u8> = (0x00..=0x4f).collect();
        let salt: Vec<u8> = (0x60..=0xaf).collect();
        let info: Vec<u8> = (0xb0..=0xff).collect();
        let prk = extract(&salt, &ikm);
        assert_eq!(
            prk.to_vec(),
            hex("06a6b88c5853361a06104c9ceb35b45c
                 ef760014904671014a193f40c15fc244")
        );
        assert_eq!(
            expand(&prk, &info, 82),
            hex("b11e398dc80327a1c8e7f78c596a4934
                 4f012eda2d4efad8a050cc4c19afa97c
                 59045a99cac7827271cb41c65e590e09
                 da3275600c2f09b8367793a9aca3db71
                 cc30c58179ec3e87c14c01d5c1f3434f
                 1d87")
        );
    }

    #[test]
    fn rfc5869_test_case_3() {
        // no salt and no info
        let ikm = [0x0b; 22];
        let prk = extract(b"", &ikm);
        assert_eq!(
            prk.to_vec(),
            hex("19ef24a32c717b167f33a91d6f648bdf
                 96596776afdb6377ac434c1c293ccb04")
        );
        assert_eq!(
            expand(&prk, b"", 42),
            hex("8da4e775a563c18f715f802a063c5a31
                 b8a11f5c5ee1879ec3454e5f3c738d2d
                 9d201395faa4b61a96c8")
        );
    }
}
