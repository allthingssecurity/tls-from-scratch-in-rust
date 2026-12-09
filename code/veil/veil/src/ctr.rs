//! CTR mode (SP 800-38A, section 6.5): AES encrypts numbered counter
//! blocks, and the outputs, laid end to end, are XORed with the message.
//! The same function encrypts and decrypts.

use crate::aes::Aes128;
use crate::xor::xor;
use std::fmt;

/// Counter block number `n` for a message: its 12-byte nonce, then `n`
/// as 4 big-endian bytes.
pub fn counter_block(nonce: &[u8; 12], n: u32) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..12].copy_from_slice(nonce);
    block[12..].copy_from_slice(&n.to_be_bytes());
    block
}

/// Why a message could not be encrypted.
#[derive(Debug, PartialEq, Eq)]
pub enum CtrError {
    /// The 4-byte block number would wrap around to a block already used.
    TooLong { blocks: u64, room: u64 },
}

impl fmt::Display for CtrError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let CtrError::TooLong { blocks, room } = self;
        write!(f, "message needs {blocks} blocks, the counter has {room}")
    }
}

/// `len` bytes of keystream: AES of the counter blocks that start at
/// `iv` (the nonce and the first block number), laid end to end.
pub fn keystream(
    key: &[u8; 16],
    iv: &[u8; 16],
    len: usize,
) -> Result<Vec<u8>, CtrError> {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[..12]);
    let first = u32::from_be_bytes([iv[12], iv[13], iv[14], iv[15]]);
    // SP 800-38A 6.5: every counter block under one key must be distinct,
    // so the block number may count up to its last value, never wrap.
    let blocks = len.div_ceil(16) as u64;
    let room = (1u64 << 32) - u64::from(first);
    if blocks > room {
        return Err(CtrError::TooLong { blocks, room });
    }
    let aes = Aes128::new(key);
    let mut stream = Vec::with_capacity(len);
    for i in 0..blocks as u32 {
        let block = counter_block(&nonce, first + i);
        stream.extend_from_slice(&aes.encrypt_block(&block));
    }
    stream.truncate(len); // a short last block uses only what it needs
    Ok(stream)
}

/// Encrypt or decrypt `data`: chapter 1's XOR, with the keystream as the
/// pad. (m ^ k) ^ k = m, so one function does both directions.
pub fn apply(
    key: &[u8; 16],
    iv: &[u8; 16],
    data: &[u8],
) -> Result<Vec<u8>, CtrError> {
    let stream = keystream(key, iv, data.len())?;
    Ok(xor(data, &stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn first_two_counter_blocks() {
        // message number 1: its nonce is the number 1 in 12 bytes
        let nonce = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let block0 = hex("00000000000000000000000100000000");
        let block1 = hex("00000000000000000000000100000001");
        assert_eq!(counter_block(&nonce, 0).to_vec(), block0);
        assert_eq!(counter_block(&nonce, 1).to_vec(), block1);
    }

    // SP 800-38A, Appendix F.5.1, CTR-AES128.Encrypt
    const KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
    const IV: &str = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    const PLAIN: &str = "6bc1bee22e409f96e93d7e117393172a\
                         ae2d8a571e03ac9c9eb76fac45af8e51\
                         30c81c46a35ce411e5fbc1191a0a52ef\
                         f69f2445df4f9b17ad2b417be66c3710";
    const CIPHER: &str = "874d6191b620e3261bef6864990db6ce\
                          9806f66b7970fdff8617187bb9fffdff\
                          5ae4df3edbd5d35e5b4f09020db03eab\
                          1e031dda2fbe03d1792170a0f3009cee";

    fn key_iv() -> ([u8; 16], [u8; 16]) {
        (hex(KEY).try_into().unwrap(), hex(IV).try_into().unwrap())
    }

    #[test]
    fn sp800_38a_f51_output_blocks() {
        let (key, iv) = key_iv();
        let stream = keystream(&key, &iv, 64).unwrap();
        assert_eq!(stream[..16], hex("ec8cdf7398607cb0f2d21675ea9ea1e4"));
        assert_eq!(stream[48..], hex("e89c399ff0f198c6d40a31db156cabfe"));
    }

    #[test]
    fn sp800_38a_f51_encrypt_and_decrypt() {
        let (key, iv) = key_iv();
        assert_eq!(apply(&key, &iv, &hex(PLAIN)).unwrap(), hex(CIPHER));
        assert_eq!(apply(&key, &iv, &hex(CIPHER)).unwrap(), hex(PLAIN));
    }

    #[test]
    fn any_length_is_a_prefix() {
        // 23 bytes encrypt to the first 23 bytes of the 64-byte answer
        let (key, iv) = key_iv();
        let out = apply(&key, &iv, &hex(PLAIN)[..23]).unwrap();
        assert_eq!(out, hex(CIPHER)[..23]);
        assert_eq!(apply(&key, &iv, &[]).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn counter_must_not_wrap() {
        let (key, mut iv) = key_iv();
        iv[12..].copy_from_slice(&[0xff; 4]); // room for exactly one block
        assert!(apply(&key, &iv, &[0; 16]).is_ok());
        assert_eq!(
            apply(&key, &iv, &[0; 17]),
            Err(CtrError::TooLong { blocks: 2, room: 1 })
        );
    }
}
