//! XOR: mix a message with a key, byte by byte, and mix it again to undo it.

use std::fmt;

/// XOR each byte of `data` with the key byte at the same place.
/// Stops at the shorter of the two.
pub fn xor(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter().zip(key).map(|(d, k)| d ^ k).collect()
}

/// The key has fewer bytes than the message it should cover.
#[derive(Debug, PartialEq)]
pub struct KeyTooShort {
    pub need: usize,
    pub have: usize,
}

impl fmt::Display for KeyTooShort {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "key too short: {} bytes for {}", self.have, self.need)
    }
}

/// Plaintext to ciphertext. Every message byte needs its own key byte:
/// a short key would have to repeat, and repeating is what breaks it.
pub fn encrypt(plaintext: &[u8], key: &[u8]) -> Result<Vec<u8>, KeyTooShort> {
    if key.len() < plaintext.len() {
        let (need, have) = (plaintext.len(), key.len());
        return Err(KeyTooShort { need, have });
    }
    Ok(xor(plaintext, key))
}

/// Ciphertext back to plaintext: the same XOR, because
/// (p ^ k) ^ k == p.
pub fn decrypt(ciphertext: &[u8], key: &[u8]) -> Result<Vec<u8>, KeyTooShort> {
    encrypt(ciphertext, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_letter_by_hand() {
        // 'h' is 0110 1000, the key byte is 0010 1010
        assert_eq!(b'h' ^ 0x2a, 0x42); // 0100 0010, the letter 'B'
        assert_eq!(0x42 ^ 0x2a, b'h'); // the same key flips it back
    }

    #[test]
    fn round_trip() {
        let key = [0x2a, 0x91, 0x07, 0xee, 0x5c];
        let c = encrypt(b"hello", &key).unwrap();
        assert_ne!(c, b"hello");
        assert_eq!(decrypt(&c, &key).unwrap(), b"hello");
    }

    #[test]
    fn short_key_is_refused() {
        let e = encrypt(b"hello", &[1, 2, 3]).unwrap_err();
        assert_eq!(e, KeyTooShort { need: 5, have: 3 });
    }

    #[test]
    fn reused_key_cancels() {
        // Two messages, one key: XOR the ciphertexts and the key is gone.
        let key = [0x2a, 0x91, 0x07, 0xee, 0x5c];
        let c1 = encrypt(b"hello", &key).unwrap();
        let c2 = encrypt(b"world", &key).unwrap();
        assert_eq!(xor(&c1, &c2), xor(b"hello", b"world"));
    }
}
