//! One key, one nonce, two messages: what AES-GCM gives away. The
//! keystream repeats, as in chapter 3, and the two tags share one mask,
//! so their XOR depends only on the ciphertexts and on H.
//!   cargo run --example gcm_reuse

use veil::aes::Aes128;
use veil::gcm::{ghash, seal};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let key = [
        0x6b, 0x9b, 0x22, 0xdc, 0xd2, 0x16, 0xcb, 0xde, 0x8d, 0x7b, 0x2a, 0x28,
        0x45, 0x22, 0x0d, 0x6b,
    ]; // the book's test key
    let nonce = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]; // used twice
    let p1 = b"Meet me at the north gate of the park at nine tonight.";
    let p2 = b"The password for the office wifi is purple-otter-47.";
    let s1 = seal(&key, &nonce, &[], p1).unwrap();
    let s2 = seal(&key, &nonce, &[], p2).unwrap();
    let (c1, t1) = s1.split_at(p1.len());
    let (c2, t2) = s2.split_at(p2.len());
    let xor = |a: &[u8], b: &[u8]| -> Vec<u8> {
        a.iter().zip(b).map(|(x, y)| x ^ y).collect()
    };
    println!("tag 1         {}", hex(t1));
    println!("tag 2         {}", hex(t2));
    let same = xor(c1, c2) == xor(p1, p2);
    println!("c1 XOR c2 = p1 XOR p2, all {} bytes: {same}", c2.len());

    // What only Alice and Bob could compute: H, and GHASH at H.
    let h = u128::from_be_bytes(Aes128::new(&key).encrypt_block(&[0; 16]));
    let g1 = ghash(h, &[], c1).to_be_bytes();
    let g2 = ghash(h, &[], c2).to_be_bytes();
    println!("tag1 XOR tag2 {}", hex(&xor(t1, t2)));
    println!("GHASH1 XOR GHASH2 at the real H {}", hex(&xor(&g1, &g2)));
    println!("the mask cancelled: {}", xor(t1, t2) == xor(&g1, &g2));
}
