//! A signer that reuses its nonce, at real size: two P-256 signatures with
//! the same k give away Bob's private key, and Mallory signs as Bob.
//!   cargo run --release --example nonce_reuse

use veil::bignum::Big;
use veil::curve::Curve;
use veil::ecdsa;
use veil::hashalg::HashAlg;

fn main() {
    let c = Curve::p256();
    let h = HashAlg::Sha256;
    // Bob's test key: RFC 6979 A.2.5's private key
    let d = Big::from_hex(
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    )
    .unwrap();
    let q = c.mul(&d, &c.g);
    // the broken signer: one fixed k for every message
    let k = Big::from_hex(
        "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60",
    )
    .unwrap();
    let m1 = b"Bob, pay Carol 100 euros today.";
    let m2 = b"Bob, pay Dave 50 euros today.";
    let e1 = ecdsa::hash_to_number(&c, &h.hash(m1));
    let e2 = ecdsa::hash_to_number(&c, &h.hash(m2));
    let sig1 = ecdsa::sign_with_nonce(&c, &d, &e1, &k).unwrap();
    let sig2 = ecdsa::sign_with_nonce(&c, &d, &e2, &k).unwrap();
    println!("two P-256 signatures by Bob, one nonce:");
    println!("  r1 = {}", sig1.r.to_hex());
    println!("  r2 = {}", sig2.r.to_hex());

    // Mallory, from the messages and signatures alone, on the n-clock
    let n = &c.n;
    let sub = |a: &Big, b: &Big| a.add(n).sub(b).unwrap().rem(n).unwrap();
    let div =
        |a: &Big, b: &Big| a.mul(&ecdsa::inverse_n(&c, b)).rem(n).unwrap();
    let k_found = div(&sub(&e1, &e2), &sub(&sig1.s, &sig2.s));
    let s1k = sig1.s.mul(&k_found).rem(n).unwrap();
    let d_found = div(&sub(&s1k, &e1), &sig1.r);
    println!("Mallory: k = (e1 - e2) / (s1 - s2) = {}", k_found.to_hex());
    println!("Mallory: d = (s1*k - e1) / r      = {}", d_found.to_hex());
    println!("Bob's private key, for comparison  = {}", d.to_hex());

    let forged_msg = b"Bob, pay Mallory 1000000 euros today.";
    let forged = ecdsa::sign(&c, h, &d_found, forged_msg);
    let verdict = ecdsa::verify_message(&c, h, &q, forged_msg, &forged);
    println!(
        "Mallory signs {:?} as Bob; checked with Bob's public key: {}",
        String::from_utf8_lossy(forged_msg),
        if verdict.is_ok() {
            "good signature"
        } else {
            "refused"
        }
    );
}
