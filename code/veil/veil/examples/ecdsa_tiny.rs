//! Chapter 8's ECDSA by hand, on chapter 7's tiny curve: a signature, its
//! check, a refused change, and Mallory finding Bob's private number from
//! two signatures that share a nonce.
//!   cargo run --example ecdsa_tiny

use veil::bignum::Big;
use veil::curve::{Curve, Point};
use veil::ecdsa::{self, Signature};

fn num(n: u64) -> Big {
    Big::from_u64(n)
}

fn small(b: &Big) -> u64 {
    b.limbs().first().copied().unwrap_or(0)
}

fn main() {
    let c = Curve::tiny();
    let n = small(&c.n);
    println!(
        "y^2 = x^3 + 2x + 2 on the 17-hour clock, G = {}, n = {n}",
        c.g
    );
    let d = 7;
    let q = c.mul(&num(d), &c.g);
    println!("Bob's private d = {d}; his public Q = {d}G = {q}");
    println!();

    let (e, k) = (5, 10);
    let kg = c.mul(&num(k), &c.g);
    let Point::At(x, _) = &kg else { return };
    let r = small(x) % n;
    let k_inv = small(&ecdsa::inverse_n(&c, &num(k)));
    let s = (e + r * d) * k_inv % n;
    println!("Bob signs the fingerprint e = {e} with the nonce k = {k}:");
    println!("  kG = {k}G = {kg}, so r = {r}");
    println!(
        "  1/k = {k_inv} on the {n}-clock ({k} * {k_inv} = {})",
        k * k_inv
    );
    println!(
        "  s = (e + r*d) / k = ({e} + {r}*{d}) * {k_inv} = {} = {s}",
        (e + r * d) * k_inv
    );
    let sig = ecdsa::sign_with_nonce(&c, &num(d), &num(e), &num(k)).unwrap();
    assert_eq!(
        sig,
        Signature {
            r: num(r),
            s: num(s)
        }
    );
    println!("  the signature is (r, s) = ({r}, {s})");
    println!();

    let w = small(&ecdsa::inverse_n(&c, &num(s)));
    let (u, v) = (e * w % n, r * w % n);
    let (ug, vq) = (c.mul(&num(u), &c.g), c.mul(&num(v), &q));
    println!("Alice checks it with Q alone:");
    println!(
        "  w = 1/s = {w} ({s} * {w} = {}), u = e*w = {u}, v = r*w = {v}",
        s * w
    );
    println!("  uG + vQ = {ug} + {vq} = {}", c.add(&ug, &vq));
    let verdict = |e: u64| match ecdsa::verify(&c, &q, &num(e), &sig) {
        Ok(()) => "good".to_string(),
        Err(err) => format!("refused, {err}"),
    };
    println!("  x = {r} = r: {}", verdict(e));
    println!("  the same (r, s) on e = 6: {}", verdict(6));
    println!();

    let e2 = 11;
    let sig2 = ecdsa::sign_with_nonce(&c, &num(d), &num(e2), &num(k)).unwrap();
    let s2 = small(&sig2.s);
    println!(
        "Bob signs e = {e2} with the same k = {k}: (r, s) = ({}, {s2})",
        small(&sig2.r)
    );
    println!("Mallory sees r = {r} twice, so the nonce was the same:");
    let top = (e + n - e2) % n;
    let bottom = (s + n - s2) % n;
    let b_inv = small(&ecdsa::inverse_n(&c, &num(bottom)));
    let k_found = top * b_inv % n;
    println!(
        "  k = (e1 - e2) / (s1 - s2) = ({e} - {e2}) / ({s} - {s2}) \
         = -{} / {bottom} = {top} / {bottom} = {top} * {b_inv} = {} \
         = {k_found}",
        e2 - e,
        top * b_inv
    );
    let r_inv = small(&ecdsa::inverse_n(&c, &num(r)));
    let up = (s * k_found + n - e) % n;
    let d_found = up * r_inv % n;
    println!(
        "  d = (s1*k - e1) / r = ({s}*{k_found} - {e}) / {r} \
         = {} / {r} = {up} / {r} = {up} * {r_inv} = {} = {d_found}",
        s * k_found - e,
        up * r_inv
    );
    println!(
        "  Bob's private number is {d_found}: {}",
        if d_found == d { "found" } else { "wrong" }
    );
}
