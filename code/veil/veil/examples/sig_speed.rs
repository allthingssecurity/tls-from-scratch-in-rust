//! How fast veil signs and checks: RSA-2048 verify, ECDSA P-256 sign and
//! verify, 7 runs each, median and spread.
//!   cargo run --release --example sig_speed RSA_KEYTEXT SIG MESSAGE
//! RSA_KEYTEXT is `openssl pkey -pubin -text -noout` of a 2048-bit key; SIG
//! its PKCS #1 v1.5 SHA-256 signature of the file MESSAGE.

use std::time::Instant;
use veil::bignum::Big;
use veil::curve::Curve;
use veil::ecdsa;
use veil::hashalg::HashAlg;

/// Run `f` `ops` times per run, 7 runs; print operations per second.
fn measure(label: &str, ops: u32, mut f: impl FnMut()) {
    let mut rates: Vec<f64> = (0..7)
        .map(|_| {
            let start = Instant::now();
            for _ in 0..ops {
                f();
            }
            ops as f64 / start.elapsed().as_secs_f64()
        })
        .collect();
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "{label}: {ops} per run, 7 runs: median {:.0}/s (min {:.0}, max \
         {:.0}), {:.2} ms each",
        rates[3],
        rates[0],
        rates[6],
        1000.0 / rates[3]
    );
}

/// The modulus from openssl's text: the hex bytes after "Modulus:".
fn modulus(text: &str) -> Big {
    let hex: String = text
        .lines()
        .skip_while(|l| !l.starts_with("Modulus:"))
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .flat_map(|l| l.trim().split(':'))
        .collect();
    Big::from_hex(&hex).expect("hex digits")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [key, sig, msg] = &args[..] else {
        eprintln!("usage: sig_speed RSA_KEYTEXT SIG MESSAGE");
        std::process::exit(2);
    };
    let key = veil::rsa::PublicKey {
        n: modulus(&std::fs::read_to_string(key).unwrap()),
        e: Big::from_u64(65537),
    };
    let sig = std::fs::read(sig).unwrap();
    let msg = std::fs::read(msg).unwrap();
    let h = HashAlg::Sha256;
    assert!(key.verify_pkcs1(h, &msg, &sig).is_ok());
    measure("veil RSA-2048 verify", 1000, || {
        key.verify_pkcs1(h, &msg, &sig).unwrap();
    });

    let c = Curve::p256();
    let d = Big::from_hex(
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    )
    .unwrap();
    let q = c.mul(&d, &c.g);
    let ec_sig = ecdsa::sign(&c, h, &d, &msg);
    measure("veil ECDSA P-256 sign", 100, || {
        ecdsa::sign(&c, h, &d, &msg);
    });
    measure("veil ECDSA P-256 verify", 100, || {
        ecdsa::verify_message(&c, h, &q, &msg, &ec_sig).unwrap();
    });
}
