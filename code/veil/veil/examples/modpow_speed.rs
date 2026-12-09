//! How long one power on the 2048-bit clock of RFC 7919 takes with veil:
//! a shared secret (a 2048-bit base) with a private key of 225 bits (the
//! size openssl picks for this clock), 256 bits (veil's 32-byte keys)
//! and 2048 bits. 7 runs of 10 powers each; median and spread.
//!   cargo run --release --example modpow_speed

use std::time::Instant;
use veil::bignum::Big;
use veil::dh::Group;

const RUNS: usize = 7;
const POWERS: u32 = 10;

/// A fixed number of exactly `bits` bits, from a simple xorshift: the
/// same on every machine, and with about half of its bits set.
fn fixed_number(bits: usize, mut seed: u64) -> Big {
    let mut limbs: Vec<u64> = (0..bits.div_ceil(64))
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        })
        .collect();
    let top = limbs.len() - 1;
    if bits % 64 != 0 {
        limbs[top] >>= 64 - bits % 64;
    }
    limbs[top] |= 1 << ((bits - 1) % 64);
    Big::from_limbs(limbs)
}

fn main() {
    let group = Group::ffdhe2048();
    let p = group.p();
    let base = fixed_number(2048, 6).rem(p).expect("p is not zero");
    // one untimed power first, so the timed runs start warm
    let _ = base.modpow(&fixed_number(2048, 7), p);
    for bits in [225, 256, 2048] {
        let exp = fixed_number(bits, 7);
        let mut ms = Vec::new();
        let mut check = 0;
        for _ in 0..RUNS {
            let start = Instant::now();
            for _ in 0..POWERS {
                let x = base.modpow(&exp, p).expect("p is not zero");
                check = x.limbs()[0].wrapping_add(check);
            }
            let secs = start.elapsed().as_secs_f64();
            ms.push(secs * 1e3 / f64::from(POWERS));
        }
        ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "veil, 2048-bit clock, {bits:4}-bit private key: median {:.3} \
             ms (min {:.3}, max {:.3}), {:.0} per second [{:02x}]",
            ms[RUNS / 2],
            ms[0],
            ms[RUNS - 1],
            1e3 / ms[RUNS / 2],
            check & 0xff
        );
    }
}
