//! Eve's plain method for the backward question: try x = 1, 2, 3, ...
//! until g^x mod p is the public key she heard. First on the 23-hour
//! clock, then a count of how many tries per second veil manages on the
//! 2048-bit clock, and what that means for trying them all.
//!   cargo run --release --example dlog

use std::hint::black_box;
use std::time::Instant;
use veil::bignum::Big;
use veil::dh::Group;

/// Walk the clock from 1, one step of `* g` per try, until `target`.
fn tries_to_find(p: u64, g: u64, target: u64) -> u64 {
    let (mut hour, mut x) = (1, 0);
    while hour != target {
        hour = hour * g % p;
        x += 1;
    }
    x
}

fn main() {
    // The tiny clock: which x gives 5^x mod 23 = 19?
    const SEARCHES: u32 = 1_000_000;
    let start = Instant::now();
    let mut x = 0;
    for _ in 0..SEARCHES {
        x = tries_to_find(black_box(23), black_box(5), black_box(19));
    }
    let ns = start.elapsed().as_nanos() as f64 / f64::from(SEARCHES);
    println!("23-hour clock: 5^x mod 23 = 19 for x = {x}");
    println!("  found after {x} tries, {ns:.0} ns per search");

    // The 2048-bit clock of RFC 7919: the same walk, with veil's numbers.
    const TRIES: u32 = 200_000;
    let group = Group::ffdhe2048();
    let two = Big::from_u64(2);
    let mut hour = Big::from_u64(1);
    let start = Instant::now();
    for _ in 0..TRIES {
        hour = hour.mul(&two).rem(group.p()).expect("p is not zero");
    }
    let secs = start.elapsed().as_secs_f64();
    let rate = f64::from(TRIES) / secs;
    println!("2048-bit clock: {TRIES} tries in {secs:.3} s");
    println!("  {rate:.3e} tries per second, on one core");

    // Trying them all, computed (f64 holds numbers up to about 10^308,
    // so the count of hours goes through its number of digits).
    let year = 365.25 * 24.0 * 3600.0;
    for bits in [64, 128, 256] {
        let years = 2f64.powi(bits) / rate / year;
        println!("  every x below 2^{bits}: {years:.1e} years");
    }
    let digits = (2047.0 * 2f64.log10()).floor() + 1.0;
    println!("  hours on the clock: a number of {digits} digits");
}
