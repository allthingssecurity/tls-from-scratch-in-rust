//! How long does trying every divisor take? Time it on a 62-bit n, the
//! product of two 31-bit primes, then work out what 2048 bits would need.
//!   cargo run --release --example factor_time

use std::time::Instant;

fn main() {
    let (p, q) = (2_147_483_629u64, 2_147_483_647u64);
    let n = p * q;
    println!("n = {n} ({} bits)", 64 - n.leading_zeros());
    let mut rates = Vec::new();
    for run in 1..=3 {
        let start = Instant::now();
        let mut t = 3u64; // n is odd: try 3, 5, 7, ...
        while n % t != 0 {
            t += 2;
        }
        let secs = start.elapsed().as_secs_f64();
        let tries = (t - 1) / 2;
        rates.push(tries as f64 / secs);
        println!(
            "run {run}: found {t} after {tries} tries in {secs:.2} s \
             ({:.0} million tries per second)",
            tries as f64 / secs / 1e6
        );
    }
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let rate = rates[1];
    // a 2048-bit n = p * q with two 1024-bit primes: about 2^1023 odd
    // numbers below the smaller one. log10 of the years it takes:
    let year = 365.25 * 24.0 * 3600.0;
    let log10_years = 1023.0 * 2f64.log10() - (rate * year).log10();
    println!(
        "2048 bits: about 2^1023 tries at {:.0} million per second = \
         10^{log10_years:.0} years",
        rate / 1e6
    );
}
