//! How fast is veil's X25519? Time 1,000 of them, several times, and print
//! the median and the spread, in operations per second.
//!   cargo run --release --example x25519_speed

use std::time::Instant;
use veil::x25519::{BASE, x25519};

const OPS: usize = 1000;
const RUNS: usize = 7;

fn main() {
    // a fixed test key, made from its own position
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37) ^ 0x77;
    }
    let mut u = BASE;
    let mut rates = Vec::new();
    for _ in 0..RUNS {
        let start = Instant::now();
        for _ in 0..OPS {
            // feed each answer into the next, so no work can be skipped
            u = x25519(&k, &u);
        }
        rates.push(OPS as f64 / start.elapsed().as_secs_f64());
    }
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = rates[RUNS / 2];
    println!(
        "veil x25519, {OPS} per run, {RUNS} runs: median {median:.0} per \
         second, {:.1} us each (min {:.0}, max {:.0}) [{:02x}]",
        1e6 / median,
        rates[0],
        rates[RUNS - 1],
        u[0]
    );
}
