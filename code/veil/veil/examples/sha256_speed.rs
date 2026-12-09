//! How fast is veil's SHA-256? Hash 16 MiB, several times, and print the
//! median and the spread.
//!   cargo run --release --example sha256_speed

use std::time::Instant;
use veil::sha256::sha256;

const SIZE: usize = 16 << 20; // 16 MiB
const RUNS: usize = 7;

fn main() {
    let data: Vec<u8> = (0..SIZE).map(|i| i as u8).collect();
    let mut rates = Vec::new();
    let mut check = 0u8;
    for _ in 0..RUNS {
        let start = Instant::now();
        let digest = sha256(&data);
        let secs = start.elapsed().as_secs_f64();
        check ^= digest[0]; // use the output so the work is not skipped
        rates.push(SIZE as f64 / secs / 1e6);
    }
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "veil sha256, {} MiB per run, {RUNS} runs: median {:.1} MB/s \
         (min {:.1}, max {:.1}) [{check:02x}]",
        SIZE >> 20,
        rates[RUNS / 2],
        rates[0],
        rates[RUNS - 1]
    );
}
