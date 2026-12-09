//! How fast is veil's AES? Encrypt 16 MiB block by block, several times,
//! and print the median and the spread. Chapter 2.
//!   cargo run --release --example aes_speed

use std::time::Instant;
use veil::aes::Aes128;

const SIZE: usize = 16 << 20; // 16 MiB
const RUNS: usize = 7;

fn main() {
    let aes = Aes128::new(&[0x2b; 16]);
    let data: Vec<u8> = (0..SIZE).map(|i| i as u8).collect();
    let mut rates = Vec::new();
    let mut check = 0u8;
    for _ in 0..RUNS {
        let start = Instant::now();
        let out = aes.ecb_encrypt(&data).unwrap();
        let secs = start.elapsed().as_secs_f64();
        check ^= out[SIZE - 1]; // use the output so the work is not skipped
        rates.push(SIZE as f64 / secs / 1e6);
    }
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "veil aes-128, {} MiB per run, {RUNS} runs: median {:.1} MB/s \
         (min {:.1}, max {:.1}) [{check:02x}]",
        SIZE >> 20,
        rates[RUNS / 2],
        rates[0],
        rates[RUNS - 1]
    );
}
