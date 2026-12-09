//! How fast is veil's AES-GCM? Seal 16 MiB, several times, and print the
//! median and the spread, as chapter 3's ctr_speed does; then GHASH alone
//! over the same bytes, to see which half costs what.
//!   cargo run --release --example gcm_speed

use std::time::Instant;
use veil::gcm;

const SIZE: usize = 16 << 20; // 16 MiB
const RUNS: usize = 7;

/// Run `f` RUNS times on 16 MiB; print the median and spread in MB/s.
fn measure(what: &str, mut f: impl FnMut() -> u8) {
    let mut rates = Vec::new();
    let mut check = 0u8;
    for _ in 0..RUNS {
        let start = Instant::now();
        check ^= f(); // use the output so the work is not skipped
        let secs = start.elapsed().as_secs_f64();
        rates.push(SIZE as f64 / secs / 1e6);
    }
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "veil {what}, {} MiB per run, {RUNS} runs: median {:.1} MB/s \
         (min {:.1}, max {:.1}) [{check:02x}]",
        SIZE >> 20,
        rates[RUNS / 2],
        rates[0],
        rates[RUNS - 1]
    );
}

fn main() {
    let (key, nonce) = ([0x2b; 16], [0; 12]);
    let data: Vec<u8> = (0..SIZE).map(|i| i as u8).collect();
    measure("aes-128-gcm seal", || {
        gcm::seal(&key, &nonce, &[], &data).unwrap()[SIZE]
    });
    let h = 0x66e94bd4ef8a2c3b884cfa59ca342b2e;
    measure("ghash alone", || gcm::ghash(h, &[], &data) as u8);
}
