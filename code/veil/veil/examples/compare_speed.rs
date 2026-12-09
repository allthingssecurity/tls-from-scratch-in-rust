//! How long one comparison of two 16-byte tags takes on this machine, by
//! where the first difference sits: Rust's `!=` (chapter 4's `check`), the
//! same written byte by byte with an early exit, and veil::ct::eq.
//! 7 runs of 10 million comparisons each; median and spread, in ns.
//!   cargo run --release --example compare_speed

use std::hint::black_box;
use std::time::Instant;

const RUNS: usize = 7;
const N: u32 = 10_000_000;

fn bytewise(a: &[u8], b: &[u8]) -> bool {
    for i in 0..a.len() {
        if a[i] != b[i] {
            return false;
        }
    }
    true
}

fn time(f: impl Fn(&[u8], &[u8]) -> bool, a: &[u8; 16], b: &[u8; 16]) -> f64 {
    let start = Instant::now();
    for _ in 0..N {
        black_box(f(black_box(a), black_box(b)));
    }
    start.elapsed().as_nanos() as f64 / N as f64
}

fn main() {
    let a = [0x2du8; 16];
    println!("first difference   !=        byte by byte    ct::eq");
    for at in [0, 1, 7, 8, 15, 16] {
        let mut b = a;
        if at < 16 {
            b[at] ^= 1;
        }
        let row: Vec<String> = [0, 1, 2]
            .iter()
            .map(|&which| {
                let mut runs: Vec<f64> = (0..RUNS)
                    .map(|_| match which {
                        0 => time(|x, y| x != y, &a, &b),
                        1 => time(|x, y| !bytewise(x, y), &a, &b),
                        _ => time(|x, y| !veil::ct::eq(x, y), &a, &b),
                    })
                    .collect();
                runs.sort_by(f64::total_cmp);
                format!("{:.2} ({:.2}-{:.2})", runs[3], runs[0], runs[6])
            })
            .collect();
        let label = if at < 16 {
            format!("byte {at}")
        } else {
            "none".into()
        };
        println!("{label:<18} {}", row.join("  "));
    }
}
