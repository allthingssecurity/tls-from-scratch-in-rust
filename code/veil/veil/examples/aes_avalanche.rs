//! Avalanche: flip one input bit and count how many of the 128 output bits
//! change. Chapter 2.
//!   cargo run --release --example aes_avalanche
//! The keys and blocks come from a small fixed recipe (xorshift), not from
//! a random source, so every run prints the same counts.

use veil::aes::{self, Aes128};

const TRIALS: usize = 1000;

/// xorshift64: a few shifts and XORs that walk through 64-bit numbers in a
/// scrambled order. Predictable on purpose: only so the run repeats.
fn next(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

fn bytes16(x: &mut u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&next(x).to_le_bytes());
    b[8..].copy_from_slice(&next(x).to_le_bytes());
    b
}

fn flip(b: &[u8; 16], bit: usize) -> [u8; 16] {
    let mut c = *b;
    c[bit / 8] ^= 0x80 >> (bit % 8);
    c
}

/// Bits that differ between two blocks.
fn diff(a: &[u8; 16], b: &[u8; 16]) -> u32 {
    a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The first `rounds` rounds of AES (all with MixColumns): how far one
/// flipped bit has spread after each round.
fn partial(aes: &Aes128, block: &[u8; 16], rounds: usize) -> [u8; 16] {
    let mut s = *block;
    aes::add_round_key(&mut s, &aes.round_keys()[0]);
    for round_key in &aes.round_keys()[1..=rounds] {
        aes::sub_bytes(&mut s);
        aes::shift_rows(&mut s);
        aes::mix_columns(&mut s);
        aes::add_round_key(&mut s, round_key);
    }
    s
}

struct Tally {
    count: u64,
    sum: u64,
    min: u32,
    max: u32,
    hist: [u64; 129],
}

impl Tally {
    fn new() -> Tally {
        Tally {
            count: 0,
            sum: 0,
            min: 128,
            max: 0,
            hist: [0; 129],
        }
    }
    fn add(&mut self, d: u32) {
        self.count += 1;
        self.sum += d as u64;
        self.min = self.min.min(d);
        self.max = self.max.max(d);
        self.hist[d as usize] += 1;
    }
    fn mean(&self) -> f64 {
        self.sum as f64 / self.count as f64
    }
    fn within(&self, lo: usize, hi: usize) -> f64 {
        let n: u64 = self.hist[lo..=hi].iter().sum();
        100.0 * n as f64 / self.count as f64
    }
}

fn main() {
    // One flip, shown in full: FIPS 197 Appendix B's block, last bit flipped.
    let key = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
        0x09, 0xcf, 0x4f, 0x3c,
    ];
    let p = [
        0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2,
        0xe0, 0x37, 0x07, 0x34,
    ];
    let aes = Aes128::new(&key);
    let q = flip(&p, 127);
    let (c, d) = (aes.encrypt_block(&p), aes.encrypt_block(&q));
    println!("one flip: the last bit of FIPS 197 Appendix B's block");
    println!("  plaintext   {}", hex(&p));
    println!("  flipped     {}   ({} bit differs)", hex(&q), diff(&p, &q));
    println!("  ciphertext  {}", hex(&c));
    println!("  ciphertext  {}   ({} bits differ)", hex(&d), diff(&c, &d));

    // Many flips: every one of the 128 plaintext bits, and every one of the
    // 128 key bits, for TRIALS different keys and blocks.
    let mut x = 0x0123_4567_89ab_cdef_u64;
    let mut by_plain = Tally::new();
    let mut by_key = Tally::new();
    let mut by_round: Vec<Tally> = (0..=10).map(|_| Tally::new()).collect();
    for _ in 0..TRIALS {
        let key = bytes16(&mut x);
        let block = bytes16(&mut x);
        let aes = Aes128::new(&key);
        let c = aes.encrypt_block(&block);
        for bit in 0..128 {
            by_plain.add(diff(&c, &aes.encrypt_block(&flip(&block, bit))));
            let other = Aes128::new(&flip(&key, bit));
            by_key.add(diff(&c, &other.encrypt_block(&block)));
        }
        // after each round, for one flipped bit per trial (bit 0)
        let q = flip(&block, 0);
        for (rounds, tally) in by_round.iter_mut().enumerate().skip(1) {
            tally.add(diff(
                &partial(&aes, &block, rounds),
                &partial(&aes, &q, rounds),
            ));
        }
    }
    println!();
    println!("{TRIALS} keys and blocks, every bit flipped in turn");
    for (name, t) in [("plaintext bit", &by_plain), ("key bit", &by_key)] {
        println!(
            "  {name:<14} {:>7} flips: mean {:.2} bits changed, \
             min {}, max {}, {:.1}% within 53..75",
            t.count,
            t.mean(),
            t.min,
            t.max,
            t.within(53, 75)
        );
    }
    println!();
    println!("how many of the 128 bits changed (plaintext flips), by count:");
    for lo in (40..90).step_by(5) {
        let n: u64 = by_plain.hist[lo..lo + 5].iter().sum();
        let bar = "#".repeat((n as f64 / 1000.0).round() as usize);
        println!("  {lo:>3}-{:<3} {n:>6} {bar}", lo + 4);
    }
    let outside: u64 = by_plain.hist[..40].iter().sum::<u64>()
        + by_plain.hist[90..].iter().sum::<u64>();
    println!("  other   {outside:>6}");
    println!();
    println!("one plaintext bit flipped: bits changed after each round");
    println!("(rounds here all include MixColumns, {TRIALS} trials)");
    for (rounds, t) in by_round.iter().enumerate().skip(1) {
        println!(
            "  after round {rounds:>2}: mean {:>6.2}, min {:>3}, max {:>3}",
            t.mean(),
            t.min,
            t.max
        );
    }
}
