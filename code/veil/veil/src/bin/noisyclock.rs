//! The noisy clock (chapter 12): the idea behind ML-KEM on one small clock
//! of 97 hours, with numbers to check by hand. A toy: one secret number
//! instead of 768, so trying all 97 secrets breaks it at once.
//!   noisyclock

const Q: i64 = 97; // the clock
const S: i64 = 31; // Bob's secret
const A: [i64; 6] = [12, 45, 70, 33, 88, 5]; // public, chosen at random
const E: [i64; 6] = [1, -2, 2, -1, -1, 1]; // Bob's small noise, kept secret
const PICK: [usize; 3] = [0, 2, 3]; // the pairs Alice adds up

fn md(x: i64) -> i64 {
    x.rem_euclid(Q)
}

/// The distance from 0 on the clock: 95 is 2 away (95 + 2 = 97 = 0).
fn dist(x: i64) -> i64 {
    md(x).min(Q - md(x))
}

/// The number that multiplies with `a` to give 1 (chapter 8).
fn inverse(a: i64) -> i64 {
    (1..Q).find(|&i| md(a * i) == 1).unwrap_or(0)
}

fn main() {
    println!("clock {Q}, Bob's secret s = {S}, noise from -2 to 2");
    let b: Vec<i64> = (0..6).map(|i| md(A[i] * S + E[i])).collect();
    println!("Bob's public pairs (a, b = a*s + noise):");
    for i in 0..6 {
        println!(
            "  pair {i}: a = {:2}, b = {:2}   (noise {:+})",
            A[i], b[i], E[i]
        );
    }
    let clean = md(A[0] * S);
    let inv = inverse(A[0]);
    println!("without noise pair 0 would say b = {clean}:");
    println!(
        "  s = {clean} * inverse({}) = {clean} * {inv} = {}",
        A[0],
        md(clean * inv)
    );
    let guesses: Vec<i64> = (0..6).map(|i| md(b[i] * inverse(A[i]))).collect();
    println!("with noise, b * inverse(a) for each pair: {guesses:?}");
    for bit in [1, 0] {
        let u = md(PICK.iter().map(|&i| A[i]).sum());
        let v = md(PICK.iter().map(|&i| b[i]).sum::<i64>() + bit * 48);
        let w = md(v - u * S);
        let read = if dist(w) < dist(w - 48) { 0 } else { 1 };
        let plus = if bit == 1 { " and 48 to b" } else { "" };
        println!("Alice sends the bit {bit}: adds pairs {PICK:?}{plus}:");
        println!("  u = {u}, v = {v}");
        println!(
            "  Bob: v - u*s = {w}, nearer {}: the bit is {read}",
            read * 48
        );
    }
    let fits: Vec<i64> = (0..Q)
        .filter(|&s| (0..6).all(|i| dist(b[i] - A[i] * s) <= 2))
        .collect();
    println!(
        "Eve tries all {Q} secrets; every pair within 2 only for s = {fits:?}"
    );
}
