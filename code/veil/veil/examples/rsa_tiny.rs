//! Chapter 8's RSA by hand: the 15-hour clock's cycles, Bob's key on the
//! 3233-hour clock, a signature and its check, factoring 3233 by trying
//! primes, and a signature forged by multiplying two others.
//!   cargo run --example rsa_tiny

use veil::bignum::Big;

fn pow(m: u64, e: u64, n: u64) -> u64 {
    let r = Big::from_u64(m).modpow(&Big::from_u64(e), &Big::from_u64(n));
    r.unwrap().limbs().first().copied().unwrap_or(0)
}

fn main() {
    println!("The 15-hour clock: 15 = 3 * 5, and (3 - 1) * (5 - 1) = 8");
    println!("  m | m^1 .. m^9");
    for m in [2, 3, 7, 11] {
        let row: Vec<String> =
            (1..=9).map(|i| format!("{:2}", pow(m, i, 15))).collect();
        println!(" {m:2} | {}", row.join(" "));
    }
    println!("  each row is back at m after 1 + 8 steps");
    println!();

    let (p, q, e) = (61u64, 53u64, 17u64);
    let (n, phi) = (p * q, (p - 1) * (q - 1));
    println!("Bob's key: p = {p}, q = {q}, n = {n}, (p-1)(q-1) = {phi}");
    // d undoes e: 17 * d = 1 + 3120 * j for some j; try j = 1, 2, ...
    let j = (1..e).find(|j| (1 + phi * j) % e == 0).unwrap();
    let d = (1 + phi * j) / e;
    println!(
        "  e = {e}; 1 + {phi} * {j} = {} = {e} * {d}, so d = {d}",
        1 + phi * j
    );
    let s = pow(123, d, n);
    println!("Bob signs 123:      123^{d} mod {n} = {s}");
    println!("anyone checks it:   {s}^{e} mod {n} = {}", pow(s, e, n));
    println!("a changed message, 124: {s}^{e} gives 123, not 124: refused");
    println!();

    let mut tries = Vec::new();
    let found = (2..n)
        .filter(|&t| (2..t).all(|f| t % f != 0)) // the primes
        .inspect(|t| tries.push(t.to_string()))
        .find(|t| n % t == 0)
        .unwrap();
    println!("Mallory tries primes on {n}: {}", tries.join(" "));
    println!(
        "  {n} = {found} * {}, after {} tries: now she can work out d",
        n / found,
        tries.len()
    );
    println!();

    let (s2, s3) = (pow(2, d, n), pow(3, d, n));
    let forged = s2 * s3 % n;
    println!("Bob signed 2 ({s2}) and 3 ({s3}). Mallory multiplies them:");
    println!("  {s2} * {s3} mod {n} = {forged}");
    println!(
        "  {forged}^{e} mod {n} = {}: a good signature of 6, which Bob \
         never signed",
        pow(forged, e, n)
    );
}
