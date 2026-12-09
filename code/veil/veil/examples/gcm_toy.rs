//! GHASH's idea on a 13-hour clock, small enough to check by hand: feed
//! each block in, multiply by a secret hour H, keep going. Then what a
//! reused mask gives away: two tags under one mask, and one try per hour
//! finds H.
//!   cargo run --example gcm_toy

const HOURS: u32 = 13;

/// Feed each block in, multiply by `h`, keep going; print every step.
fn seal(blocks: &[u32], h: u32, show: bool) -> u32 {
    let mut y = 0;
    for b in blocks {
        let next = (y + b) * h % HOURS;
        if show {
            let sum = y + b;
            println!("  {y} + {b} = {sum}, times {h} = {} = {next}", sum * h);
        }
        y = next;
    }
    y
}

fn main() {
    let (h, mask) = (5, 6); // Alice's and Bob's secrets
    let a = [3, 1, 4];
    println!("13-hour clock, secret H = {h}, blocks 3 1 4:");
    let sa = seal(&a, h, true);
    let sum: u32 = 3 * h.pow(3) + h.pow(2) + 4 * h;
    println!("  seal {sa}; the same as 3*5^3 + 1*5^2 + 4*5 = {sum} = {sa}");
    let changed = seal(&[3, 1, 5], h, false);
    println!("  blocks 3 1 5 instead: seal {changed}");

    let b = [2, 7, 4];
    let (ta, tb) = ((sa + mask) % HOURS, (seal(&b, h, false) + mask) % HOURS);
    println!(
        "\nmask {mask}, used twice: tag of 3 1 4 is {ta}, of 2 7 4 is {tb}"
    );
    let want = (ta + HOURS - tb) % HOURS;
    println!("Mallory: the mask cancels, {ta} - {tb} = {want}; try every H:");
    let mut found = 0;
    for guess in 0..HOURS {
        let d =
            (seal(&a, guess, false) + HOURS - seal(&b, guess, false)) % HOURS;
        let fits = if d == want { "  <- fits" } else { "" };
        println!("  H = {guess:2}: seals differ by {d:2}{fits}");
        if d == want {
            found = guess;
        }
    }
    let m = (ta + HOURS - seal(&a, found, false)) % HOURS;
    let forged = (seal(&[3, 1, 5], found, false) + m) % HOURS;
    println!(
        "H = {found}, so the mask is {ta} - {sa} = {m}; forged tag for 3 1 5: {forged}"
    );
}
