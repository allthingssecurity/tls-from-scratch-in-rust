//! Crib dragging: read two ciphertexts made with the same key, without
//! the key.
//!
//!   cribdrag C1 C2 GUESS        slide GUESS along, show readable spots
//!   cribdrag C1 C2 GUESS POS    put GUESS at POS, show the other message

use std::{env, fs, process};
use veil::xor::xor;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() < 3 || args[2].is_empty() {
        eprintln!("usage: cribdrag C1 C2 GUESS [POS]");
        process::exit(2);
    }
    let read = |f: &String| {
        fs::read(f).unwrap_or_else(|e| {
            eprintln!("cribdrag: {f}: {e}");
            process::exit(1);
        })
    };
    // The key cancels: c1 ^ c2 = (m1 ^ k) ^ (m2 ^ k) = m1 ^ m2.
    let mixed = xor(&read(&args[0]), &read(&args[1]));
    let guess = args[2].as_bytes();
    match args.get(3).map(|p| p.parse::<usize>()) {
        None => {
            println!("m1 ^ m2: {} bytes; sliding {:?}", mixed.len(), args[2]);
            for pos in 0..mixed.len().saturating_sub(guess.len() - 1) {
                let other = xor(&mixed[pos..], guess);
                if readable(&other) {
                    println!(
                        "  at {pos:2}: {:?}",
                        String::from_utf8_lossy(&other)
                    );
                }
            }
        }
        Some(Ok(pos)) if pos < mixed.len() => {
            let other = xor(&mixed[pos..], guess);
            println!("at {pos}: {:?}", String::from_utf8_lossy(&other));
        }
        _ => {
            eprintln!("cribdrag: POS must be below {}", mixed.len());
            process::exit(2);
        }
    }
}

/// Could this be a piece of an English sentence? Letters, spaces and a
/// little punctuation only.
fn readable(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphabetic() || b" .,'-".contains(&b))
}
