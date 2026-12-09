//! Bob's tag checker (chapter 12). A server on 127.0.0.1 that reads one
//! sealed message per line (nonce, ciphertext and 16-byte GCM tag, in
//! hex), checks the tag, and answers `accepted: ` and the message, or
//! `refused`. It serves one connection and exits when the client hangs up.
//!
//!   tagserver PORT KEYFILE leaky|constant NANOS
//!
//! `leaky` compares the tags the way chapter 4's `!=` does: byte by byte,
//! stopping at the first difference. `constant` looks at all 16 bytes
//! every time, the way veil::ct::eq does. Each byte looked at also costs
//! NANOS of waiting: the amplifier that makes one byte's time visible on
//! one machine with a few samples (chapter 12 says why). NANOS = 0 is the
//! plain speed.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};
use std::{env, fs, process};
use veil::aes::Aes128;
use veil::{ctr, gcm};

/// Compare one pair of bytes, taking `cost` longer than the CPU needs.
fn look(x: u8, y: u8, cost: Duration) -> u8 {
    if !cost.is_zero() {
        let start = Instant::now();
        while start.elapsed() < cost {}
    }
    x ^ y // 0 if the two are equal
}

/// Chapter 4's `!=`, written out: stop at the first byte that differs.
fn leaky_eq(a: &[u8; 16], b: &[u8; 16], cost: Duration) -> bool {
    for i in 0..16 {
        if look(a[i], b[i], cost) != 0 {
            return false; // early: the time says how far we got
        }
    }
    true
}

/// veil::ct::eq, with the same cost per byte: always all 16 bytes.
fn constant_eq(a: &[u8; 16], b: &[u8; 16], cost: Duration) -> bool {
    let mut diff = 0;
    for i in 0..16 {
        diff |= look(a[i], b[i], cost);
    }
    diff == 0
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let [port, key_file, how, nanos] = &args[..] else {
        fail("usage: tagserver PORT KEYFILE leaky|constant NANOS");
    };
    let key: [u8; 16] = fs::read(key_file)
        .ok()
        .and_then(|k| k.try_into().ok())
        .unwrap_or_else(|| fail("KEYFILE must hold 16 bytes"));
    let equal = match how.as_str() {
        "leaky" => leaky_eq,
        "constant" => constant_eq,
        _ => fail("say leaky or constant"),
    };
    let cost = Duration::from_nanos(nanos.parse().unwrap_or(0));
    let port: u16 = port.parse().unwrap_or_else(|_| fail("bad PORT"));
    let listener = TcpListener::bind(("127.0.0.1", port))
        .unwrap_or_else(|e| fail(&format!("port {port}: {e}")));
    println!("tagserver: {how}, {nanos} ns per byte, listening on {port}");
    let (stream, _) =
        listener.accept().unwrap_or_else(|e| fail(&e.to_string()));
    stream.set_nodelay(true).ok();
    let mut out = stream.try_clone().unwrap_or_else(|e| fail(&e.to_string()));
    let aes = Aes128::new(&key);
    let (mut asked, mut accepted) = (0u64, 0u64);
    for line in BufReader::new(stream).lines() {
        let Ok(line) = line else { break };
        let reply = match unhex(line.trim()) {
            Some(b) if b.len() >= 12 + 16 => {
                let (nonce, rest) = b.split_at(12);
                let (ct, tag) = rest.split_at(rest.len() - 16);
                let nonce: [u8; 12] = nonce.try_into().unwrap_or_default();
                let tag: [u8; 16] = tag.try_into().unwrap_or_default();
                let right = gcm::tag(&aes, &nonce, &[], ct);
                asked += 1;
                if equal(&right, &tag, cost) {
                    accepted += 1;
                    let block2 = ctr::counter_block(&nonce, 2);
                    let m = ctr::apply(&key, &block2, ct).unwrap_or_default();
                    format!("accepted: {}", String::from_utf8_lossy(&m))
                } else {
                    "refused".to_string()
                }
            }
            _ => "refused: not a sealed message".to_string(),
        };
        if writeln!(out, "{reply}").is_err() {
            break;
        }
    }
    println!("tagserver: {asked} messages checked, {accepted} accepted");
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 == 1 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn fail(msg: &str) -> ! {
    eprintln!("tagserver: {msg}");
    process::exit(1);
}
