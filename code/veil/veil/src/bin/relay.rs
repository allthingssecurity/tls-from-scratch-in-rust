//! The relay: a program in the middle of a connection, like a café's Wi-Fi
//! router. It passes every byte on unchanged, prints each one, and keeps a
//! copy of what Alice sent in capture-1.bin, capture-2.bin, ...
//!
//!   relay LISTEN_PORT TARGET_PORT     (both on 127.0.0.1)
//!   relay LISTEN_PORT TARGET_PORT --xor POS:HEX
//!
//! With --xor the relay plays Mallory (chapter 3): it XORs byte POS of what
//! Alice sends with the byte HEX, and passes the changed bytes on.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::{env, fs, process, thread};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let (listen, target, flip) = match &args[..] {
        [l, t] => (port(l), port(t), None),
        [l, t, opt, spec] if opt == "--xor" => {
            (port(l), port(t), Some(parse_flip(spec)))
        }
        _ => usage(),
    };
    // Some systems let a program on every address share the port with
    // us, and the bind below succeeds: first see whether anyone answers.
    if TcpStream::connect(("127.0.0.1", listen)).is_ok() {
        eprintln!("relay: port {listen} is taken by another program");
        process::exit(1);
    }
    let listener =
        TcpListener::bind(("127.0.0.1", listen)).unwrap_or_else(|e| {
            eprintln!("relay: port {listen}: {e}");
            process::exit(1);
        });
    println!("relay: listening on 127.0.0.1:{listen}, passing to {target}");
    for (n, alice) in listener.incoming().flatten().enumerate() {
        let Ok(bob) = TcpStream::connect(("127.0.0.1", target)) else {
            println!("relay: nobody listens on {target}");
            continue;
        };
        println!("relay: connection {}", n + 1);
        let (alice2, bob2) = (alice.try_clone(), bob.try_clone());
        let (Ok(alice2), Ok(bob2)) = (alice2, bob2) else {
            continue;
        };
        // One thread per direction: either side may talk at any time.
        let back =
            thread::spawn(move || pass("Bob -> Alice", bob2, alice2, None));
        let sent = pass("Alice -> Bob", alice, bob, flip);
        let _ = back.join();
        let _ = fs::write(format!("capture-{}.bin", n + 1), sent);
    }
}

fn usage() -> ! {
    eprintln!("usage: relay LISTEN_PORT TARGET_PORT [--xor POS:HEX]");
    process::exit(2);
}

fn port(s: &str) -> u16 {
    s.parse().unwrap_or_else(|_| usage())
}

/// "15:08" means: XOR byte 15 with 0x08.
fn parse_flip(spec: &str) -> (usize, u8) {
    let parsed = spec.split_once(':').and_then(|(pos, hex)| {
        Some((pos.parse().ok()?, u8::from_str_radix(hex, 16).ok()?))
    });
    parsed.unwrap_or_else(|| usage())
}

/// Copy bytes from one side to the other until it closes, printing each
/// piece as it passes. With `flip`, change one byte on the way (Mallory).
/// Returns everything that passed.
fn pass(
    label: &str,
    mut from: TcpStream,
    mut to: TcpStream,
    flip: Option<(usize, u8)>,
) -> Vec<u8> {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = from.read(&mut buf) {
        if let Some((pos, x)) = flip
            && (seen.len()..seen.len() + n).contains(&pos)
        {
            let b = &mut buf[pos - seen.len()];
            println!(
                "Mallory: byte {pos}: {:02x} XOR {x:02x} = {:02x}",
                *b,
                *b ^ x
            );
            *b ^= x;
        }
        if n == 0 || to.write_all(&buf[..n]).is_err() {
            break;
        }
        print!("{}", dump(label, &buf[..n]));
        seen.extend_from_slice(&buf[..n]);
    }
    // Tell the other side this direction is finished.
    let _ = to.shutdown(Shutdown::Write);
    seen
}

/// Bytes as a reader sees them: 16 per line, in hex, then as text
/// (a dot for a byte that is not a printable character).
fn dump(label: &str, bytes: &[u8]) -> String {
    let mut out = format!("{label}, {} bytes\n", bytes.len());
    for (i, line) in bytes.chunks(16).enumerate() {
        let hex: Vec<String> =
            line.iter().map(|b| format!("{b:02x}")).collect();
        let text: String = line
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out += &format!("  {:04x}  {:<47}  {text}\n", i * 16, hex.join(" "));
    }
    out
}
