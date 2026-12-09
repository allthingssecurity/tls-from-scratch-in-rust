//! The relay: a program in the middle of a connection, like a café's Wi-Fi
//! router. It passes every byte on unchanged, prints each one, and keeps a
//! copy of what Alice sent in capture-1.bin, capture-2.bin, ...
//!
//!   relay LISTEN_PORT TARGET_PORT     (both on 127.0.0.1)
//!   relay LISTEN_PORT TARGET_PORT --xor POS:HEX
//!
//! With --xor the relay plays Mallory (chapter 3): it XORs byte POS of what
//! Alice sends with the byte HEX, and passes the changed bytes on.
//!
//!   relay LISTEN_PORT TARGET_PORT --mallory KEYFILE OLD NEW
//!
//! With --mallory it plays Mallory in the middle of `veil x25519 connect`
//! and `veil x25519 listen` (chapter 7): it runs X25519 with each side
//! separately, with its own private key, then opens every message, prints
//! it, replaces OLD with NEW in Alice's, and seals it again for the other.
//!
//!   relay LISTEN_PORT TARGET_PORT --mallory KEYFILE OLD NEW --signed
//!
//! With --signed Bob's public key comes with his 64-byte signature
//! (chapter 8), and Mallory passes it on after her own public key.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::{env, fs, process, thread};
use veil::x25519;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let (listen, target, flip) = match &args[..] {
        [l, t] => (port(l), port(t), None),
        [l, t, opt, spec] if opt == "--xor" => {
            (port(l), port(t), Some(parse_flip(spec)))
        }
        [l, t, opt, key, old, new] if opt == "--mallory" => {
            let mallory = Mallory::new(key, old, new, false);
            in_the_middle(port(l), port(t), &mallory)
        }
        [l, t, opt, key, old, new, signed]
            if opt == "--mallory" && signed == "--signed" =>
        {
            let mallory = Mallory::new(key, old, new, true);
            in_the_middle(port(l), port(t), &mallory)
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
    eprintln!(
        "usage: relay LISTEN_PORT TARGET_PORT [--xor POS:HEX \\
         | --mallory KEYFILE OLD NEW [--signed]]"
    );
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

/// Mallory's private key, and the change she makes to Alice's message.
struct Mallory {
    private: [u8; 32],
    old: String,
    new: String,
    signed: bool,
}

impl Mallory {
    fn new(key_file: &str, old: &str, new: &str, signed: bool) -> Mallory {
        let key = fs::read(key_file).ok().and_then(|k| k.try_into().ok());
        let Some(private) = key else {
            eprintln!("relay: {key_file}: need a 32-byte X25519 key");
            process::exit(1);
        };
        let (old, new) = (old.to_string(), new.to_string());
        Mallory {
            private,
            old,
            new,
            signed,
        }
    }

    /// The AES key for one side, made the way `veil x25519` makes it: the
    /// first 16 bytes of the SHA-256 of the shared secret.
    fn key_with(&self, their_public: &[u8; 32]) -> [u8; 16] {
        let secret = x25519::shared_secret(&self.private, their_public)
            .unwrap_or_else(|e| {
                println!("Mallory: {e}");
                process::exit(1);
            });
        let digest = veil::sha256::sha256(&secret);
        digest[..16].try_into().expect("32 bytes")
    }
}

/// Mallory's relay: one X25519 exchange with Alice, another with Bob.
fn in_the_middle(listen: u16, target: u16, m: &Mallory) -> ! {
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
    println!("Mallory: my public key       {}...", hex(&public(m)[..8]));
    for (n, alice) in listener.incoming().flatten().enumerate() {
        let Ok(bob) = TcpStream::connect(("127.0.0.1", target)) else {
            println!("relay: nobody listens on {target}");
            continue;
        };
        println!("relay: connection {}", n + 1);
        if let Err(e) = intercept(m, alice, bob) {
            println!("Mallory: {e}");
        }
    }
    process::exit(0)
}

fn public(m: &Mallory) -> [u8; 32] {
    x25519::public_key(&m.private)
}

fn intercept(
    m: &Mallory,
    mut alice: TcpStream,
    mut bob: TcpStream,
) -> std::io::Result<()> {
    // Each side sends 32 bytes of public key. Mallory keeps them and sends
    // her own public key to both, so each side agrees on a key with her.
    let mut alice_public = [0u8; 32];
    alice.read_exact(&mut alice_public)?;
    bob.write_all(&public(m))?;
    let mut bob_public = [0u8; 32];
    bob.read_exact(&mut bob_public)?;
    alice.write_all(&public(m))?;
    if m.signed {
        // Chapter 8: Bob's signature follows his key. Mallory cannot sign
        // for Bob, so the best she can do is pass his signature on.
        let mut sig = [0u8; 64];
        bob.read_exact(&mut sig)?;
        alice.write_all(&sig)?;
        println!(
            "Mallory: Bob's signature     {}... (passed on)",
            hex(&sig[..8])
        );
    }
    let (key1, key2) = (m.key_with(&alice_public), m.key_with(&bob_public));
    println!(
        "Mallory: Alice's public key  {}...",
        hex(&alice_public[..8])
    );
    println!("Mallory: Bob's public key    {}...", hex(&bob_public[..8]));
    println!("Mallory: AES key with Alice  {}", hex(&key1));
    println!("Mallory: AES key with Bob    {}", hex(&key2));

    // Alice seals with nonce 1, Bob with nonce 2 (chapter 6). Open with
    // one side's key, change, seal again with the other side's.
    let mut sealed = Vec::new();
    alice.read_to_end(&mut sealed)?;
    if sealed.is_empty() {
        println!("Mallory: Alice hung up without a word");
        return Ok(());
    }
    let text = open(&key1, 1, &sealed)?;
    println!("Mallory: Alice says          {text:?}");
    let changed = text.replace(&m.old, &m.new);
    println!("Mallory: Bob gets            {changed:?}");
    bob.write_all(&seal(&key2, 1, changed.as_bytes()))?;
    bob.shutdown(Shutdown::Write)?;

    let mut sealed = Vec::new();
    bob.read_to_end(&mut sealed)?;
    let text = open(&key2, 2, &sealed)?;
    println!("Mallory: Bob says            {text:?}");
    alice.write_all(&seal(&key1, 2, text.as_bytes()))?;
    alice.shutdown(Shutdown::Write)?;
    println!("Mallory: Alice gets          {text:?}");
    Ok(())
}

/// Message number `n` as a 12-byte nonce: 00 .. 00 0n.
fn nonce(n: u8) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[11] = n;
    nonce
}

fn open(key: &[u8; 16], n: u8, sealed: &[u8]) -> std::io::Result<String> {
    let plain = veil::gcm::open(key, &nonce(n), b"", sealed)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(String::from_utf8_lossy(&plain).into_owned())
}

fn seal(key: &[u8; 16], n: u8, plain: &[u8]) -> Vec<u8> {
    veil::gcm::seal(key, &nonce(n), b"", plain).expect("a short message")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
