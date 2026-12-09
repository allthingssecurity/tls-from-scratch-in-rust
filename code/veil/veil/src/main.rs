//! The `veil` command: runs the library from the terminal.

use std::io::{self, Read, Write};
use std::process::exit;
use veil::hmac::{hmac_sha256, hmac_sha384};
use veil::sha256::sha256;
use veil::sha384::sha384;

const USAGE: &str = "usage: veil keygen N FILE | encrypt KEYFILE \
                     | decrypt KEYFILE | aes encrypt|decrypt|trace KEYFILE \
                     | aes sbox | ctr KEYFILE NONCE [FIRST] | sha256 \
                     | sha384 | hmac sha256|sha384 KEYFILE | tag KEYFILE \
                     | check KEYFILE \
                     | gcm seal|open KEYFILE NONCE [AAD] \
                     | gcm send KEYFILE N HEADER \
                     | gcm receive KEYFILE COUNTERFILE | --version";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["--version"] => {
            println!("veil {}", veil::VERSION);
            Ok(())
        }
        ["keygen", n, file] => keygen(n, file),
        ["encrypt", key] | ["decrypt", key] => mix(args[0], key),
        ["aes", "encrypt", key] | ["aes", "decrypt", key] => aes(args[1], key),
        ["aes", "trace", key] => aes_trace(key),
        ["aes", "sbox"] => {
            aes_sbox();
            Ok(())
        }
        ["ctr", key, nonce] => ctr(key, nonce, "00000000"),
        ["ctr", key, nonce, first] => ctr(key, nonce, first),
        ["sha256"] => stdin().map(|m| println!("{}", hex(&sha256(&m)))),
        ["sha384"] => stdin().map(|m| println!("{}", hex(&sha384(&m)))),
        ["hmac", hash, key] => hmac(hash, key),
        ["tag", key] => tag(key),
        ["check", key] => check(key),
        ["gcm", how @ ("seal" | "open"), key, nonce] => {
            gcm(how, key, nonce, "")
        }
        ["gcm", how @ ("seal" | "open"), key, nonce, aad] => {
            gcm(how, key, nonce, aad)
        }
        ["gcm", "send", key, n, header] => gcm_send(key, n, header),
        ["gcm", "receive", key, counter] => gcm_receive(key, counter),
        _ => {
            eprintln!("{USAGE}");
            exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("veil: error: {e}");
        exit(1);
    }
}

/// Write `n` random bytes to `file`: a fresh key.
fn keygen(n: &str, file: &str) -> Result<(), String> {
    let n: usize = n.parse().map_err(|_| format!("not a number: {n}"))?;
    let key = veil::random::random_bytes(n).map_err(|e| e.to_string())?;
    std::fs::write(file, key).map_err(|e| format!("{file}: {e}"))
}

/// Read standard input, XOR it with the key file, write standard output.
fn mix(how: &str, key_file: &str) -> Result<(), String> {
    let key =
        std::fs::read(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    let mut input = Vec::new();
    io::stdin()
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    let output = match how {
        "encrypt" => veil::xor::encrypt(&input, &key),
        _ => veil::xor::decrypt(&input, &key),
    };
    let output = output.map_err(|e| e.to_string())?;
    io::stdout().write_all(&output).map_err(|e| e.to_string())
}

/// An AES-128 key: a file of exactly 16 bytes.
fn read_aes_key(key_file: &str) -> Result<[u8; 16], String> {
    let key =
        std::fs::read(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    let n = key.len();
    key.try_into()
        .map_err(|_| format!("{key_file}: an AES-128 key is 16 bytes, not {n}"))
}

/// Read standard input, encrypt or decrypt it with AES one 16-byte block
/// at a time (ECB), write standard output.
fn aes(how: &str, key_file: &str) -> Result<(), String> {
    let aes = veil::aes::Aes128::new(&read_aes_key(key_file)?);
    let mut input = Vec::new();
    io::stdin()
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    let output = match how {
        "encrypt" => aes.ecb_encrypt(&input),
        _ => aes.ecb_decrypt(&input),
    };
    let output = output.map_err(|e| e.to_string())?;
    io::stdout().write_all(&output).map_err(|e| e.to_string())
}

/// Encrypt one block from standard input and print the state after every
/// step, in the layout of FIPS 197 (2001) Appendix C.
fn aes_trace(key_file: &str) -> Result<(), String> {
    use veil::aes::*;
    let aes = Aes128::new(&read_aes_key(key_file)?);
    let k = aes.round_keys();
    let mut s = [0u8; 16];
    io::stdin()
        .read_exact(&mut s)
        .map_err(|_| "need one 16-byte block on standard input")?;
    let show = |round: usize, step: &str, bytes: &[u8; 16]| {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        println!("round[{round:2}].{step:<9} {hex}");
    };
    show(0, "input", &s);
    show(0, "k_sch", &k[0]);
    add_round_key(&mut s, &k[0]);
    for (round, round_key) in k.iter().enumerate().skip(1) {
        show(round, "start", &s);
        sub_bytes(&mut s);
        show(round, "s_box", &s);
        shift_rows(&mut s);
        show(round, "s_row", &s);
        if round < 10 {
            mix_columns(&mut s);
            show(round, "m_col", &s);
        }
        show(round, "k_sch", round_key);
        add_round_key(&mut s, round_key);
    }
    show(10, "output", &s);
    Ok(())
}

/// Print the S-box veil computed, as FIPS 197 prints it: the row is the
/// byte's first hex digit, the column its second.
fn aes_sbox() {
    println!(
        "    {}",
        (0..16).map(|y| format!("  {y:x}")).collect::<String>()
    );
    for x in 0..16 {
        let row: String = (0..16)
            .map(|y| format!(" {:02x}", veil::aes::SBOX[16 * x + y]))
            .collect();
        println!(" {x:x} {row}");
    }
}

/// `N` bytes written as 2N hex digits on the command line.
fn hex_arg<const N: usize>(name: &str, s: &str) -> Result<[u8; N], String> {
    let bad = || format!("{name} must be {} hex digits, not {s:?}", 2 * N);
    if s.len() != 2 * N || !s.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// Read standard input, XOR it with the CTR keystream for this key and
/// nonce, write standard output. Encrypts and decrypts alike.
fn ctr(key_file: &str, nonce: &str, first: &str) -> Result<(), String> {
    let key = read_aes_key(key_file)?;
    // the starting counter block: the nonce, then the first block number
    let mut iv = [0u8; 16];
    iv[..12].copy_from_slice(&hex_arg::<12>("NONCE", nonce)?);
    iv[12..].copy_from_slice(&hex_arg::<4>("FIRST", first)?);
    let mut input = Vec::new();
    io::stdin()
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    let output =
        veil::ctr::apply(&key, &iv, &input).map_err(|e| e.to_string())?;
    io::stdout().write_all(&output).map_err(|e| e.to_string())
}

/// All of standard input.
fn stdin() -> Result<Vec<u8>, String> {
    let mut input = Vec::new();
    io::stdin()
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    Ok(input)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Print the HMAC of standard input under the key file, in hex.
fn hmac(hash: &str, key_file: &str) -> Result<(), String> {
    let key =
        std::fs::read(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    let m = stdin()?;
    match hash {
        "sha256" => println!("{}", hex(&hmac_sha256(&key, &m))),
        "sha384" => println!("{}", hex(&hmac_sha384(&key, &m))),
        _ => return Err(format!("no hash called {hash}")),
    }
    Ok(())
}

/// Copy standard input to standard output with its 32-byte
/// HMAC-SHA-256 tag after it.
fn tag(key_file: &str) -> Result<(), String> {
    let key =
        std::fs::read(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    let m = stdin()?;
    let mut out = io::stdout();
    out.write_all(&m).map_err(|e| e.to_string())?;
    out.write_all(&hmac_sha256(&key, &m))
        .map_err(|e| e.to_string())
}

/// The other end of `tag`: split off the last 32 bytes, compute the tag
/// again, and pass the message on only if the two are equal.
fn check(key_file: &str) -> Result<(), String> {
    let key =
        std::fs::read(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    let input = stdin()?;
    if input.len() < 32 {
        return Err(format!("{} bytes: too short to hold a tag", input.len()));
    }
    let (m, tag) = input.split_at(input.len() - 32);
    // A plain comparison: it stops at the first byte that differs.
    if hmac_sha256(&key, m) != tag {
        return Err("tag does not match: the message was changed".into());
    }
    io::stdout().write_all(m).map_err(|e| e.to_string())
}

/// Any number of bytes written as hex digits on the command line.
fn hex_bytes(name: &str, s: &str) -> Result<Vec<u8>, String> {
    let bad = || format!("{name} must be hex digits, not {s:?}");
    if s.len() % 2 == 1 || !s.is_ascii() {
        return Err(bad());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| bad()))
        .collect()
}

/// `veil gcm seal`: standard input to ciphertext and tag. `veil gcm open`:
/// the reverse, and nothing at all on standard output if the tag is wrong.
fn gcm(
    how: &str,
    key_file: &str,
    nonce: &str,
    aad: &str,
) -> Result<(), String> {
    let key = read_aes_key(key_file)?;
    let nonce = hex_arg::<12>("NONCE", nonce)?;
    let aad = hex_bytes("AAD", aad)?;
    let input = stdin()?;
    let output = match how {
        "seal" => veil::gcm::seal(&key, &nonce, &aad, &input),
        _ => veil::gcm::open(&key, &nonce, &aad, &input),
    };
    let output = output.map_err(|e| e.to_string())?;
    io::stdout().write_all(&output).map_err(|e| e.to_string())
}

/// Message number `n` as a 12-byte nonce, as in chapter 3: 00 .. 00 01.
fn nonce_for(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_be_bytes());
    nonce
}

/// `veil gcm send`: seal standard input as message number N, in a small
/// envelope: the 12-byte nonce, the header's length (1 byte) and the
/// header, all readable, then the ciphertext and the tag. The header is
/// the associated data: sealed, not hidden.
fn gcm_send(key_file: &str, n: &str, header: &str) -> Result<(), String> {
    let key = read_aes_key(key_file)?;
    let n: u64 = n.parse().map_err(|_| format!("not a number: {n}"))?;
    let len = u8::try_from(header.len()).map_err(|_| "header too long")?;
    let nonce = nonce_for(n);
    let sealed = veil::gcm::seal(&key, &nonce, header.as_bytes(), &stdin()?)
        .map_err(|e| e.to_string())?;
    let envelope = [&nonce[..], &[len], header.as_bytes(), &sealed].concat();
    io::stdout().write_all(&envelope).map_err(|e| e.to_string())
}

/// `veil gcm receive`: open an envelope from `gcm send`. The counter file
/// holds the last message number accepted; a number that is not larger is
/// a replay or arrived out of order, and is refused like a wrong tag.
fn gcm_receive(key_file: &str, counter_file: &str) -> Result<(), String> {
    let key = read_aes_key(key_file)?;
    let env = stdin()?;
    let short = || "envelope too short".to_string();
    let nonce: [u8; 12] = env.get(..12).ok_or_else(short)?.try_into().unwrap();
    let len = *env.get(12).ok_or_else(short)? as usize;
    let header = env.get(13..13 + len).ok_or_else(short)?;
    let sealed = &env[13 + len..];
    let n = u64::from_be_bytes(nonce[4..].try_into().unwrap());
    let text = String::from_utf8_lossy(header);
    eprintln!("veil: message {n}, header {text:?}");
    let last: u64 = std::fs::read_to_string(counter_file)
        .map(|s| s.trim().parse().unwrap_or(0))
        .unwrap_or(0);
    if nonce[..4] != [0; 4] || n <= last {
        return Err(format!("message {n}: not after {last}: refused"));
    }
    let plain = veil::gcm::open(&key, &nonce, header, sealed)
        .map_err(|e| format!("message {n}: {e}"))?;
    std::fs::write(counter_file, format!("{n}\n"))
        .map_err(|e| format!("{counter_file}: {e}"))?;
    io::stdout().write_all(&plain).map_err(|e| e.to_string())
}
