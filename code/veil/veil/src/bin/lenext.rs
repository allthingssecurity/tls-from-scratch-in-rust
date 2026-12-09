//! Mallory's length extension: from a tag made as SHA-256(secret || message),
//! the secret's length and the message, make a tag for a longer message
//! without knowing the secret.
//!
//!   lenext TAG_HEX SECRET_LEN MESSAGE EXTRA
//!
//! Writes the longer message to forged.bin and prints its tag.

use std::{env, fs, process};
use veil::sha256::{Sha256, padding};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let [tag, secret_len, message, extra] = &args[..] else {
        eprintln!("usage: lenext TAG_HEX SECRET_LEN MESSAGE EXTRA");
        process::exit(2);
    };
    let (Some(tag), Ok(secret_len)) = (unhex(tag), secret_len.parse::<u64>())
    else {
        eprintln!("lenext: TAG_HEX is 64 hex digits, SECRET_LEN a number");
        process::exit(2);
    };
    let known = secret_len + message.len() as u64;
    println!(
        "Mallory knows: tag {}... over {secret_len} + {} = {known} bytes",
        &hex(&tag)[..16],
        message.len()
    );

    // The padding SHA-256 added after secret || message: Mallory can compute
    // it, because it depends only on the length.
    let glue = padding(known);
    println!(
        "glue: SHA-256's padding for {known} bytes, {} bytes:",
        glue.len()
    );
    for row in glue.chunks(16) {
        let row: Vec<String> = row.iter().map(|b| format!("{b:02x}")).collect();
        println!("  {}", row.join(" "));
    }

    // The tag is the state after the last block. Set the machine to it
    // and keep feeding: the result is the fingerprint of
    // secret || message || glue || extra.
    let mut mallory = Sha256::resume(&tag, known + glue.len() as u64);
    mallory.update(extra.as_bytes());
    let forged_tag = mallory.finish();

    let forged = [message.as_bytes(), &glue, extra.as_bytes()].concat();
    if let Err(e) = fs::write("forged.bin", &forged) {
        eprintln!("lenext: forged.bin: {e}");
        process::exit(1);
    }
    println!("forged message ({} bytes, in forged.bin):", forged.len());
    println!("  {message} | glue | {extra}");
    println!("forged tag: {}", hex(&forged_tag));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
