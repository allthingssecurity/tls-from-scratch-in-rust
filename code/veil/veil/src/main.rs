//! The `veil` command: runs the library from the terminal.

use std::io::{self, Read, Write};
use std::process::exit;

const USAGE: &str = "usage: veil keygen N FILE | encrypt KEYFILE \
                     | decrypt KEYFILE | aes encrypt|decrypt|trace KEYFILE \
                     | aes sbox | --version";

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
