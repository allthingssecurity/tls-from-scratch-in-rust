//! The `veil` command: runs the library from the terminal.

use std::io::{self, Read, Write};
use std::process::exit;

const USAGE: &str = "usage: veil keygen N FILE | encrypt KEYFILE \
                     | decrypt KEYFILE | --version";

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
