//! Open an RSA signature with the public key alone, s^e mod n, and print
//! the 256 bytes that come out, 32 to a line: the layout the signer made.
//!   cargo run --example rsa_open RSA_KEYTEXT SIG
//! RSA_KEYTEXT is `openssl pkey -pubin -text -noout` of the key.

use veil::bignum::Big;

/// A number from openssl's text: the hex bytes after a "Name:" line.
fn number(text: &str, name: &str) -> Big {
    let hex: String = text
        .lines()
        .skip_while(|l| !l.starts_with(name))
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .flat_map(|l| l.trim().split(':'))
        .collect();
    Big::from_hex(&hex).expect("hex digits")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [key, sig] = &args[..] else {
        eprintln!("usage: rsa_open RSA_KEYTEXT SIG");
        std::process::exit(2);
    };
    let text = std::fs::read_to_string(key).unwrap();
    let key = veil::rsa::PublicKey {
        n: number(&text, "Modulus:"),
        e: Big::from_u64(65537),
    };
    let opened = key.open(&std::fs::read(sig).unwrap()).unwrap();
    for line in opened.chunks(32) {
        let hex: String = line.iter().map(|b| format!("{b:02x}")).collect();
        println!("  {hex}");
    }
}
