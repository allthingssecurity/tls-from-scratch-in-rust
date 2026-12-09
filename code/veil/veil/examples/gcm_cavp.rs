//! Run NIST's GCM test files (CAVP gcmtestvectors.zip) through veil::gcm:
//! every AES-128 case with a 12-byte nonce and a 16-byte tag.
//!   cargo run --release --example gcm_cavp -- gcmEncryptExtIV128.rsp
//!   cargo run --release --example gcm_cavp -- gcmDecrypt128.rsp
//! An encrypt file must give the same ciphertext and tag; a decrypt file
//! must give the plaintext, or a refusal where NIST wrote FAIL.

use std::collections::HashMap;
use std::process::exit;
use veil::gcm::{GcmError, open, seal};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: gcm_cavp FILE.rsp");
    let text = std::fs::read_to_string(&path).expect("read the .rsp file");
    let (mut ivlen, mut taglen) = (0, 0);
    let mut case: HashMap<&str, &str> = HashMap::new();
    let (mut passed, mut refused, mut wrong) = (0, 0, 0);
    for line in text.lines().chain([""]) {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("[IVlen = ") {
            ivlen = v.trim_end_matches(']').parse().unwrap();
        } else if let Some(v) = line.strip_prefix("[Taglen = ") {
            taglen = v.trim_end_matches(']').parse().unwrap();
        } else if let Some((k, v)) = line.split_once('=') {
            case.insert(k.trim(), v.trim()); // "PT =" is an empty value
        } else if line == "FAIL" {
            case.insert("FAIL", "");
        } else if line.is_empty() && case.contains_key("Tag") {
            if ivlen == 96 && taglen == 128 {
                match run(&case) {
                    Ok(true) => passed += 1,
                    Ok(false) => refused += 1,
                    Err(()) => {
                        wrong += 1;
                        eprintln!("differs: Count = {}", case["Count"]);
                    }
                }
            }
            case.clear();
        }
    }
    println!(
        "{}: {} cases (12-byte nonce, 16-byte tag): {passed} sealed or \
         opened as NIST says, {refused} refused as NIST says, {wrong} differ",
        path.rsplit('/').next().unwrap(),
        passed + refused + wrong
    );
    if wrong > 0 || passed == 0 {
        exit(1);
    }
}

/// One case: Ok(true) if veil matched, Ok(false) if it refused a case NIST
/// marked FAIL, Err if it disagreed with NIST.
fn run(c: &HashMap<&str, &str>) -> Result<bool, ()> {
    let key: [u8; 16] = hex(c["Key"]).try_into().map_err(|_| ())?;
    let nonce: [u8; 12] = hex(c["IV"]).try_into().map_err(|_| ())?;
    let (aad, ct, tag) = (hex(c["AAD"]), hex(c["CT"]), hex(c["Tag"]));
    let sealed = [ct, tag].concat();
    match (c.get("PT"), c.contains_key("FAIL")) {
        (_, true) => match open(&key, &nonce, &aad, &sealed) {
            Err(GcmError::BadTag) => Ok(false),
            _ => Err(()),
        },
        (Some(pt), false) => {
            let pt = hex(pt);
            let ok = seal(&key, &nonce, &aad, &pt) == Ok(sealed.clone())
                && open(&key, &nonce, &aad, &sealed) == Ok(pt);
            if ok { Ok(true) } else { Err(()) }
        }
        (None, false) => Err(()),
    }
}
