//! PEM (RFC 7468): DER bytes as text, so they survive email and copy and
//! paste. The bytes are written in Base64 (RFC 4648 section 4), 64
//! characters a line, between `-----BEGIN LABEL-----` and
//! `-----END LABEL-----`.

const ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64: every 3 bytes (24 bits) become 4 characters of 6 bits each,
/// each character one of 64. `=` pads the last group to 4 characters.
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The reverse. Whitespace is skipped (RFC 7468 2); any other character
/// outside the alphabet is an error.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut have = 0;
    let mut pad = 0;
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let six = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                0
            }
            _ => return Err(format!("not Base64: {:?}", c as char)),
        };
        if pad > 0 && c != b'=' {
            return Err("Base64 continues after '='".to_string());
        }
        acc = acc << 6 | six as u32;
        have += 1;
        if have == 4 {
            out.extend_from_slice(&acc.to_be_bytes()[1..4 - pad]);
            acc = 0;
            have = 0;
        }
    }
    if have != 0 || pad > 2 {
        return Err("Base64 length is not a multiple of 4".to_string());
    }
    Ok(out)
}

/// Every PEM block in a text, in order: (label, DER bytes). Lines outside
/// the blocks are skipped, so `openssl s_client -showcerts` output reads
/// as it is.
pub fn parse(text: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut blocks = Vec::new();
    let mut current: Option<(String, String)> = None;
    for (number, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            current = Some((label.to_string(), String::new()));
        } else if let Some(label) = line
            .strip_prefix("-----END ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            let Some((begin, body)) = current.take() else {
                return Err(format!("line {}: END without BEGIN", number + 1));
            };
            if begin != label {
                return Err(format!(
                    "line {}: BEGIN {begin}, END {label}",
                    number + 1
                ));
            }
            let der = base64_decode(&body)
                .map_err(|e| format!("line {}: {e}", number + 1))?;
            blocks.push((begin, der));
        } else if let Some((_, body)) = current.as_mut() {
            body.push_str(line);
        }
    }
    if let Some((label, _)) = current {
        return Err(format!("BEGIN {label} without END"));
    }
    Ok(blocks)
}

/// One block, 64 characters a line (RFC 7468 2).
pub fn encode(label: &str, der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("Base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_by_hand() {
        // "Man": 4d 61 6e = 010011 010110 000101 101110 = 19 22 5 46 = TWFu
        assert_eq!(base64_encode(b"Man"), "TWFu");
        // RFC 4648 section 10's test values
        let tests = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, coded) in tests {
            assert_eq!(base64_encode(plain.as_bytes()), coded);
            assert_eq!(base64_decode(coded).unwrap(), plain.as_bytes());
        }
        assert!(base64_decode("Zm9v!").is_err());
        assert!(base64_decode("Zm9").is_err());
        assert!(base64_decode("Zg==Zg==").is_err());
    }

    #[test]
    fn blocks() {
        let text = "depth=0\n".to_string()
            + &encode("CERTIFICATE", b"foobar")
            + "junk\n"
            + &encode("EC PRIVATE KEY", &[0x30, 0x00]);
        let blocks = parse(&text).unwrap();
        assert_eq!(blocks[0], ("CERTIFICATE".to_string(), b"foobar".to_vec()));
        assert_eq!(blocks[1].0, "EC PRIVATE KEY");
        assert!(parse("-----BEGIN X-----\nZm9v\n").is_err());
    }
}
