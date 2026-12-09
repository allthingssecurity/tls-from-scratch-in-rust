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
                     | gcm receive KEYFILE COUNTERFILE | calc \
                     | dh public KEYFILE | dh secret KEYFILE THEIRS \
                     | dh listen|connect PORT KEYFILE \
                     | curve points|add|mul|walk ... \
                     | x25519 public KEYFILE \
                     | x25519 secret KEYFILE THEIRS \
                     | x25519 listen|connect PORT KEYFILE \
                       [--sign|--check KEYTEXT] \
                     | rsa verify pkcs1|pss sha256|sha384 KEYTEXT SIGFILE \
                     | ecdsa sign sha256|sha384 KEYTEXT \
                     | ecdsa verify sha256|sha384 KEYTEXT SIGFILE \
                     | der FILE [LINES] | cert show FILE [N] \
                     | verify-chain HOST CHAINFILE ROOTSFILE [--at TIME] \
                     | ca key KEYFILE [HEX] | key show KEYFILE \
                     | ca root KEYFILE CERTFILE NAME [--at TIME] \
                     | ca issue CAKEY CACERT KEYFILE CERTFILE NAME... \
                     | [--at TIME] \
                     | hkdf extract SALT IKM | hkdf expand PRK INFO LEN \
                     | connect HOST:PORT ROOTSFILE [--at TIME] \
                     | get URL ROOTSFILE \
                     | serve --cert FILE --key FILE [--port N] [--count N] \
                     | proxy PORT HOST ROOTSFILE [--count N] | --version";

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
        ["calc"] => calc(),
        ["dh", "public", key] => dh_public(key),
        ["dh", "secret", key, theirs] => dh_secret(key, theirs),
        ["dh", role @ ("listen" | "connect"), port, key] => {
            dh_talk(role, port, key)
        }
        ["curve", rest @ ..] => curve(rest),
        ["x25519", "public", key] => x25519_public(key),
        ["x25519", "secret", key, theirs] => x25519_secret(key, theirs),
        ["x25519", role @ ("listen" | "connect"), port, key] => {
            x25519_talk(role, port, key, &Proof::Nothing)
        }
        [
            "x25519",
            role @ ("listen" | "connect"),
            port,
            key,
            flag,
            text,
        ] => x25519_signed(role, port, key, flag, text),
        ["rsa", "verify", pad, hash, key, sig] => {
            rsa_verify(pad, hash, key, sig)
        }
        ["ecdsa", "sign", hash, key] => ecdsa_sign(hash, key),
        ["ecdsa", "verify", hash, key, sig] => ecdsa_verify(hash, key, sig),
        ["der", file] => der_dump(file, "1000"),
        ["der", file, lines] => der_dump(file, lines),
        ["cert", "show", file] => cert_show(file, "0"),
        ["cert", "show", file, n] => cert_show(file, n),
        ["verify-chain", host, chain, roots] => {
            verify_chain(host, chain, roots, None)
        }
        ["verify-chain", host, chain, roots, "--at", at] => {
            verify_chain(host, chain, roots, Some(at))
        }
        ["ca", "key", file] => ca_key(file, None),
        ["ca", "key", file, hex] => ca_key(file, Some(hex)),
        ["key", "show", file] => key_show(file),
        ["ca", "root", key, cert, name] => ca_root(key, cert, name, None),
        ["ca", "root", key, cert, name, "--at", at] => {
            ca_root(key, cert, name, Some(at))
        }
        ["ca", "issue", ca_key, ca_cert, key, cert, rest @ ..] => {
            ca_issue(ca_key, ca_cert, key, cert, rest)
        }
        ["hkdf", "extract", salt, ikm] => hkdf_extract(salt, ikm),
        ["hkdf", "expand", prk, info, len] => hkdf_expand(prk, info, len),
        ["connect", addr, roots] => connect(addr, roots, None),
        ["connect", addr, roots, "--at", at] => connect(addr, roots, Some(at)),
        ["get", url, roots] => get(url, roots),
        ["serve", rest @ ..] => serve(rest),
        ["proxy", port, host, roots] => proxy(port, host, roots, None),
        ["proxy", port, host, roots, "--count", n] => {
            proxy(port, host, roots, Some(n))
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

/// Read lines such as `mul 12 13` or `powmod 5 13 23` from standard input
/// and print each answer in decimal: a big-number calculator, which the
/// chapter's referee script checks against Python.
fn calc() -> Result<(), String> {
    use veil::bignum::Big;
    let mut out = io::stdout().lock();
    for line in io::stdin().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some((op, args)) = words.split_first() else {
            continue;
        };
        let n = args
            .iter()
            .map(|s| Big::parse(s))
            .collect::<Result<Vec<Big>, _>>()
            .map_err(|e| e.to_string())?;
        let answer = match (*op, n.as_slice()) {
            ("add", [a, b]) => Some(a.add(b).to_dec()),
            ("sub", [a, b]) => a.sub(b).map(|d| d.to_dec()),
            ("mul", [a, b]) => Some(a.mul(b).to_dec()),
            ("divrem", [a, b]) => a
                .divrem(b)
                .map(|(q, r)| format!("{} {}", q.to_dec(), r.to_dec())),
            ("powmod", [a, e, m]) => a.modpow(e, m).map(|x| x.to_dec()),
            _ => return Err(format!("cannot calculate {line:?}")),
        };
        let answer = answer.unwrap_or_else(|| "none".to_string());
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// A private key: the bytes of a key file, read as one big number.
fn read_private(key_file: &str) -> Result<veil::bignum::Big, String> {
    let bytes =
        std::fs::read(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    Ok(veil::bignum::Big::from_be_bytes(&bytes))
}

/// A number below the 2048-bit clock's p as exactly 256 bytes.
fn bytes256(n: &veil::bignum::Big) -> Vec<u8> {
    n.to_be_bytes(veil::dh::LEN).expect("below p, so 256 bytes")
}

/// Print the ffdhe2048 public key of a private key file: 2^a mod p.
fn dh_public(key_file: &str) -> Result<(), String> {
    let group = veil::dh::Group::ffdhe2048();
    let public = group.public_key(&read_private(key_file)?);
    println!("{}", hex(&bytes256(&public)));
    Ok(())
}

/// Print the ffdhe2048 shared secret of a private key file and the other
/// side's public key (hex digits).
fn dh_secret(key_file: &str, theirs: &str) -> Result<(), String> {
    let group = veil::dh::Group::ffdhe2048();
    let theirs =
        veil::bignum::Big::from_hex(theirs).map_err(|e| e.to_string())?;
    let secret = group
        .shared_secret(&read_private(key_file)?, &theirs)
        .map_err(|e| e.to_string())?;
    println!("{}", hex(&bytes256(&secret)));
    Ok(())
}

/// `veil dh listen PORT KEYFILE` (Bob) and `veil dh connect PORT KEYFILE`
/// (Alice): agree on a key on the 2048-bit clock, then talk (chapter 6).
fn dh_talk(role: &str, port: &str, key_file: &str) -> Result<(), String> {
    let private = read_private(key_file)?;
    let group = veil::dh::Group::ffdhe2048();
    let mine = bytes256(&group.public_key(&private));
    talk(role, port, &mine, &Proof::Nothing, &|theirs: &[u8]| {
        let theirs = veil::bignum::Big::from_be_bytes(theirs);
        let secret = group.shared_secret(&private, &theirs);
        secret.map(|s| bytes256(&s)).map_err(|e| e.to_string())
    })
}

/// `veil x25519 listen PORT KEYFILE` (Bob) and `veil x25519 connect PORT
/// KEYFILE` (Alice): the same conversation with X25519 in place of the
/// 2048-bit clock. Public keys are 32 bytes instead of 256.
fn x25519_talk(
    role: &str,
    port: &str,
    key_file: &str,
    proof: &Proof,
) -> Result<(), String> {
    let private = read_x25519_key(key_file)?;
    let mine = veil::x25519::public_key(&private);
    talk(role, port, &mine, proof, &|theirs: &[u8]| {
        let theirs: [u8; 32] = theirs.try_into().expect("32 bytes");
        let secret = veil::x25519::shared_secret(&private, &theirs);
        secret.map(Vec::from).map_err(|e| e.to_string())
    })
}

/// `veil x25519 listen PORT KEYFILE --sign KEYTEXT` (Bob, with his private
/// signing key) and `veil x25519 connect PORT KEYFILE --check KEYTEXT`
/// (Alice, with Bob's public signing key): chapter 7's conversation, with
/// Bob's public key signed.
fn x25519_signed(
    role: &str,
    port: &str,
    key: &str,
    flag: &str,
    text: &str,
) -> Result<(), String> {
    let (curve, q, d) = read_curve_key(text)?;
    let proof = match (role, flag) {
        ("listen", "--sign") => {
            let d = d.ok_or(format!("{text}: no private key (priv)"))?;
            Proof::Sign(curve, d)
        }
        ("connect", "--check") => Proof::Check(curve, q),
        _ => return Err("Bob signs (listen --sign), Alice checks".into()),
    };
    x25519_talk(role, port, key, &proof)
}

/// Chapter 8: what a side does about signatures after the swap. Bob signs
/// with his private signing key; Alice checks with his public one, which
/// she got from him before this conversation.
enum Proof {
    Nothing,
    Sign(veil::curve::Curve, veil::bignum::Big),
    Check(veil::curve::Curve, veil::curve::Point),
}

/// Bob signs Alice's public key and his own, in that order, and sends r
/// and s (32 bytes each on P-256). Alice checks the same 64 bytes of
/// public keys, as she sent and received them, before she uses the secret.
fn prove(
    proof: &Proof,
    conn: &mut std::net::TcpStream,
    mine: &[u8],
    theirs: &[u8],
) -> Result<(), String> {
    use veil::bignum::Big;
    use veil::ecdsa::{Signature, sign, verify_message};
    use veil::hashalg::HashAlg::Sha256;
    match proof {
        Proof::Nothing => Ok(()),
        Proof::Sign(c, d) => {
            let sig = sign(c, Sha256, d, &[theirs, mine].concat());
            let len = c.size;
            let r = sig.r.to_be_bytes(len).expect("r is below n");
            let s = sig.s.to_be_bytes(len).expect("s is below n");
            conn.write_all(&[&r[..], &s[..]].concat())
                .map_err(|e| e.to_string())?;
            println!("bob: {:<18} r = {}...", "signed both keys", hex(&r[..8]));
            Ok(())
        }
        Proof::Check(c, q) => {
            let mut rs = vec![0u8; 2 * c.size];
            conn.read_exact(&mut rs).map_err(|e| e.to_string())?;
            let (r, s) = rs.split_at(c.size);
            let (r, s) = (Big::from_be_bytes(r), Big::from_be_bytes(s));
            let both = [mine, theirs].concat();
            verify_message(c, Sha256, q, &both, &Signature { r, s })
                .map_err(|e| format!("Bob's signature: {e}: refused"))?;
            println!("alice: {:<18} good", "Bob's signature");
            Ok(())
        }
    }
}

/// A key exchange's last step: the other side's public key in, the shared
/// secret out.
type Shared<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>, String>;

/// The conversation of chapter 6, for any key exchange: swap public keys
/// (each as many bytes as `mine`), compute the shared secret, then each
/// side sends one message, read from standard input, sealed with AES-GCM
/// under the key made from it.
fn talk(
    role: &str,
    port: &str,
    mine: &[u8],
    proof: &Proof,
    shared: Shared,
) -> Result<(), String> {
    use std::net::{Shutdown, TcpListener, TcpStream};
    let port: u16 = port.parse().map_err(|_| format!("not a port: {port}"))?;
    let (me, them) = match role {
        "listen" => ("bob", "Alice"),
        _ => ("alice", "Bob"),
    };
    let message = stdin()?;
    let mut conn = match role {
        "listen" => TcpListener::bind(("127.0.0.1", port))
            .and_then(|l| l.accept())
            .map(|(conn, _)| conn),
        _ => TcpStream::connect(("127.0.0.1", port)),
    }
    .map_err(|e| format!("port {port}: {e}"))?;
    let io = |e: io::Error| e.to_string();

    // Swap public keys: Alice speaks first, Bob answers.
    let mut theirs = vec![0u8; mine.len()];
    if me == "alice" {
        conn.write_all(mine).map_err(io)?;
    }
    conn.read_exact(&mut theirs).map_err(io)?;
    if me == "bob" {
        conn.write_all(mine).map_err(io)?;
    }
    prove(proof, &mut conn, mine, &theirs)?;
    let secret = shared(&theirs)?;
    let show = |label: &str, bytes: &[u8]| {
        println!("{me}: {label:<18} {}...", hex(&bytes[..8]));
    };
    show("my public key", mine);
    show(&format!("{them}'s public key"), &theirs);
    show("shared secret", &secret);

    // The AES key: the first 16 bytes of the secret's SHA-256.
    let digest = sha256(&secret);
    let key: [u8; 16] = digest[..16].try_into().expect("32 bytes");
    // One key, two senders: Alice seals with nonce 1, Bob with nonce 2.
    let (send, receive) = if me == "alice" { (1, 2) } else { (2, 1) };
    let sealed = veil::gcm::seal(&key, &nonce_for(send), b"", &message)
        .map_err(|e| e.to_string())?;
    if me == "alice" {
        conn.write_all(&sealed).map_err(io)?;
        conn.shutdown(Shutdown::Write).map_err(io)?; // "I am done"
    }
    let mut got = Vec::new();
    conn.read_to_end(&mut got).map_err(io)?;
    let opened = veil::gcm::open(&key, &nonce_for(receive), b"", &got)
        .map_err(|e| e.to_string())?;
    if me == "bob" {
        conn.write_all(&sealed).map_err(io)?;
    }
    println!("{me}: {:<18} {}", "AES key", hex(&key));
    println!(
        "{me}: sent {} sealed bytes, got {}",
        sealed.len(),
        got.len()
    );
    println!("{me}: {them} says: {:?}", String::from_utf8_lossy(&opened));
    Ok(())
}

/// The tiny curve of chapter 7, y^2 = x^3 + 2x + 2 on the 17-hour clock.
fn curve(args: &[&str]) -> Result<(), String> {
    use veil::tinycurve::{Curve, Point};
    let c = Curve::SEVENTEEN;
    let point = |s: &str| -> Result<Point, String> {
        let bad = || format!("not a point of the curve: {s}");
        let (x, y) = s.split_once(',').ok_or_else(bad)?;
        let (x, y) =
            (x.parse().map_err(|_| bad())?, y.parse().map_err(|_| bad())?);
        if x >= c.p || y >= c.p || !c.contains(x, y) {
            return Err(bad());
        }
        Ok(Point::At(x, y))
    };
    match args {
        ["points"] => {
            let pts = c.points();
            println!("{} points: zero and {} more", pts.len(), pts.len() - 1);
            for row in pts[1..].chunks(9) {
                let row: Vec<String> =
                    row.iter().map(|p| p.to_string()).collect();
                println!("  {}", row.join(" "));
            }
        }
        ["add", one, two] => {
            let (one, two) = (point(one)?, point(two)?);
            println!("{one} + {two} = {}", c.add(one, two));
        }
        ["mul", k, pt] => {
            let k: u64 = k.parse().map_err(|_| format!("not a number: {k}"))?;
            let pt = point(pt)?;
            println!("{k} * {pt} = {}", c.mul(k, pt));
        }
        ["walk", pt] => {
            let pt = point(pt)?;
            println!("P = {pt}");
            for (i, q) in c.walk(pt).iter().enumerate() {
                println!("{:2}P = {q}", i + 1);
            }
        }
        _ => {
            return Err(
                "curve points | add X,Y X,Y | mul K X,Y | walk X,Y".into()
            );
        }
    }
    Ok(())
}

/// An X25519 key: a file of exactly 32 bytes.
fn read_x25519_key(key_file: &str) -> Result<[u8; 32], String> {
    let key =
        std::fs::read(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    let n = key.len();
    key.try_into()
        .map_err(|_| format!("{key_file}: an X25519 key is 32 bytes, not {n}"))
}

/// Print the X25519 public key of a private key file, in hex.
fn x25519_public(key_file: &str) -> Result<(), String> {
    let key = read_x25519_key(key_file)?;
    println!("{}", hex(&veil::x25519::public_key(&key)));
    Ok(())
}

/// Print the shared secret of a private key file and the other side's
/// public key (64 hex digits).
fn x25519_secret(key_file: &str, theirs: &str) -> Result<(), String> {
    let key = read_x25519_key(key_file)?;
    let theirs = hex_arg::<32>("THEIR_PUBLIC", theirs)?;
    let secret = veil::x25519::shared_secret(&key, &theirs)
        .map_err(|e| e.to_string())?;
    println!("{}", hex(&secret));
    Ok(())
}

/// The numbers of a key, from the text `openssl pkey -text -noout` prints:
/// "Modulus:" and "Exponent:" for RSA; "priv:", "pub:" and "NIST CURVE:"
/// for a curve. Each long number is hex bytes split by colons over lines.
#[derive(Default)]
struct KeyText {
    numbers: std::collections::HashMap<String, Vec<u8>>,
    exponent: Option<u64>,
    curve: Option<String>,
}

fn read_key_text(file: &str) -> Result<KeyText, String> {
    let text =
        std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let mut key = KeyText::default();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Exponent: ") {
            let digits = rest.split_whitespace().next().unwrap_or("");
            key.exponent = digits.parse().ok();
        } else if let Some(rest) = line.strip_prefix("NIST CURVE: ") {
            key.curve = Some(rest.trim().to_string());
        } else if line.starts_with(' ')
            && let Some(name) = &current
        {
            let bytes = line.trim().trim_end_matches(':').split(':');
            let entry = key.numbers.entry(name.clone()).or_default();
            for b in bytes {
                let b = u8::from_str_radix(b, 16)
                    .map_err(|_| format!("{file}: not a hex byte: {b:?}"))?;
                entry.push(b);
            }
        } else if let Some(name) = line.strip_suffix(':') {
            current = Some(name.to_string()); // "Modulus", "priv", "pub"
        } else {
            current = None;
        }
    }
    Ok(key)
}

fn hash_arg(name: &str) -> Result<veil::hashalg::HashAlg, String> {
    veil::hashalg::HashAlg::from_name(name)
        .ok_or_else(|| format!("no hash called {name}: sha256 or sha384"))
}

/// `veil rsa verify`: check an RSA signature over standard input with the
/// public key in a key text file.
fn rsa_verify(
    pad: &str,
    hash: &str,
    key_file: &str,
    sig_file: &str,
) -> Result<(), String> {
    use veil::bignum::Big;
    let hash = hash_arg(hash)?;
    let text = read_key_text(key_file)?;
    let n = text.numbers.get("Modulus");
    let (Some(n), Some(e)) = (n, text.exponent) else {
        return Err(format!("{key_file}: no RSA Modulus and Exponent"));
    };
    let key = veil::rsa::PublicKey {
        n: Big::from_be_bytes(n),
        e: Big::from_u64(e),
    };
    let sig =
        std::fs::read(sig_file).map_err(|e| format!("{sig_file}: {e}"))?;
    let message = stdin()?;
    let checked = match pad {
        "pkcs1" => key
            .verify_pkcs1(hash, &message, &sig)
            .map(|_| String::new()),
        "pss" => key
            .verify_pss(hash, &message, &sig)
            .map(|salt| format!(", salt {salt} bytes")),
        _ => return Err(format!("no padding called {pad}: pkcs1 or pss")),
    };
    let salt = checked.map_err(|e| format!("RSA: {e}: refused"))?;
    let bits = key.n.bits();
    println!("good signature: RSA-{bits} {pad} {}{salt}", hash.name());
    Ok(())
}

/// A curve key from a key text file: the curve, the public point and,
/// when the file has one, the private number.
fn read_curve_key(
    key_file: &str,
) -> Result<
    (
        veil::curve::Curve,
        veil::curve::Point,
        Option<veil::bignum::Big>,
    ),
    String,
> {
    let text = read_key_text(key_file)?;
    let name = text.curve.as_deref().unwrap_or("none");
    let curve = veil::curve::Curve::by_name(name)
        .ok_or_else(|| format!("{key_file}: curve {name}: P-256 or P-384"))?;
    let public = text
        .numbers
        .get("pub")
        .ok_or(format!("{key_file}: no pub"))?;
    let q = curve
        .decode(public)
        .map_err(|e| format!("{key_file}: pub: {e}"))?;
    let d = text
        .numbers
        .get("priv")
        .map(|b| veil::bignum::Big::from_be_bytes(b));
    Ok((curve, q, d))
}

/// `veil ecdsa sign`: sign standard input with the private key in a key
/// text file (RFC 6979's nonce); write the signature in openssl's layout.
fn ecdsa_sign(hash: &str, key_file: &str) -> Result<(), String> {
    let hash = hash_arg(hash)?;
    let (curve, q, d) = read_curve_key(key_file)?;
    let d = d.ok_or(format!("{key_file}: no private key (priv)"))?;
    if curve.mul(&d, &curve.g) != q {
        return Err(format!("{key_file}: priv and pub do not match"));
    }
    let sig = veil::ecdsa::sign(&curve, hash, &d, &stdin()?);
    io::stdout()
        .write_all(&sig.to_der())
        .map_err(|e| e.to_string())
}

/// `veil ecdsa verify`: check a signature in openssl's layout over
/// standard input with the public key in a key text file.
fn ecdsa_verify(
    hash: &str,
    key_file: &str,
    sig_file: &str,
) -> Result<(), String> {
    let hash = hash_arg(hash)?;
    let (curve, q, _) = read_curve_key(key_file)?;
    let bytes =
        std::fs::read(sig_file).map_err(|e| format!("{sig_file}: {e}"))?;
    let sig = veil::ecdsa::Signature::from_der(&bytes)
        .map_err(|e| format!("{sig_file}: {e}"))?;
    let message = stdin()?;
    veil::ecdsa::verify_message(&curve, hash, &q, &message, &sig)
        .map_err(|e| format!("ECDSA: {e}: refused"))?;
    println!("good signature: ECDSA {} {}", curve.name, hash.name());
    Ok(())
}

/// The DER bytes of a file: the first PEM block if the file is text,
/// else the file as it is.
fn read_der(file: &str) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    match std::str::from_utf8(&bytes) {
        Ok(text) if text.contains("-----BEGIN ") => {
            let blocks = veil::pem::parse(text)?;
            Ok(blocks.into_iter().next().map(|b| b.1).unwrap_or_default())
        }
        _ => Ok(bytes),
    }
}

/// `veil der`: every item in a DER file, one a line, nested items
/// indented: offset, tag, length, and the value when it is short.
fn der_dump(file: &str, lines: &str) -> Result<(), String> {
    let max: usize = lines.parse().map_err(|_| "LINES: a number")?;
    let der = read_der(file)?;
    let mut out = Vec::new();
    dump(veil::der::Reader::new(&der), 0, &mut out)?;
    for line in out.iter().take(max) {
        println!("{line}");
    }
    if out.len() > max {
        println!("... ({} more items)", out.len() - max);
    }
    Ok(())
}

fn dump(
    mut r: veil::der::Reader,
    depth: usize,
    out: &mut Vec<String>,
) -> Result<(), String> {
    use veil::der;
    while !r.is_empty() {
        let at = r.offset();
        let item = r.read().map_err(|e| e.to_string())?;
        let name = match item.tag {
            der::BOOLEAN => "BOOLEAN",
            der::INTEGER => "INTEGER",
            der::BIT_STRING => "BIT STRING",
            der::OCTET_STRING => "OCTET STRING",
            der::NULL => "NULL",
            der::OID => "OID",
            der::UTF8_STRING => "UTF8String",
            der::PRINTABLE_STRING => "PrintableString",
            der::IA5_STRING => "IA5String",
            der::UTC_TIME => "UTCTime",
            der::GENERALIZED_TIME => "GeneralizedTime",
            der::SEQUENCE => "SEQUENCE",
            der::SET => "SET",
            t if t & 0xc0 == 0x80 => "",
            _ => "?",
        };
        let name = if name.is_empty() {
            format!("[{}]", item.tag & 0x1f)
        } else {
            name.to_string()
        };
        let v = item.value;
        let shown = match item.tag {
            der::OID => der::oid_to_string(&item).map_err(|e| e.to_string())?,
            der::UTF8_STRING
            | der::PRINTABLE_STRING
            | der::IA5_STRING
            | der::UTC_TIME
            | der::GENERALIZED_TIME => {
                format!("{:?}", String::from_utf8_lossy(v))
            }
            der::BOOLEAN | der::INTEGER if v.len() <= 20 => hex(v),
            _ if item.tag & 0x20 == 0 && v.len() <= 8 => hex(v),
            _ if item.tag & 0x20 == 0 => format!("({} bytes)", v.len()),
            _ => String::new(),
        };
        let pad = "  ".repeat(depth);
        let head = format!("{at:5} {:02x} {:4} {pad}{name}", item.tag, v.len());
        out.push(format!("{head} {shown}").trim_end().to_string());
        if item.tag & 0x20 != 0 {
            dump(item.reader(), depth + 1, out)?;
        }
    }
    Ok(())
}

/// Every certificate in a file (PEM blocks labelled CERTIFICATE, or one
/// DER certificate), and how many could not be read.
fn read_certs(
    file: &str,
) -> Result<(Vec<veil::x509::Certificate>, usize), String> {
    use veil::x509::Certificate;
    let bytes = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let blocks = match std::str::from_utf8(&bytes) {
        Ok(text) if text.contains("-----BEGIN ") => veil::pem::parse(text)
            .map_err(|e| format!("{file}: {e}"))?
            .into_iter()
            .filter(|(label, _)| label == "CERTIFICATE")
            .map(|(_, der)| der)
            .collect(),
        _ => vec![bytes],
    };
    let mut certs = Vec::new();
    let mut bad = 0;
    for der in blocks {
        match Certificate::from_der(&der) {
            Ok(c) => certs.push(c),
            Err(_) => bad += 1,
        }
    }
    Ok((certs, bad))
}

/// keyUsage bits by name (RFC 5280 4.2.1.3).
fn key_usage_names(bits: u16) -> String {
    let names = [
        "digitalSignature",
        "nonRepudiation",
        "keyEncipherment",
        "dataEncipherment",
        "keyAgreement",
        "keyCertSign",
        "cRLSign",
        "encipherOnly",
        "decipherOnly",
    ];
    let set: Vec<&str> = (0..9)
        .filter(|i| bits & (0x8000 >> i) != 0)
        .map(|i| names[i])
        .collect();
    set.join(", ")
}

fn oid_name(oid: &str) -> &str {
    match oid {
        "2.5.29.14" => "subjectKeyIdentifier",
        "2.5.29.15" => "keyUsage",
        "2.5.29.17" => "subjectAltName",
        "2.5.29.19" => "basicConstraints",
        "2.5.29.31" => "crlDistributionPoints",
        "2.5.29.32" => "certificatePolicies",
        "2.5.29.35" => "authorityKeyIdentifier",
        "2.5.29.37" => "extKeyUsage",
        "1.3.6.1.5.5.7.1.1" => "authorityInfoAccess",
        "1.3.6.1.4.1.11129.2.4.2" => "CT timestamps",
        "1.3.6.1.5.5.7.3.1" => "serverAuth",
        "1.3.6.1.5.5.7.3.2" => "clientAuth",
        _ => oid,
    }
}

/// Long hex shortened to its first and last bytes.
fn hex_short(bytes: &[u8]) -> String {
    if bytes.len() <= 12 {
        return hex(bytes);
    }
    let n = bytes.len();
    format!(
        "{}...{} ({n} bytes)",
        hex(&bytes[..6]),
        hex(&bytes[n - 4..])
    )
}

/// `veil cert show`: the fields of the N-th certificate in a file, in
/// the order RFC 5280 4.1 lists them.
fn cert_show(file: &str, n: &str) -> Result<(), String> {
    use veil::x509::{AltName, PublicKey};
    let n: usize = n.parse().map_err(|_| "N: a number")?;
    let (certs, _) = read_certs(file)?;
    let c = certs.get(n).ok_or(format!("{file}: no certificate {n}"))?;
    println!("certificate {n} of {}: {} bytes", certs.len(), c.der.len());
    println!("version      {}", c.version);
    println!("serial       {}", hex_short(&c.serial));
    println!("signature    {}", c.sig_alg.name());
    println!("issuer       {}", c.issuer.text);
    println!("not before   {}", c.not_before);
    println!("not after    {}", c.not_after);
    println!("subject      {}", c.subject.text);
    let key = match &c.key {
        PublicKey::Rsa(k) => format!(
            "{}, n = {}, e = {}",
            c.key.describe(),
            hex_short(&k.n.to_be_bytes(k.size()).unwrap_or_default()),
            k.e.to_dec()
        ),
        PublicKey::Ec(_, point) => {
            format!("{}, {}", c.key.describe(), hex_short(point))
        }
        PublicKey::Other(what) => what.clone(),
    };
    println!("public key   {key}");
    println!("extensions   {}", c.extensions.len());
    for e in &c.extensions {
        let crit = if e.critical { " (critical)" } else { "" };
        let value = match e.oid.as_str() {
            "2.5.29.17" => {
                let names: Vec<String> = c
                    .alt_names
                    .iter()
                    .map(|a| match a {
                        AltName::Dns(d) => format!("DNS:{d}"),
                        AltName::Ip(ip) if ip.len() == 4 => format!(
                            "IP:{}",
                            ip.iter()
                                .map(|b| b.to_string())
                                .collect::<Vec<_>>()
                                .join(".")
                        ),
                        AltName::Ip(ip) => format!("IP:{}", hex(ip)),
                        AltName::Other(t) => format!("[{}]", t & 0x1f),
                    })
                    .collect();
                names.join(", ")
            }
            "2.5.29.19" => match c.ca {
                Some((true, Some(len))) => format!("CA:TRUE, pathLen {len}"),
                Some((true, None)) => "CA:TRUE".to_string(),
                _ => "CA:FALSE".to_string(),
            },
            "2.5.29.15" => key_usage_names(c.key_usage.unwrap_or(0)),
            "2.5.29.37" => {
                let uses = c.ext_key_usage.clone().unwrap_or_default();
                let names: Vec<&str> =
                    uses.iter().map(|u| oid_name(u)).collect();
                names.join(", ")
            }
            "2.5.29.14" => {
                hex_short(c.subject_key_id.as_deref().unwrap_or(&[]))
            }
            "2.5.29.35" => {
                hex_short(c.authority_key_id.as_deref().unwrap_or(&[]))
            }
            _ => "(not read by veil)".to_string(),
        };
        println!("  {}{crit}: {value}", oid_name(&e.oid));
    }
    println!("signature    {}", hex_short(&c.signature));
    Ok(())
}

/// `veil verify-chain`: check the chain a site sent (the certificates in
/// CHAINFILE, the site's own first) for HOST against the roots in
/// ROOTSFILE, at TIME (`20261209000000Z`) or now.
fn verify_chain(
    host: &str,
    chain_file: &str,
    roots_file: &str,
    at: Option<&str>,
) -> Result<(), String> {
    use veil::time::Time;
    let now = match at {
        Some(t) => Time::parse(t).ok_or(format!("not a time: {t}"))?,
        None => Time::now(),
    };
    let (roots, skipped) = read_certs(roots_file)?;
    let (sent, bad) = read_certs(chain_file)?;
    if bad > 0 {
        return Err(format!("{chain_file}: {bad} certificates unreadable"));
    }
    let skipped = if skipped > 0 {
        format!(" ({skipped} unreadable, skipped)")
    } else {
        String::new()
    };
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    let (r, n) = (roots.len(), sent.len());
    println!("trust store: {r} root{}{skipped}", plural(r));
    println!("chain sent: {n} certificate{}", plural(n));
    let outcome = veil::chain::verify_chain(host, &sent, &roots, now);
    for line in &outcome.log {
        println!("{line}");
    }
    match outcome.verdict {
        Ok(()) => {
            println!("verdict: OK, {host} is vouched for by a trusted root");
            Ok(())
        }
        Err(e) => Err(format!("refused: {e}")),
    }
}

fn time_arg(at: Option<&str>) -> Result<veil::time::Time, String> {
    match at {
        Some(t) => veil::time::Time::parse(t).ok_or(format!("not a time: {t}")),
        None => Ok(veil::time::Time::now()),
    }
}

fn write_file(file: &str, text: &str) -> Result<(), String> {
    std::fs::write(file, text).map_err(|e| format!("{file}: {e}"))
}

/// `veil ca key`: a P-256 private key in a PEM file: random, or the
/// given number (the book's fixed test keys).
fn ca_key(file: &str, hex: Option<&str>) -> Result<(), String> {
    use veil::ca::KeyPair;
    let (key, how) = match hex {
        Some(h) => {
            let d =
                veil::bignum::Big::from_hex(h).map_err(|e| e.to_string())?;
            (KeyPair::from_private(d)?, "fixed test key")
        }
        None => (KeyPair::random()?, "random"),
    };
    write_file(file, &veil::pem::encode("EC PRIVATE KEY", &key.to_der()))?;
    println!("{file}: P-256 private key ({how})");
    Ok(())
}

/// A key file, either label; made at random if the file is not there.
fn load_key(file: &str) -> Result<veil::ca::KeyPair, String> {
    if !std::path::Path::new(file).exists() {
        ca_key(file, None)?;
    }
    let text =
        std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let blocks = veil::pem::parse(&text).map_err(|e| format!("{file}: {e}"))?;
    let (label, der) = blocks.first().ok_or(format!("{file}: no PEM block"))?;
    veil::ca::KeyPair::from_pem_block(label, der)
        .map_err(|e| format!("{file}: {e}"))
}

/// `veil key show`: which kind of file it is and the public point.
fn key_show(file: &str) -> Result<(), String> {
    let text =
        std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let label = text.lines().next().unwrap_or("").to_string();
    let key = load_key(file)?;
    println!("{label}");
    println!("P-256 public point: {}", hex(&key.point));
    Ok(())
}

/// `veil ca root`: a self-signed root certificate for 3650 days.
fn ca_root(
    key_file: &str,
    cert_file: &str,
    name: &str,
    at: Option<&str>,
) -> Result<(), String> {
    let key = load_key(key_file)?;
    let der = veil::ca::make_root(&key, name, time_arg(at)?, 3650);
    write_file(cert_file, &veil::pem::encode("CERTIFICATE", &der))?;
    summary(cert_file, &der)
}

/// `veil ca issue`: a 90-day server certificate for NAME... signed by
/// the CA's key, its issuer name copied from the CA's certificate.
fn ca_issue(
    ca_key_file: &str,
    ca_cert_file: &str,
    key_file: &str,
    cert_file: &str,
    rest: &[&str],
) -> Result<(), String> {
    let (names, at) = match rest {
        [names @ .., "--at", at] => (names, Some(*at)),
        names => (names, None),
    };
    if names.is_empty() {
        return Err("ca issue: at least one NAME".into());
    }
    let ca_key = load_key(ca_key_file)?;
    let (cas, _) = read_certs(ca_cert_file)?;
    let ca = cas
        .first()
        .ok_or(format!("{ca_cert_file}: no certificate"))?;
    if !matches!(&ca.key, veil::x509::PublicKey::Ec(_, p) if *p == ca_key.point)
    {
        return Err(format!("{ca_key_file} is not the key of {ca_cert_file}"));
    }
    let key = load_key(key_file)?;
    let now = time_arg(at)?;
    let der = veil::ca::issue(&ca_key, &ca.subject.der, &key, names, now, 90);
    write_file(cert_file, &veil::pem::encode("CERTIFICATE", &der))?;
    summary(cert_file, &der)
}

/// What was written, read back with veil's own reader.
fn summary(file: &str, der: &[u8]) -> Result<(), String> {
    let c =
        veil::x509::Certificate::from_der(der).map_err(|e| e.to_string())?;
    println!(
        "{file}: {} bytes, serial {}",
        der.len(),
        hex_short(&c.serial)
    );
    println!("  subject {}, issuer {}", c.subject.text, c.issuer.text);
    println!("  valid {} to {}", c.not_before, c.not_after);
    println!("  signed with {}", c.sig_alg.name());
    Ok(())
}

/// `veil hkdf extract SALT IKM`: RFC 5869's first step, in hex.
fn hkdf_extract(salt: &str, ikm: &str) -> Result<(), String> {
    let (salt, ikm) = (hex_bytes("SALT", salt)?, hex_bytes("IKM", ikm)?);
    println!("{}", hex(&veil::hkdf::extract(&salt, &ikm)));
    Ok(())
}

/// `veil hkdf expand PRK INFO LEN`: RFC 5869's second step, in hex.
fn hkdf_expand(prk: &str, info: &str, len: &str) -> Result<(), String> {
    let (prk, info) = (hex_bytes("PRK", prk)?, hex_bytes("INFO", info)?);
    let len: usize = len.parse().map_err(|_| format!("not a number: {len}"))?;
    if len > 255 * 32 {
        return Err("HKDF-SHA-256 stretches to at most 8160 bytes".into());
    }
    println!("{}", hex(&veil::hkdf::expand(&prk, &info, len)));
    Ok(())
}

/// `veil connect HOST:PORT ROOTSFILE`: a TLS 1.3 handshake with the
/// server, its chain checked against ROOTSFILE; then each line of
/// standard input goes out sealed, and what comes back is printed.
fn connect(addr: &str, roots: &str, at: Option<&str>) -> Result<(), String> {
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    let trust = load_trust(roots, at)?;
    let stream = std::net::TcpStream::connect(addr)
        .map_err(|e| format!("{addr}: {e}"))?;
    let mut log = |line: String| eprintln!("veil: {line}");
    let mut tls =
        veil::tls::client::connect(stream, host, &[], &trust, &mut log)
            .map_err(|e| e.to_string())?;
    eprintln!("veil: handshake done; type a line");
    for line in io::stdin().lines() {
        let line = line.map_err(|e| e.to_string())? + "\n";
        tls.send(line.as_bytes()).map_err(|e| e.to_string())?;
        eprintln!("veil: -> {} bytes, sealed", line.len());
        match tls.receive().map_err(|e| e.to_string())? {
            Some(reply) => print!("{}", String::from_utf8_lossy(&reply)),
            None => break,
        }
    }
    if tls.seen.tickets > 0 {
        eprintln!("veil: set aside {} NewSessionTicket", tls.seen.tickets);
    }
    Ok(())
}

/// The roots in ROOTSFILE (chapter 9's reader), checked at --at or now.
fn load_trust(
    file: &str,
    at: Option<&str>,
) -> Result<veil::tls::verify::Trust, String> {
    let (roots, _) = read_certs(file)?;
    let now = time_arg(at)?;
    Ok(veil::tls::verify::Trust { roots, now })
}

fn ms(d: std::time::Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// How the body's end was found, in words for the log.
fn framing_name(f: &veil::http::Framing) -> String {
    use veil::http::Framing;
    match f {
        Framing::Empty => "no body".into(),
        Framing::Length(n) => format!("Content-Length: {n}"),
        Framing::Chunked => "Transfer-Encoding: chunked".into(),
        Framing::UntilClose => "until the connection closed".into(),
    }
}

/// `veil get URL ROOTSFILE`: one HTTPS request, the page's body on
/// standard output, and every step of the conversation on standard
/// error.
fn get(url: &str, roots: &str) -> Result<(), String> {
    use std::time::{Duration, Instant};
    use veil::http::{self, Framing};
    use veil::tls::conn::End;
    let (host, port, path) = http::split_url(url)?;
    let trust = load_trust(roots, None)?;
    let mut log = |line: String| eprintln!("veil: {line}");
    let start = Instant::now();
    let stream = std::net::TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("{host}:{port}: {e}"))?;
    let tcp = start.elapsed();
    let e = |e: io::Error| e.to_string();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(e)?;
    log(format!(
        "connected to {} in {:.1} ms",
        stream.peer_addr().map_err(e)?,
        ms(tcp)
    ));
    let mut tls = veil::tls::client::connect(
        stream,
        &host,
        &["http/1.1"],
        &trust,
        &mut log,
    )
    .map_err(|e| e.to_string())?;
    log(format!("handshake: {:.1} ms", ms(start.elapsed() - tcp)));

    let request = http::get_request(&host, &path);
    tls.send(&request).map_err(e)?;
    log(format!(
        "-> GET {path} HTTP/1.1: {} bytes, one record of {} bytes",
        request.len(),
        5 + request.len() + 1 + 16
    ));
    let mut r = io::BufReader::new(&mut tls);
    let head = http::read_head(&mut r).map_err(e)?;
    let framing = Framing::of(&head, true).map_err(e)?;
    let body = http::read_body(&mut r, &framing).map_err(e)?;
    log(format!("<- {}", head.start));
    for name in ["Content-Type", "Location"] {
        if let Some(v) = head.get(name) {
            log(format!("   {name}: {v}"));
        }
    }
    log(format!(
        "   body: {} bytes ({})",
        body.len(),
        framing_name(&framing)
    ));
    // the server should close now (we said Connection: close): read on
    // to see how, and whether anything else arrives first
    let leftover = r.buffer().len();
    let mut extra = leftover;
    while let Some(data) = tls.receive().map_err(|e| e.to_string())? {
        extra += data.len();
    }
    let seen = &tls.seen;
    log(format!(
        "<- {} records of data ({} bytes), {} NewSessionTicket set \
         aside, {} KeyUpdate",
        seen.data_records, seen.data_bytes, seen.tickets, seen.key_updates
    ));
    if extra > 0 {
        log(format!("   {extra} bytes after the body, ignored"));
    }
    match tls.end {
        End::CloseNotify => log("<- close_notify".into()),
        _ => log("<- connection closed without close_notify".into()),
    }
    // RFC 9112 9.8: a client sends close_notify before it closes
    let _ = tls.close();
    io::stdout().write_all(&body).map_err(e)
}

/// The certificates in a PEM file, as DER, in the order they appear.
fn read_chain(file: &str) -> Result<Vec<Vec<u8>>, String> {
    let text =
        std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let chain: Vec<Vec<u8>> = veil::pem::parse(&text)
        .map_err(|e| format!("{file}: {e}"))?
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| der)
        .collect();
    if chain.is_empty() {
        return Err(format!("{file}: no CERTIFICATE inside"));
    }
    Ok(chain)
}

/// The private key in a PEM file: "PRIVATE KEY" or "EC PRIVATE KEY",
/// checked against the certificate's public key.
fn read_identity(
    cert_file: &str,
    key_file: &str,
) -> Result<veil::tls::server::Identity, String> {
    let chain = read_chain(cert_file)?;
    let text = std::fs::read_to_string(key_file)
        .map_err(|e| format!("{key_file}: {e}"))?;
    let blocks = veil::pem::parse(&text).map_err(|e| e.to_string())?;
    let (label, der) = blocks
        .iter()
        .find(|(label, _)| label.ends_with("PRIVATE KEY"))
        .ok_or(format!("{key_file}: no PRIVATE KEY inside"))?;
    let key = veil::ca::KeyPair::from_pem_block(label, der)
        .map_err(|e| format!("{key_file}: {e}"))?;
    let leaf = veil::x509::Certificate::from_der(&chain[0])
        .map_err(|e| format!("{cert_file}: {e}"))?;
    match &leaf.key {
        veil::x509::PublicKey::Ec("P-256", point) if *point == key.point => {}
        _ => return Err(format!("{key_file}: not the key of {cert_file}")),
    }
    Ok(veil::tls::server::Identity { chain, key: key.d })
}

/// The page veil's server sends, with what this connection agreed on.
fn page(agreed: &veil::tls::server::Agreed, agent: &str) -> String {
    format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\">\
         <title>Hello from veil</title></head>\n\
         <body style=\"font-family: sans-serif; margin: 2em\">\n\
         <h1>Hello from veil {}</h1>\n\
         <p>This page came to you over TLS 1.3, sealed with \
         TLS_AES_128_GCM_SHA256, keys agreed with X25519, the server \
         proven with ECDSA P-256. All of it is the book's own code.</p>\n\
         <p>You asked for <b>{}</b>, ALPN {}, with {}.</p>\n\
         </body></html>\n",
        veil::VERSION,
        agreed.name.as_deref().unwrap_or("(no name)"),
        agreed.protocol.as_deref().unwrap_or("(none)"),
        agent.replace('&', "&amp;").replace('<', "&lt;")
    )
}

/// `veil serve --cert FILE --key FILE [--port N] [--count N]`: an HTTPS
/// server on 127.0.0.1, one connection at a time; with --count it stops
/// after that many connections.
fn serve(args: &[&str]) -> Result<(), String> {
    let (mut cert, mut key, mut port, mut count) = (None, None, 8443, None);
    for pair in args.chunks(2) {
        match pair {
            ["--cert", f] => cert = Some(*f),
            ["--key", f] => key = Some(*f),
            ["--port", n] => port = n.parse().map_err(|_| "bad --port")?,
            ["--count", n] => {
                count = Some(n.parse::<usize>().map_err(|_| "bad --count")?)
            }
            _ => return Err(USAGE.into()),
        }
    }
    let (Some(cert), Some(key)) = (cert, key) else {
        return Err("serve needs --cert FILE and --key FILE".into());
    };
    let id = read_identity(cert, key)?;
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("127.0.0.1:{port}: {e}"))?;
    eprintln!(
        "veil: serving https://localhost:{port}/ on 127.0.0.1 \
         ({} certificate(s))",
        id.chain.len()
    );
    // --count N: stop after N connections (for scripts)
    for stream in listener.incoming().take(count.unwrap_or(usize::MAX)) {
        let stream = stream.map_err(|e| e.to_string())?;
        if let Err(e) = answer(stream, &id) {
            eprintln!("veil: connection failed: {e}");
        }
    }
    Ok(())
}

/// One connection: the handshake, one request, one response, the end.
fn answer(
    stream: std::net::TcpStream,
    id: &veil::tls::server::Identity,
) -> Result<(), String> {
    use std::time::Duration;
    use veil::http::{self, Framing, Head};
    let e = |e: io::Error| e.to_string();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(e)?;
    eprintln!("veil: connection from {}", stream.peer_addr().map_err(e)?);
    let mut log = |line: String| eprintln!("veil: {line}");
    let (mut tls, agreed) = veil::tls::server::accept(stream, id, &mut log)
        .map_err(|e| e.to_string())?;
    let mut r = io::BufReader::new(&mut tls);
    let request = match http::read_head(&mut r) {
        Ok(head) => head,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            eprintln!("veil: <- the client closed before any request");
            return Ok(());
        }
        Err(err) => return Err(err.to_string()),
    };
    let framing = Framing::of(&request, false).map_err(e)?;
    http::read_body(&mut r, &framing).map_err(e)?;
    let agent = request.get("User-Agent").unwrap_or("no User-Agent");
    eprintln!("veil: <- {} ({agent})", request.start);
    let (status, body) = match request.start.split(' ').nth(1) {
        Some("/") => ("200 OK", page(&agreed, agent)),
        _ => ("404 Not Found", "Only / lives here.\n".to_string()),
    };
    let mut head = Head {
        start: format!("HTTP/1.1 {status}"),
        headers: vec![
            ("Content-Type".into(), "text/html; charset=utf-8".into()),
            ("Server".into(), format!("veil/{}", veil::VERSION)),
            ("Connection".into(), "close".into()),
        ],
    };
    let mut out = Vec::new();
    http::write_message(&mut out, &mut head, body.as_bytes()).map_err(e)?;
    tls.send(&out).map_err(e)?;
    tls.close().map_err(e)?;
    eprintln!(
        "veil: -> {status}, {} bytes of page; close_notify",
        body.len()
    );
    // let the client finish (its own close_notify) before the socket goes
    while let Ok(Some(_)) = tls.receive() {}
    Ok(())
}

/// `veil proxy PORT HOST ROOTSFILE [--count N]`: plain HTTP in on
/// 127.0.0.1:PORT, HTTPS out to HOST with veil. Each request goes out
/// on a connection of its own, with its Host set to HOST.
fn proxy(
    port: &str,
    host: &str,
    roots: &str,
    count: Option<&str>,
) -> Result<(), String> {
    let port: u16 = port.parse().map_err(|_| format!("port {port}"))?;
    let count: Option<usize> = match count {
        Some(n) => Some(n.parse().map_err(|_| "bad --count")?),
        None => None,
    };
    let trust = load_trust(roots, None)?;
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("127.0.0.1:{port}: {e}"))?;
    eprintln!("veil: http://127.0.0.1:{port}/ -> https://{host}/");
    // --count N: stop after N connections (for scripts)
    for stream in listener.incoming().take(count.unwrap_or(usize::MAX)) {
        let stream = stream.map_err(|e| e.to_string())?;
        if let Err(e) = forward(stream, host, &trust) {
            eprintln!("veil: request failed: {e}");
        }
    }
    Ok(())
}

/// One request through the proxy, and its response back.
fn forward(
    mut plain: std::net::TcpStream,
    host: &str,
    trust: &veil::tls::verify::Trust,
) -> Result<(), String> {
    use std::time::Duration;
    use veil::http::{self, Framing};
    let e = |e: io::Error| e.to_string();
    plain
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(e)?;
    let mut r = io::BufReader::new(&mut plain);
    let mut head = http::read_head(&mut r).map_err(e)?;
    let framing = Framing::of(&head, false).map_err(e)?;
    let body = http::read_body(&mut r, &framing).map_err(e)?;
    head.set("Host", host);
    head.set("Connection", "close");
    let target = head.start.clone();

    let stream = std::net::TcpStream::connect((host, 443))
        .map_err(|e| format!("{host}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(e)?;
    let mut quiet = |_: String| {};
    let mut tls = veil::tls::client::connect(
        stream,
        host,
        &["http/1.1"],
        trust,
        &mut quiet,
    )
    .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    http::write_message(&mut out, &mut head, &body).map_err(e)?;
    tls.send(&out).map_err(e)?;
    let mut tr = io::BufReader::new(&mut tls);
    let mut reply = http::read_head(&mut tr).map_err(e)?;
    let reply_framing = Framing::of(&reply, true).map_err(e)?;
    let reply_body = http::read_body(&mut tr, &reply_framing).map_err(e)?;
    let _ = tls.close();
    eprintln!(
        "veil: {target}: {} bytes -> {}: {} bytes ({})",
        body.len(),
        reply.start,
        reply_body.len(),
        framing_name(&reply_framing)
    );
    reply.set("Connection", "close");
    http::write_message(&mut plain, &mut reply, &reply_body).map_err(e)
}
