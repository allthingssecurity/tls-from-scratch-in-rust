//! RFC 8448 section 3, "Simple 1-RTT Handshake", replayed through veil.
//! The RFC prints every byte of one handshake. This program reads the
//! RFC's own text, takes from it only what a real client and server would
//! have (their private keys, the hellos, the records that crossed the
//! wire), computes everything else with veil, and compares each value
//! with the one the RFC printed.
//!   cargo run --example rfc8448 -- rfc8448.txt

use std::process::exit;
use veil::time::Time;
use veil::tls::handshake as hs;
use veil::tls::keys::{
    self, Schedule, TrafficKeys, Transcript, certificate_verify_content,
};
use veil::tls::record::{self, Protection, Record};
use veil::tls::verify;
use veil::x509::Certificate;
use veil::x25519;

/// One printed value of the trace: who, the step, the label, the bytes.
struct Value {
    step: String,
    label: String,
    bytes: Vec<u8>,
}

/// Read section 3 of the RFC's text. A step starts with "{client}" or
/// "{server}"; a value is "label (N octets):" and N bytes of hex, which
/// may run over several lines and across a page break.
fn parse(text: &str) -> Vec<Value> {
    // the headings on lines of their own, not in the table of contents
    let start = text.find("\n3.  Simple 1-RTT Handshake\n").expect("3.");
    let end = text.find("\n4.  Resumed 0-RTT Handshake\n").expect("4.");
    let mut values = Vec::new();
    let (mut step, mut open): (String, Option<(String, usize)>) =
        (String::new(), None);
    let mut bytes = Vec::new();
    for line in text[start..end].lines() {
        let t = line.trim();
        if let Some((label, n)) = &open {
            // continuation lines are hex pairs only; page breaks are not
            let hex: Vec<u8> = t
                .split(' ')
                .filter_map(|w| u8::from_str_radix(w, 16).ok())
                .collect();
            if hex.len() == t.split(' ').count() && !t.is_empty() {
                bytes.extend(hex);
            }
            if bytes.len() >= *n {
                values.push(Value {
                    step: step.clone(),
                    label: label.clone(),
                    bytes: std::mem::take(&mut bytes),
                });
                open = None;
            }
            continue;
        }
        if t.starts_with("{client}") || t.starts_with("{server}") {
            step = t
                .trim_end_matches(':')
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
        } else if let Some((head, rest)) = t.split_once(" octets):") {
            let (label, n) = head.rsplit_once(" (").expect("label (N");
            let n: usize = n.parse().expect("octet count");
            bytes = rest
                .split_whitespace()
                .filter_map(|w| u8::from_str_radix(w, 16).ok())
                .collect();
            open = Some((label.to_string(), n));
            if bytes.len() >= n {
                values.push(Value {
                    step: step.clone(),
                    label: label.to_string(),
                    bytes: std::mem::take(&mut bytes),
                });
                open = None;
            }
        }
    }
    values
}

struct Trace(Vec<Value>);

impl Trace {
    /// The `nth` value (from 0) with this label in a step starting so.
    fn nth(&self, step: &str, label: &str, nth: usize) -> &[u8] {
        let found = self
            .0
            .iter()
            .filter(|v| v.step.starts_with(step) && v.label == label)
            .nth(nth);
        match found {
            Some(v) => &v.bytes,
            None => panic!("not in the trace: {step} / {label} #{nth}"),
        }
    }

    fn get(&self, step: &str, label: &str) -> &[u8] {
        self.nth(step, label, 0)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Print one comparison: what veil computed, and whether the RFC agrees.
struct Table {
    rows: usize,
    equal: usize,
}

impl Table {
    fn row(&mut self, name: &str, veil: &[u8], rfc: &[u8]) {
        self.rows += 1;
        let verdict = if veil == rfc { "= RFC" } else { "DIFFERS" };
        if veil == rfc {
            self.equal += 1;
        }
        let shown = if veil.len() <= 32 {
            hex(veil)
        } else {
            format!("{}... ({} bytes)", hex(&veil[..16]), veil.len())
        };
        println!("{:>2} {name:<34} {shown}  {verdict}", self.rows);
        if veil != rfc {
            println!("   {:<34} {}  (RFC)", "", hex(rfc));
        }
    }
}

fn main() {
    let file = std::env::args().nth(1).unwrap_or("rfc8448.txt".into());
    let text = std::fs::read_to_string(&file).unwrap_or_else(|e| {
        eprintln!("rfc8448: {file}: {e}");
        exit(1);
    });
    let t = Trace(parse(&text));
    let mut tab = Table { rows: 0, equal: 0 };
    replay(&t, &mut tab);
    println!(
        "{} values computed by veil {}, {} equal to RFC 8448",
        tab.rows,
        veil::VERSION,
        tab.equal
    );
    if tab.equal != tab.rows {
        exit(1);
    }
}

const C: &str = "{client}";
const S: &str = "{server}";

fn step(who: &str, what: &str) -> String {
    format!("{who} {what}")
}

fn replay(t: &Trace, tab: &mut Table) {
    // What the client and server had: private keys, and the hellos
    let c_priv: [u8; 32] = t
        .get(&step(C, "create an ephemeral"), "private key")
        .try_into()
        .unwrap();
    let s_priv: [u8; 32] = t
        .get(&step(S, "create an ephemeral"), "private key")
        .try_into()
        .unwrap();
    let ch = t.get(&step(C, "construct a ClientHello"), "ClientHello");
    let sh = t.get(&step(S, "construct a ServerHello"), "ServerHello");

    println!("-- the key exchange (chapter 7)");
    let c_pub = x25519::public_key(&c_priv);
    let s_pub = x25519::public_key(&s_priv);
    tab.row(
        "client public key",
        &c_pub,
        t.get(&step(C, "create an ephemeral"), "public key"),
    );
    tab.row(
        "server public key",
        &s_pub,
        t.get(&step(S, "create an ephemeral"), "public key"),
    );
    // the server's key share, as veil's parser reads it from ServerHello
    let hello = hs::parse_server_hello(&sh[4..]).expect("ServerHello");
    tab.row("key share in ServerHello", &hello.key_share.1, &s_pub);
    let shared = x25519::shared_secret(
        &c_priv,
        &hello.key_share.1.clone().try_into().unwrap(),
    )
    .unwrap();
    tab.row(
        "shared secret",
        &shared,
        t.get(&step(S, "extract secret \"handshake\""), "IKM"),
    );

    println!("-- the key schedule (section 10.7)");
    let mut transcript = Transcript::default();
    transcript.add(ch);
    transcript.add(sh);
    let hello_hash = transcript.hash();
    let k = Schedule::new(&shared, &hello_hash);
    tab.row(
        "early secret",
        &k.early,
        t.get(&step(S, "extract secret \"early\""), "secret"),
    );
    tab.row(
        "derived, for handshake",
        &k.derived_for_handshake,
        t.get(&step(S, "derive secret for handshake"), "expanded"),
    );
    tab.row(
        "handshake secret",
        &k.handshake,
        t.get(&step(S, "extract secret \"handshake\""), "secret"),
    );
    let chs = step(S, "derive secret \"tls13 c hs traffic\"");
    tab.row("transcript hash, CH..SH", &hello_hash, t.get(&chs, "hash"));
    tab.row(
        "HkdfLabel, \"c hs traffic\"",
        &keys::hkdf_label("c hs traffic", &hello_hash, 32),
        t.get(&chs, "info"),
    );
    tab.row(
        "client handshake traffic secret",
        &k.client_handshake,
        t.get(&chs, "expanded"),
    );
    tab.row(
        "server handshake traffic secret",
        &k.server_handshake,
        t.get(&step(S, "derive secret \"tls13 s hs traffic\""), "expanded"),
    );
    tab.row(
        "derived, for master",
        &k.derived_for_master,
        t.get(&step(S, "derive secret for master"), "expanded"),
    );
    tab.row(
        "master secret",
        &k.master,
        t.get(&step(S, "extract secret \"master\""), "secret"),
    );
    let s_hs = TrafficKeys::from_secret(&k.server_handshake);
    let c_hs = TrafficKeys::from_secret(&k.client_handshake);
    let w = step(S, "derive write traffic keys for handshake");
    tab.row(
        "HkdfLabel, \"key\"",
        &keys::hkdf_label("key", b"", 16),
        t.get(&w, "key info"),
    );
    tab.row("server handshake key", &s_hs.key, t.get(&w, "key expanded"));
    tab.row("server handshake iv", &s_hs.iv, t.get(&w, "iv expanded"));
    let r = step(S, "derive read traffic keys for handshake");
    tab.row("client handshake key", &c_hs.key, t.get(&r, "key expanded"));
    tab.row("client handshake iv", &c_hs.iv, t.get(&r, "iv expanded"));

    println!("-- the server's sealed flight (chapter 5's GCM)");
    let flight = Record::read(&mut t.nth(
        &step(S, "send handshake record"),
        "complete record",
        1,
    ))
    .unwrap();
    let plain = t.nth(&step(S, "send handshake record"), "payload", 1);
    let (kind, opened) =
        Protection::new(s_hs.clone()).open(&flight).expect("opens");
    println!(
        "   opened a {}-byte record: inner type {kind} ({}), {} bytes",
        flight.body.len() + 5,
        record::type_name(kind),
        opened.len()
    );
    tab.row("server flight, opened by veil", &opened, plain);
    let sealed = Protection::new(s_hs.clone()).seal(record::HANDSHAKE, plain);
    tab.row(
        "server flight, sealed by veil",
        &sealed.to_bytes(),
        &flight.to_bytes(),
    );
    let mut parts = hs::Assembler::default();
    parts.push(&opened);
    let mut messages = Vec::new();
    while let Some(m) = parts.next_message().unwrap() {
        println!("   {:<20} {} bytes", hs::type_name(m[0]), m.len());
        messages.push(m);
    }
    let [ee, cert, cv, fin] = &messages[..] else {
        panic!("four messages")
    };

    println!("-- the certificate and its proof (chapters 8 and 9)");
    transcript.add(ee);
    transcript.add(cert);
    let certs = hs::parse_certificate(&cert[4..]).unwrap();
    let (scheme, signature) = hs::parse_certificate_verify(&cv[4..]).unwrap();
    let content = certificate_verify_content(&transcript.hash(), true);
    certificate(&certs[0], scheme, &content, &signature);
    transcript.add(cv);

    println!("-- Finished (chapter 4's HMAC)");
    let sf = step(S, "calculate finished");
    let server_fin = keys::verify_data(&k.server_handshake, &transcript.hash());
    tab.row(
        "server finished_key",
        &keys::finished_key(&k.server_handshake),
        t.get(&sf, "expanded"),
    );
    tab.row("server Finished", &server_fin, t.get(&sf, "finished"));
    tab.row("server Finished, as received", &fin[4..], &server_fin);
    transcript.add(fin);
    let full_hash = transcript.hash();
    let cap = step(S, "derive secret \"tls13 c ap traffic\"");
    tab.row(
        "transcript hash, CH..server Fin",
        &full_hash,
        t.get(&cap, "hash"),
    );
    let (c_ap, s_ap) = k.application(&full_hash);
    tab.row(
        "client application traffic secret",
        &c_ap,
        t.get(&cap, "expanded"),
    );
    tab.row(
        "server application traffic secret",
        &s_ap,
        t.get(&step(S, "derive secret \"tls13 s ap traffic\""), "expanded"),
    );
    let exp = keys::derive_secret(&k.master, "exp master", &full_hash);
    tab.row(
        "exporter secret",
        &exp,
        t.get(&step(S, "derive secret \"tls13 exp master\""), "expanded"),
    );
    let s_app = TrafficKeys::from_secret(&s_ap);
    let c_app = TrafficKeys::from_secret(&c_ap);
    let w = step(S, "derive write traffic keys for application");
    tab.row(
        "server application key",
        &s_app.key,
        t.get(&w, "key expanded"),
    );
    tab.row("server application iv", &s_app.iv, t.get(&w, "iv expanded"));
    let cf = step(C, "calculate finished");
    let client_fin = keys::verify_data(&k.client_handshake, &full_hash);
    tab.row(
        "client finished_key",
        &keys::finished_key(&k.client_handshake),
        t.get(&cf, "expanded"),
    );
    tab.row("client Finished", &client_fin, t.get(&cf, "finished"));
    let fin_msg = hs::message(hs::FINISHED, &client_fin);
    let fin_rec = Protection::new(c_hs).seal(record::HANDSHAKE, &fin_msg);
    tab.row(
        "client Finished record, sealed",
        &fin_rec.to_bytes(),
        t.nth(&step(C, "send handshake record"), "complete record", 1),
    );
    let w = step(C, "derive write traffic keys for application");
    tab.row(
        "client application key",
        &c_app.key,
        t.get(&w, "key expanded"),
    );
    tab.row("client application iv", &c_app.iv, t.get(&w, "iv expanded"));
    transcript.add(&fin_msg);
    let res = keys::derive_secret(&k.master, "res master", &transcript.hash());
    tab.row(
        "resumption secret",
        &res,
        t.get(&step(C, "derive secret \"tls13 res master\""), "expanded"),
    );

    println!("-- application data, both ways");
    let mut s_out = Protection::new(s_app.clone());
    let mut s_in = Protection::new(s_app);
    let mut c_out = Protection::new(c_app);
    // the server's first record under the new keys (sequence 0)
    let after = t.nth(&step(S, "send handshake record"), "complete record", 2);
    let rec = Record::read(&mut &after[..]).unwrap();
    let (kind, msg) = s_in.open(&rec).unwrap();
    println!(
        "   server record 0: inner type {kind}, message type {}, {} bytes",
        msg[0],
        msg.len()
    );
    tab.row(
        "server record 0, sealed",
        &s_out.seal(kind, &msg).to_bytes(),
        after,
    );
    let data = t.get(&step(C, "send application_data"), "payload");
    let c_rec = c_out.seal(record::APPLICATION_DATA, data);
    tab.row(
        "client application data, sealed",
        &c_rec.to_bytes(),
        t.get(&step(C, "send application_data"), "complete record"),
    );
    let s_rec = t.get(&step(S, "send application_data"), "complete record");
    let (_, got) = s_in.open(&Record::read(&mut &s_rec[..]).unwrap()).unwrap();
    tab.row(
        "server application data, opened",
        &got,
        t.get(&step(S, "send application_data"), "payload"),
    );
    tab.row(
        "server application data, sealed",
        &s_out.seal(record::APPLICATION_DATA, &got).to_bytes(),
        s_rec,
    );
    tab.row(
        "client alert, sealed",
        &c_out.seal(record::ALERT, &[1, 0]).to_bytes(),
        t.get(&step(C, "send alert"), "complete record"),
    );
    tab.row(
        "server alert, sealed",
        &s_out.seal(record::ALERT, &[1, 0]).to_bytes(),
        t.get(&step(S, "send alert"), "complete record"),
    );
}

/// The server's certificate and CertificateVerify, with chapters 8 and
/// 9's code. The RFC's certificate expired on 2026-07-30, so its dates
/// are checked on two fixed days: the day before, and the book's
/// FIXED_NOW.
fn certificate(cert: &[u8], scheme: u16, content: &[u8], sig: &[u8]) {
    let c = Certificate::from_der(cert).expect("RFC 8448's certificate");
    println!("   certificate: {}, {}", c.subject.text, c.key.describe());
    println!("   valid {} to {}", c.not_before, c.not_after);
    for day in ["20260729000000Z", "20261209000000Z"] {
        let now = Time::parse(day).unwrap();
        let within = c.not_before <= now && now <= c.not_after;
        let verdict = if within {
            "within its dates"
        } else {
            "expired"
        };
        println!("   on {}: {verdict}", &day[..8]);
    }
    let own = c.signed_by(&c.key).map(|_| "good").unwrap_or("bad");
    println!("   signed by its own key ({}): {own}", c.sig_alg.name());
    let check = verify::signature(&c.key, scheme, content, sig);
    println!(
        "   CertificateVerify: {}, {} bytes signed, {}-byte signature: {}",
        verify::name(scheme),
        content.len(),
        sig.len(),
        if check.is_ok() { "valid" } else { "REFUSED" }
    );
    // for the referee: the same bytes, written out for openssl
    if let Some(dir) = std::env::args().nth(2) {
        let path = |f: &str| format!("{dir}/{f}");
        std::fs::write(path("cert.der"), cert).expect("write cert.der");
        std::fs::write(path("cv-signed.bin"), content).expect("write");
        std::fs::write(path("cv-signature.bin"), sig).expect("write");
    }
    if check.is_err() {
        exit(1);
    }
}
