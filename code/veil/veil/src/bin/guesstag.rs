//! Mallory's timing attack (chapter 12). She holds a sealed message she
//! changed (its nonce and ciphertext, in hex) but not the key, so she
//! cannot compute its tag. She sends it to tagserver with guessed tags and
//! times every answer: when the first k bytes of a guess are right, a
//! leaky server compares k + 1 bytes before it refuses, a little longer.
//!
//!   guesstag PORT NONCE_AND_CIPHERTEXT SAMPLES [DUMPFILE]
//!
//! For bytes 0 to 14 she sends each of the 256 values SAMPLES times, in an
//! order shuffled with a fixed seed, takes each value's fastest answer,
//! and keeps the value whose fastest answer is the slowest. The last byte
//! gives no time difference (the server looks at all 16 bytes either way),
//! so she tries its 256 values and watches for `accepted`. DUMPFILE gets
//! every value's fastest answer in ns, one line per byte.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Instant;
use std::{env, fs, process};

/// The shuffle's seed, fixed so that every run asks in the same order.
const SEED: u64 = 20261209;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let (port, msg, samples, dump) = match &args[..] {
        [p, m, s] => (p, m, s, None),
        [p, m, s, d] => (p, m, s, Some(d)),
        _ => fail("usage: guesstag PORT NONCE_AND_CIPHERTEXT SAMPLES [DUMP]"),
    };
    let samples: usize = samples.parse().unwrap_or_else(|_| fail("SAMPLES"));
    let stream = TcpStream::connect(format!("127.0.0.1:{port}"))
        .unwrap_or_else(|e| fail(&format!("port {port}: {e}")));
    stream.set_nodelay(true).ok();
    let mut server = Server {
        out: stream.try_clone().unwrap_or_else(|e| fail(&e.to_string())),
        replies: BufReader::new(stream),
        msg: msg.clone(),
        asked: 0,
    };
    let mut rng = SEED;
    let mut dumped = String::new();
    let mut tag = [0u8; 16];
    let start = Instant::now();
    for pos in 0..15 {
        let mut times: Vec<Vec<u64>> =
            (0..256).map(|_| Vec::with_capacity(samples)).collect();
        let mut order: Vec<u8> = (0..=255).collect();
        for _ in 0..samples {
            shuffle(&mut order, &mut rng);
            for &guess in &order {
                tag[pos] = guess;
                let (_, nanos) = server.ask(&tag);
                times[guess as usize].push(nanos);
            }
        }
        // noise only ever adds time: the fastest answer is the cleanest
        let fastest: Vec<u64> = times
            .iter()
            .map(|t| *t.iter().min().unwrap_or(&0))
            .collect();
        let best = (0..256).max_by_key(|&g| fastest[g]).unwrap_or(0);
        let mut sorted = fastest.clone();
        sorted.sort_unstable();
        tag[pos] = best as u8;
        println!(
            "byte {pos:2}: {best:02x}  {:6.1} us   next best {:6.1} us, \
             typical {:6.1} us",
            us(fastest[best]),
            us(sorted[254]),
            us(sorted[128]),
        );
        let line: Vec<String> = fastest.iter().map(|m| m.to_string()).collect();
        dumped += &format!("{pos} {}\n", line.join(" "));
    }
    let mut found = None;
    for guess in 0..=255 {
        tag[15] = guess;
        let (reply, _) = server.ask(&tag);
        if reply.starts_with("accepted") {
            found = Some(reply);
            break;
        }
    }
    let secs = start.elapsed().as_secs_f64();
    match found {
        Some(reply) => {
            println!("byte 15: {:02x}  the only value accepted", tag[15]);
            println!("tag: {}", hex(&tag));
            println!("bob: {}", reply.trim_end());
        }
        None => {
            println!("byte 15: no value accepted: the tag is wrong");
            tag[15] = 0;
            println!("tag: {}.. (last byte unknown)", &hex(&tag)[..30]);
        }
    }
    println!("{} requests in {secs:.1} s", server.asked);
    if let Some(d) = dump {
        fs::write(d, dumped).unwrap_or_else(|e| fail(&e.to_string()));
    }
}

/// One open connection to tagserver.
struct Server {
    out: TcpStream,
    replies: BufReader<TcpStream>,
    msg: String,
    asked: u64,
}

impl Server {
    /// Send the message with `tag`, and time the answer, in nanoseconds.
    fn ask(&mut self, tag: &[u8; 16]) -> (String, u64) {
        let line = format!("{}{}\n", self.msg, hex(tag));
        let mut reply = String::new();
        let start = Instant::now();
        if self.out.write_all(line.as_bytes()).is_err()
            || self.replies.read_line(&mut reply).unwrap_or(0) == 0
        {
            fail("the server hung up");
        }
        self.asked += 1;
        (reply, start.elapsed().as_nanos() as u64)
    }
}

/// Fisher-Yates with xorshift64: the same order for the same seed.
fn shuffle(v: &mut [u8], state: &mut u64) {
    for i in (1..v.len()).rev() {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        v.swap(i, (*state % (i as u64 + 1)) as usize);
    }
}

fn us(nanos: u64) -> f64 {
    nanos as f64 / 1000.0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fail(msg: &str) -> ! {
    eprintln!("guesstag: {msg}");
    process::exit(1);
}
