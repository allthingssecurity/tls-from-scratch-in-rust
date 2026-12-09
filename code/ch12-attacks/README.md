# Chapter 12: What can still go wrong

`run.sh` reproduces every run in chapter 12 and saves the output in
`results/raw/ch12-*-mac.txt` (or `-linux.txt`):

- how long one comparison of two 16-byte tags takes, by where they first
  differ: Rust's `!=`, a byte-by-byte loop, and `veil::ct::eq`
  (`examples/compare_speed.rs`, `ch12-compare`);
- the timing attack: `tagserver` (Bob, checking GCM tags on 127.0.0.1) and
  `guesstag` (Mallory, timing his answers) three times: the leaky check at
  plain speed, the leaky check with 10 us of waiting per byte compared, and
  the constant-time check with the same 10 us (`ch12-timing`, and every
  guessed value's fastest answer in `ch12-timing-data`, which figure 12.1
  draws). Each server serves one connection and exits when Mallory hangs
  up; the shuffle uses a fixed seed; the three runs take about 30 seconds;
- the noisy clock, the idea behind ML-KEM on a 97-hour clock
  (`noisyclock`, `ch12-noisy`);
- RSA key transport on chapter 8's tiny key with `veil calc` (`ch12-rsa`);
- TLS 1.2 at the four real sites: the last 8 bytes of each ServerHello
  random, and whether each accepts RSA key transport (`ch12-tls12`);
- the post-quantum key share: what openssl offers the real sites and what
  each picks (`ch12-pq`), and what Apple's curl, openssl and veil offer a
  local `openssl s_server -trace` (`ch12-clients`);
- `cargo test` (`ch12-tests`).

```
bash code/ch12-attacks/run.sh              # with the real sites
OFFLINE=1 bash code/ch12-attacks/run.sh    # without the network
```

It needs Rust, `xxd`, `timeout`, and openssl 3 (Homebrew's `openssl@3` on a
Mac, apt's `openssl` on Linux). X25519MLKEM768 needs OpenSSL 3.5 or newer:
with an older openssl the post-quantum lines show only X25519. Scratch files
go to `code/lab/out/ch12/`.

**Timings differ** from machine to machine and run to run; the attack's
verdicts (the leaky check gives the tag away, the constant-time check does
not) are what `run.sh` checks. If the leaky run ever misses a byte on a busy
machine, run it again on a quieter one.

**By hand**, in the workspace folder `code/veil`, with chapter 5's test key
in `key.bin` and Mallory's message in `forged.hex` (`run.sh` writes both to
`code/lab/out/ch12/`):

```
cargo run -q --release --bin tagserver -- 7412 key.bin leaky 10000
cargo run -q --release --bin guesstag -- 7412 $(cat forged.hex) 21
```
