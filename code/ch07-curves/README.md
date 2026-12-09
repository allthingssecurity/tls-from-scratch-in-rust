# Chapter 7: Elliptic curves: X25519

`run.sh` reproduces every run in chapter 7 and saves the output in
`results/raw/ch07-*-mac.txt` (or `-linux.txt`):

- the tiny curve y^2 = x^3 + 2x + 2 on the 17-hour clock (`veil curve`):
  its 18 points and zero (with `python3` as a second opinion), one doubling
  and one addition, the walk of (5,1) round 19 hours, and the exchange with
  a = 6 and b = 15;
- X25519 against RFC 7748: the two test values of section 5.2 and the whole
  example of section 6.1, with openssl (`pkeyutl -derive`, `pkey -pubout`)
  computing the same values beside veil;
- a random key from `openssl genpkey -algorithm X25519` against veil, in
  both directions (this one changes every run);
- Alice (`veil x25519 connect`) and Bob (`veil x25519 listen`) agreeing on a
  key through the relay and sending one AES-GCM message each;
- Mallory in the middle: `relay 7400 7401 --mallory mallory.key north south`
  runs X25519 with each side and changes Alice's message;
- the speed of veil's X25519 (`--example x25519_speed`) against chapter 6's
  2048-bit clock (`--example modpow_speed`) and `openssl speed ecdhx25519`
  and `ffdh2048`, and RFC 7748's million-round test (`cargo test --release
  -- --ignored`);
- `cargo test`.

```
bash code/ch07-curves/run.sh
```

It needs Rust, python3, `xxd` and
openssl 3 (Homebrew's `openssl@3` on a Mac, apt's `openssl` on Linux).
Scratch files go to `code/lab/out/ch07/`. The relay listens on
127.0.0.1:7400 and Bob on 7401 (`RELAY_PORT` in `code/lab/env.sh`). It exits
non-zero if veil disagrees with RFC 7748, with openssl, or with itself.

Keys: Alice's and Bob's are RFC 7748's test keys (section 6.1); Mallory's is
a test key made once for the book with `veil keygen 32` (`10795a8c...`, in
full in `run.sh`). They protect nothing.
