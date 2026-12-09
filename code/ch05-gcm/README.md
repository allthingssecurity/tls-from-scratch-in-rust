# Chapter 5: Lock and seal together: AES-GCM

`run.sh` reproduces every run in chapter 5 and saves the output in
`results/raw/ch05-*-mac.txt` (or `-linux.txt`):

- the wall: chapter 4's CTR and HMAC with the nonce sent in front of the
  message and left outside the tag; Mallory changes the nonce through the
  relay, `veil check` passes, and Bob decrypts noise;
- `gcm_toy`: GHASH's idea on a 13-hour clock, and H recovered from two tags
  that share a mask;
- McGrew and Viega's Test Cases 1 to 4 through `veil gcm seal` and
  `veil gcm open`; NIST's CAVP files (`gcmEncryptExtIV128.rsp` and
  `gcmDecrypt128.rsp`, 750 cases) through the `gcm_cavp` example;
  `openssl enc -aes-128-gcm` refusing; openssl's CTR from block number 2
  and openssl's GMAC (`openssl mac`) as referees for the two halves;
- the relay: `veil gcm send` and `veil gcm receive` with Mallory flipping a
  ciphertext byte (`--xor 40:08`) and a header byte (`--xor 24:08`), then
  replaying message 1 as captured and with a changed nonce;
- one nonce, two messages: `cribdrag` on the two ciphertexts and the
  `gcm_reuse` example (the tags' XOR equals the GHASHes' XOR);
- the speed of `gcm_speed` against `openssl speed -evp aes-128-gcm`, with and
  without the processor's AES and carry-less multiply instructions;
- `cargo test`.

```
bash code/ch05-gcm/run.sh
```

It needs Rust, `nc`, `xxd`, `curl` and `unzip` (once, to fetch NIST's test
files into `code/lab/cache/`) and openssl 3 (Homebrew's `openssl@3` on a
Mac, apt's `openssl` on Linux). Scratch files go to `code/lab/out/ch05/`. The
relay listens on 127.0.0.1:7400 and Bob on 7401 (`RELAY_PORT` in
`code/lab/env.sh`). It exits non-zero if veil disagrees with a test value or
with openssl, or if Bob accepts what he should refuse.

Keys: the test values' own keys, chapter 3's test key
(`6b9b22dcd216cbde8d7b2a2845220d6b`) and chapter 4's HMAC test key. None
protects anything.
