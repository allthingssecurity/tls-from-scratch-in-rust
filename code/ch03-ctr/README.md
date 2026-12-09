# Chapter 3: Counters and nonces

`run.sh` reproduces every run in chapter 3 and saves the output in
`results/raw/ch03-*-mac.txt` (or `-linux.txt`):

- SP 800-38A F.5.1 (CTR-AES128) through `veil ctr`, the keystream it prints,
  and openssl's `enc -aes-128-ctr` on the same input;
- chapter 2's picture file (65,551 bytes, not a whole number of blocks)
  through veil and openssl, compared byte for byte;
- the picture's pixels under ECB and CTR, as PNG images and as counts of
  distinct 16-byte blocks;
- chapter 1's two messages under one reused nonce, broken with `cribdrag`;
- Mallory: the relay with `--xor 15:08` turns "pay Carol 100" into
  "pay Carol 900" on Bob's side;
- the speed of veil's CTR against `openssl speed -evp aes-128-ctr`.

```
bash code/ch03-ctr/run.sh
```

It needs Rust, python3, `nc`, `xxd` and openssl 3 (Homebrew's `openssl@3`
on a Mac, apt's `openssl` on Linux). Scratch files go to `code/lab/out/ch03/`.
The relay listens on 127.0.0.1:7400 and Bob on 7401 (`RELAY_PORT` in
`code/lab/env.sh`). It exits non-zero if veil disagrees with the standard,
with openssl, or with the expected attack results.

Keys: the SP 800-38A key from the standard, and a test key made for the book
(`6b9b22dcd216cbde8d7b2a2845220d6b`, the first 16 bytes of chapter 1's test
key). Neither protects anything.
