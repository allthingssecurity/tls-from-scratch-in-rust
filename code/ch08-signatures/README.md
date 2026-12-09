# Chapter 8: Signatures

`run.sh` reproduces every run in chapter 8 and saves the output in
`results/raw/ch08-*-mac.txt` (or `-linux.txt`):

- `rsa_tiny` and `ecdsa_tiny`: RSA on the 15- and 3233-hour clocks, a
  signature forged by multiplying two others, ECDSA on chapter 7's tiny
  curve, and Bob's private number recovered from a reused nonce;
- `factor_time`: trying every divisor of a 62-bit n, and what 2048 bits
  would take at the same rate;
- RSA-2048 signatures made by `openssl dgst -sign` (PKCS #1 v1.5 and PSS,
  SHA-256 and SHA-384), checked by `veil rsa verify` and by openssl, opened
  with `rsa_open`, and refused after a changed message or signature byte;
- RFC 6979's answers (A.2.5, P-256 with SHA-256; A.2.6, P-384 with SHA-384)
  through `veil ecdsa sign`;
- ECDSA between veil and openssl in both directions, P-256 and P-384;
- `nonce_reuse`: a private key recovered from two P-256 signatures;
- the signed X25519 exchange through the relay, with and without Mallory;
- `sig_speed` against `openssl speed rsa2048 ecdsap256`;
- `cargo test`.

```
bash code/ch08-signatures/run.sh
```

It needs Rust, `xxd` and openssl 3 (Homebrew's `openssl@3` on a Mac, apt's
`openssl` on Linux). Scratch files go to `code/lab/out/ch08/`. The relay
listens on 127.0.0.1:7400 and Bob on 7401. It exits non-zero if veil
disagrees with a test value or with openssl, or if anyone accepts what they
should refuse.

Keys: `keys/` holds Bob's test keys, made once for the book with

```
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out bob-rsa.key
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out bob-p256.key
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out bob-p384.key
```

and kept so that every deterministic byte in the chapter repeats. They,
RFC 6979's keys and chapter 7's X25519 keys protect nothing.
