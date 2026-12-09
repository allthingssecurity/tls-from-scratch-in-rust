# Chapter 6: The clock trick: Diffie-Hellman

`run.sh` reproduces every run in chapter 6 and saves the output in
`results/raw/ch06-*-mac.txt` (or `-linux.txt`):

- the tiny clocks (7 and 23 hours) worked out by `veil calc`: the
  multiplication table, the powers of 5, 5^13 mod 23 and the exchange by
  hand (a = 6, b = 15, shared secret 2);
- Eve's search (`examples/dlog.rs`): 5^x mod 23 = 19 by trying, and how
  many tries per second veil makes on the 2048-bit clock;
- `referee.py`: veil's big numbers against Python's integers and
  `pow(a, e, m)` on 10,003 cases (add, sub, mul, divrem, powmod);
- one ffdhe2048 exchange (RFC 7919) with the book's two test keys, checked
  by openssl (`pkey -text` for the public keys, `pkeyutl -derive` for the
  shared secret);
- Alice (`veil dh connect`) and Bob (`veil dh listen`) agreeing on a key
  through the relay and sending one AES-GCM message each;
- the speed of one power on the 2048-bit clock against
  `openssl speed ffdh2048`.

```
bash code/ch06-diffie-hellman/run.sh
```

It needs Rust, python3, `xxd` and openssl 3 (Homebrew's `openssl@3` on a
Mac, apt's `openssl` on Linux). Scratch files go to `code/lab/out/ch06/`.
The relay listens on 127.0.0.1:7400 and Bob on 7401 (`RELAY_PORT` in
`code/lab/env.sh`). It exits non-zero if veil disagrees with Python, with
openssl, or with itself.

Keys: two test private keys made for the book with `veil keygen 32`. They
protect nothing. The relay run uses them so that every byte repeats; in real
use each side draws a fresh private key for every conversation. To follow
section 6.10 by hand, write them in the workspace folder (`code/veil`):

```
echo 712c333ea888bf0c974a0cfd523d6fc51dfbe1717e4b2d065560b399bf0aebd9 \
  | xxd -r -p > alice.key
echo c64209c2af3a5f4582e8ac850b0bee39eed4f9b48a7e9dadcd504f1598112cf8 \
  | xxd -r -p > bob.key
```

The opening's `key.bin` is chapter 3's test key
(`6b9b22dcd216cbde8d7b2a2845220d6b`) and `guess.key` the same bytes ending
in `6c`.
