# Chapter 4: Fingerprints: SHA-256 and HMAC

The chapter's runs, repeated by one script:

    bash code/ch04-hash/run.sh

It builds veil (code/veil) and checks:

- `veil sha256` and `veil sha384` against FIPS 180-2's printed test values
  ("abc", the two-block messages, a million "a"), `shasum` (or `sha256sum`
  and `sha384sum` on Linux) and openssl;
- the length extension: `lenext` forges a tag for `to=bob&amount=100` +
  glue + `&amount=900` from a SHA-256(key || message) tag, without the key,
  and Bob's own hash of the forged message equals it; the same trick against
  an HMAC tag fails;
- `veil hmac sha256` and `veil hmac sha384` against RFC 4231 test cases 1-4
  and `openssl dgst -mac HMAC`;
- Bob checking an HMAC tag through the relay (127.0.0.1:7400 in front of a
  `nc -l 7401`): the message passes unchanged, and Mallory's flip of byte 15
  (`relay --xor 15:08`) is refused with "tag does not match";
- the speed of veil's SHA-256 (`--example sha256_speed`) against
  `openssl speed -evp sha256`, and `cargo test`.

Keys are fixed test keys (in run.sh), so every byte repeats. Scratch files
go to code/lab/out/ch04/; the outputs the chapter quotes go to
results/raw/ch04-*-mac.txt (or -linux.txt).
