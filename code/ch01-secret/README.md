# Chapter 1: Anyone can read it

The chapter's runs, repeated by one script:

    bash code/ch01-secret/run.sh

It builds veil (code/veil), starts the relay on 127.0.0.1:7400 in front of a
`nc -l 7401` that plays Bob, and sends four messages through it with `nc`:
a login in the clear, the same login encrypted with `veil encrypt`, and two
sentences encrypted with the same key. Then it breaks the reused key with
`cribdrag` and checks that the recovered message and key are the real ones.

The key is a fixed test key (in run.sh), so every ciphertext repeats byte for
byte; only the two `veil keygen` keys are random, on purpose. Scratch files go
to code/lab/out/ch01/; the outputs the chapter quotes go to
results/raw/ch01-*-mac.txt (or -linux.txt).

The chapter itself needs none of this: a reader follows it with Rust, `nc`
and `xxd`.
