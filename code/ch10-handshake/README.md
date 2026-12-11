# Chapter 10: The TLS 1.3 handshake

`run.sh` reproduces every run in chapter 10 and saves the output in
`results/raw/ch10-*-mac.txt` (or `-linux.txt`):

- HKDF-SHA-256: RFC 5869's three SHA-256 test cases (appendix A.1 to A.3)
  through `veil hkdf extract` and `veil hkdf expand`, next to openssl's own
  HKDF (`openssl kdf`) (`ch10-hkdf`);
- RFC 8448 section 3 replayed through veil by the example `rfc8448`: every
  secret, key, IV, Finished value and sealed record, 41 values compared
  with the RFC's, the certificate checked on 2026-07-29 and 2026-12-09, and
  the RSA-PSS CertificateVerify; openssl checks the same certificate and
  signature (`ch10-rfc8448`);
- `openssl s_client -msg` against `openssl s_server` on localhost, and the
  ClientHello taken apart field by field by `dissect.py` (`ch10-capture`);
- `veil connect` against `openssl s_server -rev`, trusting chapter 9's root
  (`ch10-connect`), and the same with the system's roots, which ends in
  alert 48, unknown_ca, on both sides (`ch10-alert`);
- `cargo test` (`ch10-tests`).

```
bash code/ch10-handshake/run.sh
```

It needs Rust, python3 and openssl 3 (Homebrew's `openssl@3` on a Mac,
apt's `openssl` on Linux). The first run downloads RFC 5869 and RFC 8448
as text into `code/lab/cache/`. Scratch files go to `code/lab/out/ch10/`.

**The server.** `run.sh` starts `openssl s_server` on 127.0.0.1, port 8443
(`SERVER_PORT` in `code/lab/env.sh` to change it), for one connection only (`-naccept 1`). It refuses
to start if the port is taken, waits for the server's `ACCEPT` line rather
than probing the port (a probe would use up the one connection), and a
watchdog stops the server after 30 seconds whatever happens.

**The certificates.** `run.sh` makes chapter 9's root and localhost
certificate again with the book's two fixed test keys: the root dated
2026-12-09, as in chapter 9, and the localhost certificate dated today,
because `veil connect` checks a live server's dates against the clock and
chapter 9's ran out on 2027-03-09.

**Following the chapter by hand.** The chapter's commands run in the
workspace folder, `code/veil`, with `rfc8448.txt` (from
`code/lab/cache/`), chapter 9's `ourroot.pem`, `localhost.pem` and
`localhost.key`, and the system's roots in `roots.pem` (chapter 9's
README shows how). Start the server in one terminal:

```
openssl s_server -accept 127.0.0.1:8443 -tls1_3 -cert localhost.pem \
  -key localhost.key -rev
```

and connect from another:

```
printf 'Hello from veil\n' | cargo run -q --bin veil -- connect localhost:8443 ourroot.pem
```

`veil connect HOST:PORT ROOTSFILE --at TIME` checks the certificate's
dates at TIME (for example `20261209000000Z`) instead of now.
