# Chapter 9: Certificates and chains of trust

`run.sh` reproduces every run in chapter 9 and saves the output in
`results/raw/ch09-*-mac.txt` (or `-linux.txt`):

- DER by hand: an INTEGER, a SEQUENCE and two OIDs read by `veil der` and
  by `openssl asn1parse` (`ch09-tiny`);
- github.com's certificate read by `veil der` and `veil cert show`, next to
  `openssl asn1parse` and `openssl x509 -text` (`ch09-show`);
- the chains of example.com, cloudflare.com, www.google.com and github.com
  (each site asked twice: openssl's default offer, which gets an ECDSA
  chain, and an RSA-only offer), checked by `veil verify-chain` and by
  `openssl verify` at 2026-12-09, plus one RSA-PSS certificate made by
  openssl (`ch09-chains`);
- three failures on purpose: the wrong name, an expired certificate, a
  changed signature byte, each refused by veil and by openssl
  (`ch09-failures`);
- P-256 keys in PEM, "EC PRIVATE KEY" and openssl's "PRIVATE KEY", read by
  `veil key show` (`ch09-keys`);
- veil as a certificate authority: `veil ca root` and `veil ca issue` for
  localhost, checked by `openssl verify` and `openssl x509 -text`
  (`ch09-ca`, `ch09-ourcerts`);
- `cargo test` (`ch09-tests`).

```
bash code/ch09-certificates/run.sh            # offline: the saved chains
FETCH=1 bash code/ch09-certificates/run.sh    # fetch the four chains again
```

It needs Rust, python3, `xxd` and openssl 3 (Homebrew's `openssl@3` on a
Mac, apt's `openssl` on Linux). Scratch files go to `code/lab/out/ch09/`.

**The chains.** veil cannot talk to a website yet, so openssl fetches each
site's chain once (`openssl s_client -showcerts`, 15 seconds at most per
site) and `run.sh` keeps them in `results/raw/ch09-chains/`, the date of
the fetch in each file's first line. Every later run uses the saved files,
so the chapter's outputs repeat without the network, and every check runs
at the fixed date 2026-12-09 (`FIXED_NOW` in `code/lab/env.sh`). Fetched
again, the chains will differ: sites renew their certificates every few
months.

**The roots.** On a Mac, `run.sh` exports the system's roots with
`security find-certificate -a -p
/System/Library/Keychains/SystemRootCertificates.keychain` (151 on
2026-12-09); on Linux it reads `/etc/ssl/certs/ca-certificates.crt`.

**Following the chapter by hand.** The chapter's commands run in the
workspace folder, `code/veil`. Copy the saved chains and the roots there
first:

```
cp ../../results/raw/ch09-chains/*.pem .
security find-certificate -a -p \
  /System/Library/Keychains/SystemRootCertificates.keychain > roots.pem
```

(on Linux: `cp /etc/ssl/certs/ca-certificates.crt roots.pem`).

**Keys.** `veil ca root` and `veil ca issue` make a random P-256 key when
the key file does not exist yet. `run.sh` writes the book's two fixed test
keys first, so the certificates' bytes repeat on any machine:

```
cargo run -q --bin veil -- ca key ourroot.key \
  5e2bb27e7431dd82420c6f7bb2938d8ba49d1ccb87899af535ba39d08492079c
cargo run -q --bin veil -- ca key localhost.key \
  ab749776bce3bb3d77ba31bc5f420a5adfa0c32b94cf4a6aa69dc00aa97e7c3e
```

They protect nothing. `localhost.pem` is valid for 90 days from
2026-12-09; after 2027-03-09 check it with `openssl verify -attime
1796774400 ...`, as `run.sh` does.
