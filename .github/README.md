# TLS from Scratch in Rust: the code

This is the code for the book **[TLS from Scratch in Rust](https://leanpub.com/tlsfromscratchinrust)**.
The book builds `veil`, a TLS 1.3 library in Rust with no cryptography crates: AES, counter mode, SHA-256 and HMAC,
GCM, Diffie-Hellman, X25519 and P-256, RSA and ECDSA signatures, X.509 certificates checked up to the machine's
trusted roots, the TLS 1.3 handshake, an HTTPS client and server, and the attacks the protocol is built to stop.
The referees are the official test vectors, RFC 8448's example handshake, openssl, curl, a headless Chrome and real
websites.

veil is in `code/veil`. Each chapter's code is a git tag `chNN` (`ch01` to `ch12`), and each chapter has a folder
`code/chNN-*` with a README and a `run.sh` that builds veil, repeats every run in the chapter, and checks the
results. Every chapter ran on a Mac and on Linux; `results/raw/` holds the outputs the book quotes.

## Getting started

You need, on macOS or Linux:

- **Build tools with a C linker (`cc`)**: `xcode-select --install` on a Mac; `sudo apt install build-essential` on Ubuntu or Debian. Without them every build stops with ``linker `cc` not found``.
- **git**: comes with the Mac's Command Line Tools; `sudo apt install git` on Linux.
- **Rust through rustup**: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh` (https://rustup.rs), then open a new terminal.
- **`nc` and `xxd`** for chapter 1 (they come with macOS and Ubuntu), and **OpenSSL 3** from chapter 2 (`brew install openssl@3` on a Mac; Linux's own openssl 3).

The book's "Before you start" section walks through each step from an empty machine. Then:

```
git clone https://github.com/allthingssecurity/tls-from-scratch-in-rust
cd tls-from-scratch-in-rust
git checkout ch01
bash code/ch01-secret/run.sh
```

`code/veil/rust-toolchain.toml` pins the Rust version, and rustup installs it the first time cargo runs. Each
chapter's README lists what its script needs beyond Rust (usually `nc`, `xxd`, python3, curl or openssl 3). The
later chapters talk to real websites; without the network those steps are skipped and the script says so.

## A warning

veil was written to teach how TLS works. It has not been reviewed for security, and chapter 12 shows timing leaks
it still has. Do not use it to protect real data.

## License

The code in this repository is under the MIT License (see `LICENSE`). The book's text is not part of this
repository and is not covered by it.
