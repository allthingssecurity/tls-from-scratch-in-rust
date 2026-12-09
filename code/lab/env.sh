# Settings shared by the lab scripts and the chapters' run.sh files. Every
# value can be overridden from the environment, so you never need to edit this
# file:
#   BOX_MEMORY=6 ./linux-box.sh create
# Nothing here is secret. Chapter 1 needs none of this (WRITERS.md): a reader
# there has only Rust and a terminal.

# The book's root, whichever folder a script is called from.
BOOK=${BOOK:-$(cd "$(dirname "$0")/../.." && pwd)}
RESULTS=${RESULTS:-$BOOK/results}
CACHE=${CACHE:-$BOOK/code/lab/cache}     # downloaded test vector files, real sites' certificates (not in git)
OUT=${OUT:-$BOOK/code/lab/out}           # scratch files made by run.sh (not in git)

# --- Pinned versions ---
# Mac values from results/raw/lab-probe-mac.txt (2026-12-09). Fill them in from
# that file, never from memory, and quote the same versions in "Tested on".
RUST=${RUST:-1.100.1}                    # same as code/veil/rust-toolchain.toml (stable)
LIMA_VERSION=${LIMA_VERSION:-2.2.0}
# The referee: OpenSSL 3 from Homebrew (keg-only openssl@3, 3.6.2). Never
# /usr/bin/openssl (LibreSSL 3.3.6: no TLS 1.3 s_server, no -keylogfile).
# Note: the `openssl` first on the Mac's PATH is Homebrew's openssl@4 (4.1.0);
# the book pins 3.x because Ubuntu 24.04's apt has 3.0.
if [ -z "$OPENSSL" ]; then
  if command -v brew >/dev/null 2>&1 && [ -x "$(brew --prefix openssl@3 2>/dev/null)/bin/openssl" ]; then
    OPENSSL=$(brew --prefix openssl@3)/bin/openssl
  else
    OPENSSL=$(command -v openssl || echo openssl)   # Linux: apt's openssl
  fi
fi
OPENSSL_VERSION_MAC=${OPENSSL_VERSION_MAC:-3.6.2}   # "OpenSSL 3.6.2 7 Apr 2026", Homebrew openssl@3
OPENSSL_MIN=${OPENSSL_MIN:-3.0}                     # the oldest OpenSSL the book promises to work with
CURL=${CURL:-curl}
CURL_VERSION_MAC=${CURL_VERSION_MAC:-8.7.1}         # /usr/bin/curl: libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6
# The Linux box takes openssl and curl from Ubuntu 24.04's apt; linux-box.sh
# create prints the versions it got, and the first verifier records them here.
OPENSSL_VERSION_LINUX=${OPENSSL_VERSION_LINUX:-3.0.13}
CURL_VERSION_LINUX=${CURL_VERSION_LINUX:-8.5.0}

# --- Trust stores (chapters 9 and 11) ---
# Mac: 151 roots on 2026-12-09, exported as PEM with
#   security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain
MAC_ROOTS_KEYCHAIN=${MAC_ROOTS_KEYCHAIN:-/System/Library/Keychains/SystemRootCertificates.keychain}
LINUX_ROOTS=${LINUX_ROOTS:-/etc/ssl/certs/ca-certificates.crt}   # apt's ca-certificates
ROOTS_PEM=${ROOTS_PEM:-$CACHE/roots.pem}                         # where run.sh writes the exported roots

# --- The real sites (chapters 9 and 11). What each served on 2026-12-09 is in
# results/raw/lab-probe-mac.txt. They change over time. ---
REAL_SITES=${REAL_SITES:-"example.com cloudflare.com www.google.com github.com"}

# --- What veil speaks (OUTLINE.md, Decisions) ---
SUITE=${SUITE:-TLS_AES_128_GCM_SHA256}
GROUP=${GROUP:-x25519}

# --- Test values: the official sources (checked reachable 2026-12-09) ---
# AES: FIPS-197 (2023 update), Appendix A (key expansion) and C (AES-128 example)
FIPS197=${FIPS197:-https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf}
# AES known answers (NIST CAVP): KAT_AES.zip
CAVP_AES=${CAVP_AES:-https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/KAT_AES.zip}
# CTR: SP 800-38A, Appendix F.5 (CTR-AES128), and NIST's worked example
SP800_38A=${SP800_38A:-https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf}
NIST_CTR_EXAMPLE=${NIST_CTR_EXAMPLE:-https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CTR.pdf}
# GCM: SP 800-38D (the specification; it has no test values), NIST's worked
# example, and the CAVP test vectors
SP800_38D=${SP800_38D:-https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf}
NIST_GCM_EXAMPLE=${NIST_GCM_EXAMPLE:-https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf}
CAVP_GCM=${CAVP_GCM:-https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip}
# SHA-256: FIPS 180-4, NIST's worked example ("abc" and the 448-bit message),
# and the CAVP byte-oriented test vectors
FIPS180_4=${FIPS180_4:-https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf}
NIST_SHA256_EXAMPLE=${NIST_SHA256_EXAMPLE:-https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA256.pdf}
CAVP_SHA=${CAVP_SHA:-https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip}
NIST_EXAMPLES=${NIST_EXAMPLES:-https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values}
# HMAC: RFC 4231 (HMAC-SHA-256 test cases 1-7); the construction is RFC 2104
RFC4231=${RFC4231:-https://www.rfc-editor.org/rfc/rfc4231}
RFC2104=${RFC2104:-https://www.rfc-editor.org/rfc/rfc2104}
# HKDF: RFC 5869, Appendix A (test cases 1-3 are SHA-256)
RFC5869=${RFC5869:-https://www.rfc-editor.org/rfc/rfc5869}
# Diffie-Hellman groups: RFC 7919 (ffdhe2048)
RFC7919=${RFC7919:-https://www.rfc-editor.org/rfc/rfc7919}
# X25519: RFC 7748, section 5.2 (test vectors) and 6.1 (Alice and Bob)
RFC7748=${RFC7748:-https://www.rfc-editor.org/rfc/rfc7748}
# RSA: RFC 8017 (PKCS #1 v2.2: v1.5 signatures and PSS)
RFC8017=${RFC8017:-https://www.rfc-editor.org/rfc/rfc8017}
# ECDSA with deterministic nonces: RFC 6979, Appendix A.2.5 (P-256)
RFC6979=${RFC6979:-https://www.rfc-editor.org/rfc/rfc6979}
# Certificates: RFC 5280 (X.509 profile)
RFC5280=${RFC5280:-https://www.rfc-editor.org/rfc/rfc5280}
# TLS 1.3: RFC 8446, and RFC 8448's example handshakes (section 3: a simple 1-RTT handshake)
RFC8446=${RFC8446:-https://www.rfc-editor.org/rfc/rfc8446}
RFC8448=${RFC8448:-https://www.rfc-editor.org/rfc/rfc8448}
# Optional extra referee for edge cases (malformed signatures, bad points):
WYCHEPROOF=${WYCHEPROOF:-https://github.com/C2SP/wycheproof}

# --- Fixed values: every run.sh uses these, so every byte in the book repeats
# on any machine (WRITERS.md, veil: the design). Test keys only. ---
FIXED_NOW=${FIXED_NOW:-20261209000000Z}  # "now" for certificate dates (UTCTime/GeneralizedTime)
RELAY_PORT=${RELAY_PORT:-7400}           # the relay listens here (127.0.0.1)
SERVER_PORT=${SERVER_PORT:-8443}         # veil's and openssl s_server's HTTPS server (127.0.0.1)

# --- The Linux box: a small Lima VM standing in for a reader's Linux machine ---
LIMACTL=${LIMACTL:-$(command -v limactl || echo limactl)}
BOX=${BOX:-veil-linux}
BOX_CPUS=${BOX_CPUS:-2}
BOX_MEMORY=${BOX_MEMORY:-4}              # GiB
BOX_DISK=${BOX_DISK:-10}                 # GiB
BOX_TEMPLATE=${BOX_TEMPLATE:-template:ubuntu-24.04}
