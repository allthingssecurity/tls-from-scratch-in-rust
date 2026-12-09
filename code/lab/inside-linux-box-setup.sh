#!/bin/sh
# Runs inside the Linux box (linux-box.sh create|setup): the tools a reader on
# Ubuntu 24.04 installs, and nothing else. Safe to repeat.
set -e
sudo apt-get update -q
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
  openssl curl ca-certificates build-essential git python3 xxd \
  netcat-openbsd unzip
if [ ! -x "$HOME/.cargo/bin/rustup" ]; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
    sh -s -- -y -q --profile minimal --default-toolchain "$RUST"
fi
. "$HOME/.cargo/env"
rustup toolchain install "$RUST" --profile minimal -c rustfmt -c clippy
# The versions the chapters' "Tested on" lists quote for Linux:
. /etc/os-release && echo "os: $PRETTY_NAME ($(uname -m))"
echo "openssl: $(openssl version) ($(command -v openssl))"
echo "curl: $(curl -V | head -1)"
echo "trust store: /etc/ssl/certs/ca-certificates.crt," \
  "$(grep -c 'BEGIN CERTIFICATE' /etc/ssl/certs/ca-certificates.crt) certificates"
echo "rust: $(rustc +"$RUST" --version)"
echo "python: $(python3 --version)"
