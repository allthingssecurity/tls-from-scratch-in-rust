#!/bin/sh
# Builds veil the way every chapter must leave it: formatted, no warnings,
# clippy clean, tests passing. Niced, 2 jobs, so the Mac stays responsive.
#   sh code/tools/veil-check.sh
set -e
cd "$(dirname "$0")/../veil"
nice -n 19 cargo fmt --check
RUSTFLAGS="-D warnings" nice -n 19 cargo build -q -j 2
nice -n 19 cargo clippy -q -j 2 -- -D warnings
nice -n 19 cargo test -q -j 2
echo "veil: builds clean ($(rustc --version))"
