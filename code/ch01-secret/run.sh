#!/usr/bin/env bash
# Chapter 1, every run in the text: the relay printing a login in the clear,
# a key from the OS, the same login encrypted, the pad's "any message fits",
# and the reused key broken by crib dragging. Writes results/raw/ch01-*-mac.txt
# (or -linux.txt) and exits non-zero if a recovered message is wrong.
#   bash code/ch01-secret/run.sh
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch01
R=$RESULTS/raw
rm -rf "$O" && mkdir -p "$O" "$R"
BIN=$BOOK/code/veil/target/debug
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2)
VEIL=$BIN/veil
LISTEN=$RELAY_PORT
BOB=$((RELAY_PORT + 1))

# OpenBSD nc on Linux keeps the connection open after its input ends unless
# given -N; macOS nc closes it by itself.
NC_SEND=(nc)
if nc -h 2>&1 | grep -q -- '-N[[:space:]]*Shutdown'; then NC_SEND=(nc -N); fi

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version); $(date -u +%Y-%m-%d)"
}

# A test key, made once for the book from /dev/urandom and fixed here so the
# ciphertexts in the chapter repeat byte for byte. It protects nothing.
KEY_HEX=6b9b22dcd216cbde8d7b2a2845220d6bf6c119c98b1669d9e244a844792f09c5
KEY_HEX+=5a1f20e0ef00a56071ce3737329073f6744f8d1e1129dde3136eca16123bdb09
hex_to_file() { printf "$(echo "$1" | sed 's/../\\x&/g')" > "$2"; }
hex_to_file "$KEY_HEX" "$O/key.bin"

LOGIN=$'user alice\npassword tulip-river-42\n'
M1='Meet me at the north gate of the park at nine tonight.'
M2='The password for the office wifi is purple-otter-47.'

cd "$O"
"$BIN/relay" "$LISTEN" "$BOB" > relay.txt 2>&1 &
RELAY=$!
trap 'kill $RELAY 2>/dev/null || true' EXIT
sleep 0.5

# send DATA_FILE BOB_OUT [BOB_FILTER...]: Bob listens, Alice sends one
# message through the relay, wait until Bob has it all.
send() {
  local data=$1 bob_out=$2; shift 2
  nc -l -d "$BOB" > "$bob_out.raw" &
  local bob=$!
  sleep 0.3
  "${NC_SEND[@]}" 127.0.0.1 "$LISTEN" < "$data"
  wait $bob
  if [ $# -gt 0 ]; then "$@" < "$bob_out.raw" > "$bob_out"; else
    cp "$bob_out.raw" "$bob_out"; fi
  sleep 0.2
}

# 1. In the clear.
printf '%s' "$LOGIN" > login.txt
send login.txt bob-1.txt
# 2. Encrypted with the fixed key; Bob decrypts.
"$VEIL" encrypt key.bin < login.txt > login.enc
send login.enc bob-2.txt "$VEIL" decrypt key.bin
cmp -s login.txt bob-2.txt || { echo "FAIL: Bob's decryption differs"; exit 1; }
# 3. The wall: two messages, one key.
printf '%s' "$M1" | "$VEIL" encrypt key.bin > m1.enc
printf '%s' "$M2" | "$VEIL" encrypt key.bin > m2.enc
send m1.enc bob-3.txt
send m2.enc bob-4.txt
kill $RELAY; wait $RELAY 2>/dev/null || true

{
  header "The relay (chapter 1, sections 1.1 and 1.5)"
  echo "## Bob: nc -l $BOB ; Alice: printf ... | nc 127.0.0.1 $LISTEN"
  echo "## the relay's terminal:"
  cat relay.txt
  echo "## Bob's terminal, connection 1:"; cat bob-1.txt
  echo "## Bob's terminal, connection 2 (nc -l $BOB | veil decrypt key.bin):"
  cat bob-2.txt
} > "$R/ch01-relay-$M.txt"

{
  header "Keys from the OS (section 1.4). Random on purpose: these differ" \
         "on every run"
  for i in first second; do
    mkdir -p "$i" && (cd "$i" && "$VEIL" keygen 64 key.bin)
    echo "## veil keygen 64 key.bin && xxd key.bin | head -2 ($i time)"
    xxd "$i/key.bin" | head -2
  done
  echo "## the fixed test key the rest of the run uses (xxd key.bin):"
  xxd key.bin
  echo "## veil --version"; "$VEIL" --version
  echo "## a key shorter than the message:"
  head -c 10 key.bin > short.bin
  "$VEIL" encrypt short.bin < login.txt 2>&1 || echo "(exit status $?)"
} > "$R/ch01-keys-$M.txt"

# Shannon's point, made concrete: for the ciphertext Eve saw, every other
# message of the same length has a key that turns it into that message.
{
  header "Every message fits (section 1.3)"
  echo "## login.enc, what Eve saw (xxd):"; xxd login.enc
  OTHER=$'user carol\npassword 00000000000000\n'
  printf '%s' "$OTHER" > other.txt
  "$VEIL" encrypt login.enc < other.txt > other-key.bin
  echo "## the key that would turn login.enc into another message (xxd):"
  xxd other-key.bin
  echo "## veil decrypt other-key.bin < login.enc:"
  "$VEIL" decrypt other-key.bin < login.enc
} > "$R/ch01-anymessage-$M.txt"

CD=$BIN/cribdrag
{
  header "Two messages, one key: crib dragging (section 1.6)"
  echo "## m1 (Alice's first message, 54 bytes): $M1"
  echo "## m2 (Alice's second message, 52 bytes): $M2"
  echo "## capture-3.bin and capture-4.bin, as the relay saved them (xxd):"
  xxd capture-3.bin; xxd capture-4.bin
  echo "## cribdrag capture-3.bin capture-4.bin \" the \""
  "$CD" capture-3.bin capture-4.bin " the "
  for g in "password for:4" "Meet me at the north :0" \
           "The password for the office wifi is :0" \
           "Meet me at the north gate of the park at nine tonight.:0"; do
    echo "## cribdrag capture-3.bin capture-4.bin \"${g%:*}\" ${g##*:}"
    "$CD" capture-3.bin capture-4.bin "${g%:*}" "${g##*:}"
  done
  echo "## the key, recovered: veil encrypt capture-3.bin < m1 | xxd"
  printf '%s' "$M1" | "$VEIL" encrypt capture-3.bin > eve-key.bin
  xxd eve-key.bin
} > "$R/ch01-cribdrag-$M.txt"

# Referees: the last guess must give m2 exactly, the key Eve rebuilt must be
# the real key's first 54 bytes, and m1 the bytes the relay saw.
want="at 0: \"$M2\""
got=$("$CD" capture-3.bin capture-4.bin "$M1" 0)
[ "$got" = "$want" ] || { echo "FAIL: crib drag gave $got"; exit 1; }
head -c 54 key.bin | cmp -s - eve-key.bin || { echo "FAIL: key"; exit 1; }
cmp -s capture-3.bin m1.enc || { echo "FAIL: capture 3"; exit 1; }

(cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1) \
  | { header "cargo test (veil 0.1.0)"; cat; } > "$R/ch01-tests-$M.txt"
grep -q "6 passed" "$R/ch01-tests-$M.txt" || { echo "FAIL: tests"; exit 1; }

echo "ch01: all runs match (results/raw/ch01-*-$M.txt)"
