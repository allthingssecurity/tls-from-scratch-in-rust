#!/usr/bin/env bash
# Chapter 6, every run in the text: the tiny clocks by veil's calculator,
# Eve's search on the 23-hour clock and her rate on the 2048-bit clock,
# veil's big numbers against Python on thousands of cases, one ffdhe2048
# exchange checked by openssl, Alice and Bob agreeing on a key through the
# relay and sealing a message each, and the speed against openssl. Writes
# results/raw/ch06-*-mac.txt (or -linux.txt) and exits non-zero if a
# referee disagrees.
#   bash code/ch06-diffie-hellman/run.sh
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch06
R=$RESULTS/raw
rm -rf "$O" && mkdir -p "$O" "$R"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2 &&
  nice -n 19 cargo build -q -j 2 --release --bins --examples)
BIN=$BOOK/code/veil/target/release
VEIL=$BIN/veil
LISTEN=$RELAY_PORT
BOB=$((RELAY_PORT + 1))

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version); $(date -u +%Y-%m-%d)"
}
fail() { echo "FAIL: $*"; exit 1; }
cd "$O"

# The book's two test private keys: 32 bytes each, made once with
# `veil keygen 32` and fixed here so every byte of the chapter repeats.
ALICE=712c333ea888bf0c974a0cfd523d6fc51dfbe1717e4b2d065560b399bf0aebd9
BOB_KEY=c64209c2af3a5f4582e8ac850b0bee39eed4f9b48a7e9dadcd504f1598112cf8
echo $ALICE | xxd -r -p > alice.key
echo $BOB_KEY | xxd -r -p > bob.key

# --- 0. The wall: GCM needs the key both sides share. Bob, with a key one
# byte away from Alice's, is refused like Mallory (the chapter's opening) ---
echo 6b9b22dcd216cbde8d7b2a2845220d6b | xxd -r -p > key.bin  # ch03's test key
echo 6b9b22dcd216cbde8d7b2a2845220d6c | xxd -r -p > guess.key
N1=000000000000000000000001
MSG='Meet me at the north gate of the park at nine tonight.'
{
  header "The wall: a key both sides must already share (opening)"
  echo "## key.bin: 6b9b22dcd216cbde8d7b2a2845220d6b (a test key)"
  echo "## guess.key: 6b9b22dcd216cbde8d7b2a2845220d6c (one byte off)"
  echo "## printf '%s' '$MSG' | veil gcm seal key.bin $N1 |"
  echo "##   veil gcm open guess.key $N1"
  printf '%s' "$MSG" | "$VEIL" gcm seal key.bin $N1 \
    | "$VEIL" gcm open guess.key $N1 2>&1 && fail "wrong key opened"
  echo "## the same, opened with key.bin:"
  printf '%s' "$MSG" | "$VEIL" gcm seal key.bin $N1 \
    | "$VEIL" gcm open key.bin $N1; echo
} > "$R/ch06-wall-$M.txt"

# --- 1. The tiny clocks, by veil's calculator (sections 6.2 to 6.6) ---
{
  header "Tiny clocks with veil calc"
  echo "## the 7-hour clock: a * b mod 7 for a, b = 1..6 (veil calc: divrem)"
  for a in 1 2 3 4 5 6; do
    row=""
    for b in 1 2 3 4 5 6; do
      r=$(echo "divrem $((a * b)) 7" | "$VEIL" calc | cut -d' ' -f2)
      row="$row $r"
    done
    echo "  $a *:$row"
  done
  echo "## powers of 3 and of 2 on the 7-hour clock, x = 1..6"
  for g in 3 2; do
    echo "  $g^x:$(for x in 1 2 3 4 5 6; do echo "powmod $g $x 7"; done \
      | "$VEIL" calc | tr '\n' ' ')"
  done
  echo "## powers of 5 on the 23-hour clock, x = 1..22"
  echo "  5^x: $(for x in $(seq 1 22); do echo "powmod 5 $x 23"; done \
    | "$VEIL" calc | tr '\n' ' ')"
  echo "## printf 'powmod 5 13 23\\n...' | veil calc"
  printf '%s\n' "powmod 5 13 23" "powmod 5 6 23" "powmod 5 15 23" \
    "powmod 19 6 23" "powmod 8 15 23" "divrem 152 23" "powmod 22 2 23" \
    | tee calc-in.txt | "$VEIL" calc > calc-out.txt
  paste -d'=' calc-in.txt calc-out.txt | sed 's/=/  ->  /'
} > "$R/ch06-tiny-$M.txt"
[ "$(tr '\n' ' ' < calc-out.txt)" = "21 8 19 2 2 6 14 1 " ] \
  || fail "tiny clock: $(tr '\n' ' ' < calc-out.txt)"

# --- 2. Eve's search: the 23-hour clock, and her rate at 2048 bits ---
{
  header "Eve tries every x (section 6.5), --release"
  echo "## cargo run --release --example dlog"
  "$BIN/examples/dlog"
} > "$R/ch06-dlog-$M.txt"
grep -q "for x = 15" "$R/ch06-dlog-$M.txt" || fail "dlog"

# --- 3. Python, the referee, on thousands of cases (section 6.8) ---
{
  header "veil's big numbers against Python (section 6.8), --release"
  echo "## python3 ../ch06-diffie-hellman/referee.py"
  python3 "$BOOK/code/ch06-diffie-hellman/referee.py" "$VEIL"
} > "$R/ch06-referee-$M.txt" || fail "referee: see $R/ch06-referee-$M.txt"

# --- 4. One ffdhe2048 exchange, checked by openssl (section 6.9) ---
# openssl reads private keys in its own file format (PKCS #8), so the script
# writes the two fixed private numbers in that format with asn1parse.
P=$(sed -n '/^const FFDHE2048_P/,/";/p' \
  "$BOOK/code/veil/veil/src/dh.rs" | grep -o '[0-9A-F]\{8\}' | tr -d '\n')
[ ${#P} = 512 ] || fail "p from dh.rs"
for who in alice bob; do
  if [ $who = alice ]; then X=$ALICE; else X=$BOB_KEY; fi
  cat > $who.cnf <<EOF
asn1=SEQUENCE:pkcs8
[pkcs8]
version=INTEGER:0
alg=SEQUENCE:alg
key=OCTWRAP,INTEGER:0x$X
[alg]
oid=OID:dhKeyAgreement
params=SEQUENCE:dhparams
[dhparams]
p=INTEGER:0x$P
g=INTEGER:2
EOF
  "$OPENSSL" asn1parse -genconf $who.cnf -out $who.der -noout
  "$OPENSSL" pkey -inform DER -in $who.der -pubout -out $who.pub.pem
  "$OPENSSL" pkey -inform DER -in $who.der -text -noout > $who.txt
done
pub_hex() {  # the public-key: lines of openssl pkey -text, as plain hex
  sed -n '/^public-key:/,/^[A-Z]/p' "$1" | grep '^ ' | tr -d ' :\n'
}
same() { python3 -c "import sys; sys.exit(int('$1',16) != int('$2',16))"; }
VA=$("$VEIL" dh public alice.key)
VB=$("$VEIL" dh public bob.key)
OA=$(pub_hex alice.txt)
OB=$(pub_hex bob.txt)
same "$VA" "$OA" || fail "Alice's public key differs from openssl's"
same "$VB" "$OB" || fail "Bob's public key differs from openssl's"
"$OPENSSL" pkeyutl -derive -inkey alice.der -keyform DER \
  -peerkey bob.pub.pem -out alice-openssl.secret
"$OPENSSL" pkeyutl -derive -inkey bob.der -keyform DER \
  -peerkey alice.pub.pem -out bob-openssl.secret
SA=$("$VEIL" dh secret alice.key "$VB")
SB=$("$VEIL" dh secret bob.key "$VA")
SO=$(xxd -p alice-openssl.secret | tr -d '\n')
[ "$SA" = "$SB" ] || fail "veil: Alice and Bob differ"
same "$SA" "$SO" || fail "openssl's shared secret differs"
cmp -s alice-openssl.secret bob-openssl.secret || fail "openssl: A and B"
"$OPENSSL" genpkey -algorithm DH -pkeyopt group:ffdhe2048 \
  -out random.pem 2> /dev/null
RBITS=$("$OPENSSL" pkey -in random.pem -text -noout \
  | sed -n '/^private-key:/,/^public-key:/p' | grep '^ ' | tr -d ' :\n' \
  | python3 -c "import sys; print(int(sys.stdin.read(), 16).bit_length())")
{
  header "One ffdhe2048 exchange: veil and openssl (section 6.9)"
  echo "## \$OPENSSL version: $("$OPENSSL" version)"
  echo "## Alice's private key (test key, 32 bytes): $ALICE"
  echo "## Bob's private key (test key, 32 bytes):   $BOB_KEY"
  echo "## veil dh public alice.key"
  echo "$VA" | fold -w 64
  echo "## openssl pkey -text, Alice's key: the lines after GROUP and" \
       "public-key"
  grep '^GROUP' alice.txt
  sed -n '/^public-key:/,/^[A-Z]/p' alice.txt | sed -n '1,4p'
  echo "    ..."
  echo "## veil dh public bob.key (first 64 hex digits): ${VB:0:64}"
  echo "## openssl, Bob's public key (first line):" \
       "$(sed -n '/^public-key:/{n;p;}' bob.txt)"
  echo "## veil dh secret alice.key <Bob's public key>"
  echo "$SA" | fold -w 64
  echo "## veil dh secret bob.key <Alice's public key>: the same: yes"
  echo "## openssl pkeyutl -derive -inkey alice.der -peerkey bob.pub.pem" \
       "| xxd -p"
  xxd -p alice-openssl.secret
  echo "## openssl, from Bob's side: the same bytes: yes"
  echo "## openssl genpkey -algorithm DH -pkeyopt group:ffdhe2048:" \
       "its private key has $RBITS bits (random, at most 225)"
} > "$R/ch06-openssl-$M.txt"

# --- 5. Strangers through the relay: Alice and Bob agree on a key, Eve
# (the relay) prints every byte, then each side sends one sealed message ---
MA='Meet me at the north gate of the park at nine tonight.'
MB='See you there. Bob'
"$BIN/relay" "$LISTEN" "$BOB" > relay.txt 2>&1 &
RELAY=$!
trap 'kill $RELAY 2>/dev/null || true' EXIT
sleep 0.5
printf '%s' "$MB" | "$VEIL" dh listen "$BOB" bob.key > bob.txt 2>&1 &
BOBPID=$!
sleep 0.3
printf '%s' "$MA" | "$VEIL" dh connect "$LISTEN" alice.key > alice.txt 2>&1
wait $BOBPID
sleep 0.2
kill $RELAY; wait $RELAY 2>/dev/null || true
{
  header "Two strangers through the relay (section 6.10)"
  echo "## Bob: printf '%s' '$MB' | veil dh listen $BOB bob.key"
  cat bob.txt
  echo "## Alice: printf '%s' '$MA' | veil dh connect $LISTEN alice.key"
  cat alice.txt
  echo "## the relay (Eve): relay $LISTEN $BOB"
  cat relay.txt
  echo "## capture-1.bin, all Alice sent: $(wc -c < capture-1.bin | tr -d ' ')" \
       "bytes"
} > "$R/ch06-relay-$M.txt"
grep -q "Bob says: \"$MB\"" alice.txt || fail "Alice did not read Bob"
grep -q "Alice says: \"$MA\"" bob.txt || fail "Bob did not read Alice"
grep -q "${SA:0:16}" alice.txt || fail "the relay exchange's secret"

# --- 6. Speed: veil's power on the 2048-bit clock against openssl's ---
speed() {  # 5 runs of openssl speed ffdh2048, 1 s each
  local i
  for i in 1 2 3 4 5; do
    "$OPENSSL" speed -seconds 1 ffdh2048 2>/dev/null \
      | awk '/bits ffdh/ {print $NF}'
  done | sort -n | awk '{v[NR] = $1}
    END {printf "median %.1f per second (min %.1f, max %.1f)\n", v[3], v[1],
         v[5]}'
}
{
  header "A power on the 2048-bit clock, --release (section 6.11)"
  echo "## $(sysctl -n machdep.cpu.brand_string 2>/dev/null \
            || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | grep . \
            || echo "$(uname -m), $(nproc) CPUs")"   # Arm Linux: no model name
  echo "## cargo run --release --example modpow_speed"
  "$BIN/examples/modpow_speed"
  echo "## openssl speed -seconds 1 ffdh2048 (one shared secret per op)," \
       "5 runs:"
  echo "  $(speed)"
} > "$R/ch06-speed-$M.txt"

(cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1) \
  | { header "cargo test ($("$VEIL" --version))"; cat; } \
  > "$R/ch06-tests-$M.txt"
grep -q "44 passed" "$R/ch06-tests-$M.txt" || fail "tests"
[ "$("$VEIL" --version)" = "veil 0.6.0" ] || fail "version"

echo "ch06: all runs match (results/raw/ch06-*-$M.txt)"
