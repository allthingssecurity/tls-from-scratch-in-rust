#!/usr/bin/env bash
# Chapter 4, every run in the text: SHA-256 and SHA-384 against the FIPS
# test values, shasum and openssl; a "hash of key plus message" tag forged
# by length extension; HMAC against RFC 4231 and openssl; Bob catching
# Mallory's "pay 900" through the relay with an HMAC tag; the speed against
# openssl. Writes results/raw/ch04-*-mac.txt (or -linux.txt) and exits
# non-zero if a referee disagrees.
#   bash code/ch04-hash/run.sh
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch04
R=$RESULTS/raw
rm -rf "$O" && mkdir -p "$O" "$R"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2)
BIN=$BOOK/code/veil/target/debug
VEIL=$BIN/veil
LISTEN=$RELAY_PORT
BOB=$((RELAY_PORT + 1))
NC_SEND=(nc)
if nc -h 2>&1 | grep -q -- '-N[[:space:]]*Shutdown'; then NC_SEND=(nc -N); fi
# shasum comes with macOS (perl); Linux has sha256sum and sha384sum
if command -v shasum >/dev/null; then SHA256=(shasum -a 256); SHA384=(shasum -a 384)
else SHA256=(sha256sum); SHA384=(sha384sum); fi

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version);" \
       "$("$OPENSSL" version | cut -d' ' -f1-2); $(date -u +%Y-%m-%d)"
}
hex_to_file() { printf "$(echo "$1" | sed 's/../\\x&/g')" > "$2"; }
fail() { echo "FAIL: $*"; exit 1; }
# referee: the first word of a line, so "digest  -" and "SHA2-256(stdin)= x"
# both reduce to the digest
first() { awk '{ if ($NF == "-") print $1; else print $NF }'; }
cd "$O"

# --- 1. The test values: FIPS 180-2 Appendix B (SHA-256), D (SHA-384) ---
B2='abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'
D2='abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno'
D2+='ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu'
printf abc > abc.txt
printf '%s' "$B2" > b2.txt
printf '%s' "$D2" > d2.txt
head -c 1000000 /dev/zero | tr '\0' a > million.txt
W256_abc=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
W256_b2=248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1
W256_million=cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0
W384_abc=cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed
W384_abc+=8086072ba1e7cc2358baeca134c825a7
W384_d2=09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712
W384_d2+=fcc7c71a557e2db966c3e9fa91746039
W384_million=9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b
W384_million+=07b8b3dc38ecc4ebae97ddd87f3d8985

# popcount of the XOR of two hex strings: how many bits differ
diffbits() {
  local a=$1 b=$2 n=0 i x
  for ((i = 0; i < ${#a}; i += 2)); do
    x=$(( 0x${a:i:2} ^ 0x${b:i:2} ))
    while ((x)); do n=$((n + (x & 1))); x=$((x >> 1)); done
  done
  echo $n
}

{
  header "SHA-256 and SHA-384 against FIPS 180-2 (sections 4.3 to 4.8)"
  echo "## the padded block for \"abc\" (xxd): abc, 80, zeros, the length 24"
  { cat abc.txt; printf '\x80'; head -c 52 /dev/zero; printf '\0\0\0\0\0\0\0\x18'; } | xxd
  for f in abc b2 million; do
    w=W256_$f; w=${!w}; f=$f.txt
    echo "## SHA-256 of $f ($(wc -c < $f | tr -d ' ') bytes)"
    v=$("$VEIL" sha256 < $f); s=$("${SHA256[@]}" < $f | first)
    o=$("$OPENSSL" dgst -sha256 < $f | first)
    echo "  FIPS:    $w"
    echo "  veil:    $v"
    echo "  shasum:  $s"
    echo "  openssl: $o"
    [ "$v" = "$w" ] && [ "$s" = "$v" ] && [ "$o" = "$v" ] \
      || fail "sha256 $f"
  done
  echo "## one letter changed: abc and abd"
  a=$(printf abc | "$VEIL" sha256); d=$(printf abd | "$VEIL" sha256)
  echo "  abc: $a"
  echo "  abd: $d"
  echo "  bits that differ: $(diffbits "$a" "$d") of 256"
  for f in abc d2 million; do
    w=W384_$f; w=${!w}; f=$f.txt
    echo "## SHA-384 of $f ($(wc -c < $f | tr -d ' ') bytes)"
    v=$("$VEIL" sha384 < $f); s=$("${SHA384[@]}" < $f | first)
    o=$("$OPENSSL" dgst -sha384 < $f | first)
    echo "  FIPS:    $w"
    echo "  veil:    $v"
    echo "  shasum:  $s"
    echo "  openssl: $o"
    [ "$v" = "$w" ] && [ "$s" = "$v" ] && [ "$o" = "$v" ] \
      || fail "sha384 $f"
  done
} > "$R/ch04-vectors-$M.txt"

# --- 2. The first seal, SHA-256(key || message), and length extension ---
printf 'k3y!s3cr3t!' > bob.key   # a test key for the demo: 11 bytes
printf 'to=bob&amount=100' > order.txt
LE=$BIN/lenext
{
  header "Length extension against SHA-256(key || message) (section 4.9)"
  echo "## Alice: cat bob.key order.txt | veil sha256   (her seal)"
  TAG=$(cat bob.key order.txt | "$VEIL" sha256)
  echo "$TAG"
  echo "## Mallory: lenext $TAG 11 'to=bob&amount=100' '&amount=900'"
  "$LE" "$TAG" 11 'to=bob&amount=100' '&amount=900' | tee eve.txt
  echo "## forged.bin (xxd):"; xxd forged.bin
  echo "## Bob: cat bob.key forged.bin | veil sha256"
  BOBS=$(cat bob.key forged.bin | "$VEIL" sha256); echo "$BOBS"
  echo "## Bob's parser, last amount wins:" \
       "$(grep -ao 'amount=[0-9]*' forged.bin | tail -1)"
  echo "## the same trick against an HMAC tag (section 4.10)"
  HTAG=$("$VEIL" hmac sha256 bob.key < order.txt)
  echo "## Alice: veil hmac sha256 bob.key < order.txt"; echo "$HTAG"
  "$LE" "$HTAG" 11 'to=bob&amount=100' '&amount=900' | tail -1 | tee eve2.txt
  echo "## Bob: veil hmac sha256 bob.key < forged.bin"
  "$VEIL" hmac sha256 bob.key < forged.bin | tee bob2.txt
} > "$R/ch04-lenext-$M.txt"
FT=$(sed -n 's/^forged tag: //p' eve.txt)
[ "$FT" = "$BOBS" ] || fail "length extension: $FT vs $BOBS"
[ "$FT" = 09cc51240404053d9fbfb37270179424fcb6c654aae3d9f7ca18787a16ace867 ] \
  || fail "forged tag differs from research/facts.md"
[ "$(sed 's/^forged tag: //' eve2.txt)" != "$(cat bob2.txt)" ] \
  || fail "HMAC was extended"

# --- 3. HMAC against RFC 4231 and openssl ---
DATA4=$(printf 'cd%.0s' $(seq 50))
DATA3=$(printf 'dd%.0s' $(seq 50))
CASES=(
  "1 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b 4869205468657265"
  "2 4a656665 7768617420646f2079612077616e7420666f72206e6f7468696e673f"
  "3 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa $DATA3"
  "4 0102030405060708090a0b0c0d0e0f10111213141516171819 $DATA4"
)
W1=b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
W2=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
W3=773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe
W4=82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b
X1=afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c
X1+=faea9ea9076ede7f4af152e8b2fa9cb6
X2=af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e
X2+=8e2240ca5e69e2c78b3239ecfab21649
X3=88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b
X3+=2a5ab39dc13814b94e3ab6e101a34f27
X4=3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e
X4+=6801dd23c4a7d679ccf8a386c674cffb
{
  header "HMAC against RFC 4231 test cases 1-4 and openssl (section 4.10)"
  for c in "${CASES[@]}"; do
    set -- $c
    hex_to_file "$2" k.bin; hex_to_file "$3" d.bin
    for h in sha256 sha384; do
      if [ $h = sha256 ]; then w=W$1 H=SHA-256; else w=X$1 H=SHA-384; fi
      v=$("$VEIL" hmac $h k.bin < d.bin)
      o=$("$OPENSSL" dgst -$h -mac HMAC -macopt hexkey:"$2" < d.bin | first)
      echo "## case $1, HMAC-$H: key $(wc -c < k.bin | tr -d ' ')" \
           "bytes, data $(wc -c < d.bin | tr -d ' ') bytes"
      echo "  RFC 4231: ${!w}"
      echo "  veil:     $v"
      echo "  openssl:  $o"
      [ "$v" = "${!w}" ] && [ "$o" = "$v" ] || fail "hmac case $1 $h"
    done
  done
} > "$R/ch04-hmac-$M.txt"

# --- 4. Bob checks a tag: Mallory's flip through the relay is caught ---
hex_to_file 6b9b22dcd216cbde8d7b2a2845220d6b key.bin  # chapter 3's test key
hex_to_file aebb0ada8767bfdfaf74c5593593c8103b7ecf98c87de5ad1b62d5de7640aa6b \
  mac.key                                             # a second test key
N1=000000000000000000000001
PAY='Bob, pay Carol 100 euros today. Alice'
printf '%s' "$PAY" > pay.txt
"$VEIL" ctr key.bin $N1 < pay.txt | "$VEIL" tag mac.key > pay.sealed

# relay_run NAME [RELAY OPTIONS]: one message through the relay; Bob
# checks the tag, then decrypts
relay_run() {
  local name=$1; shift
  "$BIN/relay" "$LISTEN" "$BOB" "$@" > relay-$name.txt 2>&1 &
  local relay=$!
  sleep 0.5
  nc -l "$BOB" > bob-$name.raw &
  local ncb=$!
  sleep 0.3
  "${NC_SEND[@]}" 127.0.0.1 "$LISTEN" < pay.sealed
  wait $ncb
  sleep 0.2
  kill $relay; wait $relay 2>/dev/null || true
  { "$VEIL" check mac.key < bob-$name.raw | "$VEIL" ctr key.bin $N1; } \
    > bob-$name.txt 2>&1 || true
}
relay_run plain
relay_run mallory --xor 15:08
{
  header "Bob checks the tag: Mallory caught (section 4.11)"
  echo "## Alice's message ($(wc -c < pay.txt | tr -d ' ') bytes): $PAY"
  echo "## Alice: veil ctr key.bin $N1 < pay.txt | veil tag mac.key" \
       "| nc 127.0.0.1 $LISTEN"
  echo "## what Alice sent (xxd pay.sealed): 37 bytes of ciphertext, 32 of tag"
  xxd pay.sealed
  echo "## Bob: nc -l $BOB | veil check mac.key | veil ctr key.bin $N1"
  echo "## 1. relay $LISTEN $BOB (passes every byte unchanged); Bob:"
  cat bob-plain.txt; echo
  echo "## 2. Mallory: relay $LISTEN $BOB --xor 15:08; the relay's terminal:"
  cat relay-mallory.txt
  echo "## Bob:"
  cat bob-mallory.txt
  echo "## for comparison, decrypting without the check:"
  head -c 37 bob-mallory.raw | "$VEIL" ctr key.bin $N1; echo
} > "$R/ch04-relay-$M.txt"
[ "$(cat bob-plain.txt)" = "$PAY" ] || fail "plain: $(cat bob-plain.txt)"
grep -q 'tag does not match' bob-mallory.txt || fail "Mallory not caught"

# --- 5. Speed ---
case "$(uname -m)" in
  arm64|aarch64) NOHW=(env OPENSSL_armcap=0) ;;
  *) NOHW=(env OPENSSL_ia32cap='~0x200000200000000') ;;
esac
speed() {  # 5 runs of openssl speed, 16 KiB buffers, 1 s each
  local i
  for i in 1 2 3 4 5; do
    nice -n 19 "$@" "$OPENSSL" speed -evp sha256 -seconds 1 \
      -bytes 16384 2>/dev/null | awk '/^sha256/ {print $2}' | tr -d k
  done | sort -n | awk '{v[NR] = $1 / 1000}
    END {printf "median %.1f MB/s (min %.1f, max %.1f)\n", v[3], v[1], v[5]}'
}
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q --release -j 2 --examples)
{
  header "SHA-256 speed, --release (section 4.7)"
  echo "## $(sysctl -n machdep.cpu.brand_string 2>/dev/null \
            || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | grep . \
            || echo "$(uname -m), $(nproc) CPUs")"   # Arm Linux: no model name
  echo "## cargo run --release --example sha256_speed"
  "$BOOK/code/veil/target/release/examples/sha256_speed"
  echo "openssl speed -evp sha256, 16384-byte buffers:"
  echo "  with the CPU's SHA-256 instructions: $(speed)"
  echo "  without them (${NOHW[1]}): $(speed "${NOHW[@]}")"
  echo "## MB/s = 10^6 bytes per second; openssl prints 1000s of bytes"
} > "$R/ch04-speed-$M.txt"

(cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1) \
  | { header "cargo test (veil $("$VEIL" --version | cut -d' ' -f2))"; cat; } \
  > "$R/ch04-tests-$M.txt"
grep -q "test result: ok" "$R/ch04-tests-$M.txt" || fail "tests"
! grep -q "FAILED" "$R/ch04-tests-$M.txt" || fail "tests"

echo "ch04: all runs match (results/raw/ch04-*-$M.txt)"
