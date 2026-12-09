#!/usr/bin/env bash
# Chapter 3, every run in the text: CTR against SP 800-38A F.5.1 and
# openssl, the picture under ECB and CTR, a reused nonce broken with
# chapter 1's crib dragging, Mallory flipping a byte through the relay, and
# the speed against openssl. Writes results/raw/ch03-*-mac.txt (or
# -linux.txt) and exits non-zero if a referee disagrees.
#   bash code/ch03-ctr/run.sh
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch03
R=$RESULTS/raw
rm -rf "$O" && mkdir -p "$O" "$R"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2)
BIN=$BOOK/code/veil/target/debug
VEIL=$BIN/veil
LISTEN=$RELAY_PORT
BOB=$((RELAY_PORT + 1))
NC_SEND=(nc)
if nc -h 2>&1 | grep -q -- '-N[[:space:]]*Shutdown'; then NC_SEND=(nc -N); fi

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version); $(date -u +%Y-%m-%d)"
}
hex_to_file() { printf "$(echo "$1" | sed 's/../\\x&/g')" > "$2"; }
fail() { echo "FAIL: $*"; exit 1; }
cd "$O"

# --- 1. SP 800-38A F.5.1 (CTR-AES128.Encrypt), and openssl as referee ---
KEY=2b7e151628aed2a6abf7158809cf4f3c
NONCE=f0f1f2f3f4f5f6f7f8f9fafb
FIRST=fcfdfeff
PLAIN=6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51
PLAIN+=30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710
WANT=874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff
WANT+=5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee
hex_to_file $KEY nist.key
hex_to_file $PLAIN f51-plain.bin
"$VEIL" ctr nist.key $NONCE $FIRST < f51-plain.bin > f51.veil
"$OPENSSL" enc -aes-128-ctr -K $KEY -iv $NONCE$FIRST -in f51-plain.bin \
  -out f51.openssl
got=$(xxd -p f51.veil | tr -d '\n')
[ "$got" = "$WANT" ] || fail "F.5.1 ciphertext $got"
cmp -s f51.veil f51.openssl || fail "openssl differs on F.5.1"
"$VEIL" ctr nist.key $NONCE $FIRST < f51.veil | cmp -s - f51-plain.bin \
  || fail "F.5.1 decrypt"
head -c 64 /dev/zero | "$VEIL" ctr nist.key $NONCE $FIRST > f51-stream.bin
{
  header "SP 800-38A F.5.1 (section 3.5)"
  echo "## \$OPENSSL version: $("$OPENSSL" version)"
  echo "## veil ctr nist.key $NONCE $FIRST < f51-plain.bin | xxd"
  xxd f51.veil
  echo "## SP 800-38A F.5.1 ciphertext, the four blocks:"
  echo "$WANT" | fold -w 32
  echo "## the keystream (veil ctr on 64 zero bytes | xxd):"
  xxd f51-stream.bin
  echo "## openssl enc -aes-128-ctr -K $KEY -iv $NONCE$FIRST" \
       "-in f51-plain.bin | xxd"
  xxd f51.openssl
  echo "## veil, decrypting f51.veil, equals the plaintext: yes"
} > "$R/ch03-vectors-$M.txt"

# --- 2. The tickets: the first counter blocks of message 1, and what AES
# makes of them (the keystream is what XOR with zero bytes shows) ---
hex_to_file 6b9b22dcd216cbde8d7b2a2845220d6b key.bin   # test key, see README
N1=000000000000000000000001
head -c 32 /dev/zero | "$VEIL" ctr key.bin $N1 > tickets.bin
{
  header "Two tickets (section 3.2)"
  echo "## key.bin (a test key): 6b9b22dcd216cbde8d7b2a2845220d6b"
  echo "## counter block 0: ${N1}00000000; counter block 1: ${N1}00000001"
  echo "## head -c 32 /dev/zero | veil ctr key.bin $N1 | xxd"
  xxd tickets.bin
  a=$(xxd -p -s 0 -l 16 tickets.bin); b=$(xxd -p -s 16 -l 16 tickets.bin)
  diff=$(python3 -c "print(bin(int('$a',16)^int('$b',16)).count('1'))")
  echo "## bits that differ between the two keystream blocks: $diff of 128"
} > "$R/ch03-tickets-$M.txt"

# --- 3. Any length: veil and openssl on an odd-length file ---
python3 "$BOOK/code/ch02-aes/picture.py" draw padlock.pgm
SIZE=$(wc -c < padlock.pgm | tr -d ' ')
"$VEIL" ctr key.bin $N1 < padlock.pgm > padlock.veil
"$OPENSSL" enc -aes-128-ctr -K 6b9b22dcd216cbde8d7b2a2845220d6b \
  -iv ${N1}00000000 -in padlock.pgm -out padlock.openssl
cmp padlock.veil padlock.openssl || fail "openssl differs on padlock.pgm"
"$VEIL" aes encrypt key.bin < padlock.pgm > /dev/null 2> ecb-err.txt \
  && fail "ECB took an odd length"
{
  header "Any length (section 3.5)"
  echo "## padlock.pgm: $SIZE bytes, $((SIZE / 16)) blocks and $((SIZE % 16))" \
       "bytes"
  echo "## veil ctr key.bin $N1 < padlock.pgm | cmp - <(openssl enc" \
       "-aes-128-ctr -K 6b9b...0d6b -iv ${N1}00000000 -in padlock.pgm)" \
       "&& echo identical"
  "$VEIL" ctr key.bin $N1 < padlock.pgm \
    | cmp - padlock.openssl && echo identical
  echo "## veil aes encrypt key.bin < padlock.pgm (chapter 2's ECB):"
  cat ecb-err.txt
} > "$R/ch03-anylength-$M.txt"

# --- 4. The picture: pixels only, under ECB and under CTR ---
head -c 15 padlock.pgm > head.bin                   # "P5\n256 256\n255\n"
tail -c +16 padlock.pgm > pixels.bin
"$VEIL" aes encrypt key.bin < pixels.bin > pixels.ecb
"$VEIL" ctr key.bin $N1 < pixels.bin > pixels.ctr
for m in ecb ctr; do
  cat head.bin pixels.$m > padlock-$m.pgm
  python3 "$BOOK/code/ch02-aes/picture.py" png padlock-$m.pgm \
    "$R/ch03-padlock-$m.png"
done
{
  header "The picture under ECB and CTR (section 3.6)"
  echo "## pixels: $(wc -c < pixels.bin | tr -d ' ') bytes," \
       "$(($(wc -c < pixels.bin) / 16)) blocks of 16"
  echo "## for m in ecb ctr; do xxd -p -c 16 pixels.\$m | sort -u | wc -l; done"
  for m in ecb ctr; do xxd -p -c 16 pixels.$m | sort -u | wc -l | tr -d ' '; done
  echo "## the most repeated blocks under ECB (xxd -p -c 16 pixels.ecb" \
       "| sort | uniq -c | sort -rn | head -3):"
  xxd -p -c 16 pixels.ecb | sort | uniq -c | sort -rn | sed -n 1,3p
  echo "## the same under CTR:"
  xxd -p -c 16 pixels.ctr | sort | uniq -c | sort -rn | sed -n 1,3p
} > "$R/ch03-picture-$M.txt"
[ "$(xxd -p -c 16 pixels.ctr | sort -u | wc -l | tr -d ' ')" = 4096 ] \
  || fail "CTR blocks repeat"

# --- 5. One nonce, two messages: chapter 1's two-time pad again ---
M1='Meet me at the north gate of the park at nine tonight.'
M2='The password for the office wifi is purple-otter-47.'
printf '%s' "$M1" | "$VEIL" ctr key.bin $N1 > m1.ctr
printf '%s' "$M2" | "$VEIL" ctr key.bin $N1 > m2.ctr
printf '%s' "$M2" | "$VEIL" ctr key.bin 000000000000000000000002 > m2b.ctr
CD=$BIN/cribdrag
{
  header "A reused nonce (section 3.7)"
  echo "## m1: $M1"
  echo "## m2: $M2"
  echo "## both: veil ctr key.bin $N1 (xxd m1.ctr; xxd m2.ctr)"
  xxd m1.ctr; xxd m2.ctr
  echo "## cribdrag m1.ctr m2.ctr \" the \""
  "$CD" m1.ctr m2.ctr " the "
  echo "## cribdrag m1.ctr m2.ctr \"$M1\" 0"
  "$CD" m1.ctr m2.ctr "$M1" 0
  echo "## m2 under nonce 000000000000000000000002 instead:" \
       "cribdrag m1.ctr m2b.ctr \" the \""
  "$CD" m1.ctr m2b.ctr " the "
} > "$R/ch03-reuse-$M.txt"
[ "$("$CD" m1.ctr m2.ctr "$M1" 0)" = "at 0: \"$M2\"" ] || fail "crib drag"

# --- 6. Mallory flips a byte through the relay ---
PAY='Bob, pay Carol 100 euros today. Alice'
printf '%s' "$PAY" > pay.txt
"$VEIL" ctr key.bin $N1 < pay.txt > pay.ctr
"$BIN/relay" "$LISTEN" "$BOB" --xor 15:08 > relay.txt 2>&1 &
RELAY=$!
trap 'kill $RELAY 2>/dev/null || true' EXIT
sleep 0.5
nc -l "$BOB" > bob.raw &
NCB=$!
sleep 0.3
"${NC_SEND[@]}" 127.0.0.1 "$LISTEN" < pay.ctr
wait $NCB
sleep 0.2
kill $RELAY; wait $RELAY 2>/dev/null || true
"$VEIL" ctr key.bin $N1 < bob.raw > bob.txt
{
  header "Mallory changes what she cannot read (section 3.8)"
  echo "## Alice's message ($(wc -c < pay.txt | tr -d ' ') bytes): $PAY"
  echo "## Alice: veil ctr key.bin $N1 < pay.txt | nc 127.0.0.1 $LISTEN"
  echo "## what Alice sent (xxd pay.ctr):"; xxd pay.ctr
  echo "## '1' is 0x31, '9' is 0x39: 0x31 XOR 0x39 = 08"
  echo "## Mallory: relay $LISTEN $BOB --xor 15:08; the relay's terminal:"
  cat relay.txt
  echo "## Bob: nc -l $BOB | veil ctr key.bin $N1"
  cat bob.txt; echo
  echo "## the keystream byte at 15 (XOR of pay.ctr and pay.txt there):"
  printf '%02x\n' $(( 0x$(xxd -p -s 15 -l 1 pay.ctr) ^ 0x31 ))
} > "$R/ch03-flip-$M.txt"
[ "$(cat bob.txt)" = 'Bob, pay Carol 900 euros today. Alice' ] \
  || fail "Bob read: $(cat bob.txt)"

# --- 7. Speed: veil (release build) against openssl, with and without the
# CPU's AES instructions, measured the way chapter 2 measures ECB ---
case "$(uname -m)" in
  arm64|aarch64) NOHW=(env OPENSSL_armcap=0) ;;
  *) NOHW=(env OPENSSL_ia32cap='~0x200000200000000') ;;
esac
speed() {  # 5 runs of openssl speed, 16 KiB buffers, 1 s each
  local i
  for i in 1 2 3 4 5; do
    nice -n 19 "$@" "$OPENSSL" speed -evp aes-128-ctr -seconds 1 \
      -bytes 16384 2>/dev/null | awk '/^AES-128-CTR/ {print $2}' \
      | tr -d k
  done | sort -n | awk '{v[NR] = $1 / 1000}
    END {printf "median %.1f MB/s (min %.1f, max %.1f)\n", v[3], v[1], v[5]}'
}
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q --release -j 2 --examples)
{
  header "AES-128-CTR speed, --release (section 3.9)"
  echo "## $(sysctl -n machdep.cpu.brand_string 2>/dev/null \
            || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | grep . \
            || echo "$(uname -m), $(nproc) CPUs")"   # Arm Linux: no model name
  echo "## cargo run --release --example ctr_speed"
  "$BOOK/code/veil/target/release/examples/ctr_speed"
  echo "## cargo run --release --example aes_speed (chapter 2, ECB)"
  "$BOOK/code/veil/target/release/examples/aes_speed"
  echo "openssl speed -evp aes-128-ctr, 16384-byte buffers:"
  echo "  with the CPU's AES instructions:    $(speed)"
  echo "  without them (${NOHW[1]}): $(speed "${NOHW[@]}")"
  echo "## MB/s = 10^6 bytes per second; openssl prints 1000s of bytes"
} > "$R/ch03-speed-$M.txt"

(cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1) \
  | { header "cargo test ($("$VEIL" --version))"; cat; } \
  > "$R/ch03-tests-$M.txt"
grep -q "19 passed" "$R/ch03-tests-$M.txt" || fail "tests"
[ "$("$VEIL" --version)" = "veil 0.3.0" ] || fail "version"

echo "ch03: all runs match (results/raw/ch03-*-$M.txt)"
