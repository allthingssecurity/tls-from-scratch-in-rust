#!/usr/bin/env bash
# Chapter 5, every run in the text: the nonce left outside chapter 4's seal;
# GHASH's idea on a 13-hour clock; AES-GCM against the McGrew-Viega test
# cases, NIST's CAVP files and openssl; the relay with Mallory changing a
# ciphertext byte, a header byte and replaying a message; a reused nonce;
# and the speed against openssl. Writes results/raw/ch05-*-mac.txt (or
# -linux.txt) and exits non-zero if a referee disagrees.
#   bash code/ch05-gcm/run.sh
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch05
R=$RESULTS/raw
rm -rf "$O" && mkdir -p "$O" "$R" "$CACHE"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2 \
   && nice -n 19 cargo build -q --release -j 2 --examples)
BIN=$BOOK/code/veil/target/debug
EX=$BOOK/code/veil/target/release/examples
VEIL=$BIN/veil
LISTEN=$RELAY_PORT
BOB=$((RELAY_PORT + 1))
NC_SEND=(nc)
if nc -h 2>&1 | grep -q -- '-N[[:space:]]*Shutdown'; then NC_SEND=(nc -N); fi

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version);" \
       "$("$OPENSSL" version | cut -d' ' -f1-2); $(date -u +%Y-%m-%d)"
}
hex_to_file() { printf "$(echo "$1" | sed 's/../\\x&/g')" > "$2"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
cd "$O"

hex_to_file 6b9b22dcd216cbde8d7b2a2845220d6b key.bin  # chapter 3's test key
hex_to_file aebb0ada8767bfdfaf74c5593593c8103b7ecf98c87de5ad1b62d5de7640aa6b \
  mac.key                                             # chapter 4's test key
PAY='Bob, pay Carol 100 euros today. Alice'
printf '%s' "$PAY" > pay.txt
N1=000000000000000000000001                           # message number 1

RELAY=
trap '[ -n "$RELAY" ] && kill $RELAY 2>/dev/null || true' EXIT
# through_relay FLIP FILE OUT: start the relay (with Mallory's --xor FLIP
# unless FLIP is -), send FILE from Alice, save what Bob got in OUT and the
# relay's terminal in OUT.relay.
through_relay() {
  local ncb
  if [ "$1" = - ]; then
    "$BIN/relay" "$LISTEN" "$BOB" > "$3.relay" 2>&1 &
  else
    "$BIN/relay" "$LISTEN" "$BOB" --xor "$1" > "$3.relay" 2>&1 &
  fi
  RELAY=$!
  sleep 0.5
  nc -l "$BOB" > "$3" &
  ncb=$!
  sleep 0.3
  "${NC_SEND[@]}" 127.0.0.1 "$LISTEN" < "$2"
  wait $ncb
  sleep 0.2
  kill $RELAY; wait $RELAY 2>/dev/null || true
  RELAY=
}

# --- 1. The wall: chapter 4's encrypt-then-MAC, with the nonce sent in
# front of the message and left outside the tag. (Not hex_to_file ... /dev/stdout:
# on Linux that reopens wall.msg from its start and the ciphertext overwrites
# the nonce.) ---
{ echo $N1 | xxd -r -p
  "$VEIL" ctr key.bin $N1 < pay.txt | "$VEIL" tag mac.key; } > wall.msg
through_relay 11:03 wall.msg wall.bob
WALL_N=$(head -c 12 wall.bob | xxd -p)
tail -c +13 wall.bob | "$VEIL" check mac.key > wall.ct 2> wall.err \
  || fail "chapter 4's check refused the relabelled message"
"$VEIL" ctr key.bin "$WALL_N" < wall.ct > wall.out
{
  header "The nonce outside the seal (section 5.1)"
  echo "## Alice: nonce $N1, then veil ctr key.bin $N1 < pay.txt |" \
       "veil tag mac.key"
  echo "## $(wc -c < wall.msg | tr -d ' ') bytes: 12 of nonce, 37 of" \
       "ciphertext, 32 of tag"
  echo "## Mallory: relay $LISTEN $BOB --xor 11:03; the relay's terminal:"
  sed -n '2,4p' wall.bob.relay
  echo "## Bob: the nonce is the first 12 bytes: $WALL_N"
  echo "## Bob: veil check mac.key on the rest: passed" \
       "($(wc -c < wall.ct | tr -d ' ') bytes on)"
  echo "## Bob: veil ctr key.bin $WALL_N | xxd"
  xxd wall.out
} > "$R/ch05-wall-$M.txt"

# --- 2. GHASH's idea on a 13-hour clock ---
{
  header "A seal on a 13-hour clock (sections 5.3 and 5.9)"
  echo "## cargo run --example gcm_toy"
  "$EX/gcm_toy"
} > "$R/ch05-toy-$M.txt"

# --- 3. The referees: McGrew-Viega test cases 1 to 4, NIST's CAVP files,
# and openssl on each half ---
K0=00000000000000000000000000000000
N0=000000000000000000000000
K3=feffe9928665731c6d6a8f9467308308
N3=cafebabefacedbaddecaf888
P3=d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72
P3+=1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255
C3=42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
C3+=21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985
A4=feedfacedeadbeeffeedfacedeadbeefabaddad2
hex_to_file $K0 k0.bin
hex_to_file $K3 k3.bin
hex_to_file $K0 p2.bin
hex_to_file $P3 p3.bin
hex_to_file "${P3:0:120}" p4.bin
hex_to_file $A4 a4.bin
: > empty.bin
case_run() {  # NAME KEYFILE NONCE AAD PLAINFILE EXPECTED
  local got back
  got=$("$VEIL" gcm seal "$2" "$3" "$4" < "$5" | xxd -p | tr -d '\n')
  echo "## $1"
  echo "##   expected ${6:0:32}..., tag ${6: -32}"
  echo "##   veil     ${got:0:32}..., tag ${got: -32}"
  [ "$got" = "$6" ] || fail "$1: $got"
  back=$(hex_to_file "$got" /dev/stdout | "$VEIL" gcm open "$2" "$3" "$4" \
         | cmp -s - "$5" && echo yes)
  [ "$back" = yes ] || fail "$1: open"
}
{
  header "AES-GCM against its test values and openssl (section 5.7)"
  echo "## McGrew and Viega, The Galois/Counter Mode of Operation, App. B"
  case_run "Test Case 1: zero key, zero nonce, nothing to encrypt" \
    k0.bin $N0 "" empty.bin 58e2fccefa7e3061367f1d57a4e7455a
  case_run "Test Case 2: zero key, zero nonce, one zero block" \
    k0.bin $N0 "" p2.bin \
    0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf
  case_run "Test Case 3: 64 bytes" k3.bin $N3 "" p3.bin \
    ${C3}4d5c2af327cd64a62cf35abd2ba6fab4
  case_run "Test Case 4: 60 bytes, 20 bytes of associated data" \
    k3.bin $N3 $A4 p4.bin ${C3:0:120}5bc94fbc3221a5db94fae95ae7121a47
  echo "## (each: veil gcm open gives the plaintext back)"
  echo
  echo "## \$ veil gcm seal k3.bin $N3 $A4 < p4.bin | xxd"
  "$VEIL" gcm seal k3.bin $N3 $A4 < p4.bin | xxd
  echo
  echo "## NIST CAVP gcmtestvectors.zip (AES-128 files)"
  if [ ! -f "$CACHE/gcm/gcmDecrypt128.rsp" ]; then
    curl -sSfL -o "$CACHE/gcmtestvectors.zip" "$CAVP_GCM"
    (cd "$CACHE" && unzip -o -q gcmtestvectors.zip -d gcm)
  fi
  "$EX/gcm_cavp" "$CACHE/gcm/gcmEncryptExtIV128.rsp"
  "$EX/gcm_cavp" "$CACHE/gcm/gcmDecrypt128.rsp"
  echo
  echo "## openssl enc has no GCM:"
  echo "## \$ openssl enc -aes-128-gcm -K $K3 -iv $N3 -in p4.bin"
  "$OPENSSL" enc -aes-128-gcm -K $K3 -iv $N3 -in p4.bin 2>&1 | head -1 || true
  echo "## the ciphertext half: openssl's CTR from block number 2"
  echo "## \$ openssl enc -aes-128-ctr -K $K3 -iv ${N3}00000002 -in p4.bin"
  "$OPENSSL" enc -aes-128-ctr -K $K3 -iv ${N3}00000002 -in p4.bin \
    | xxd -p | tr -d '\n' > ctr.hex
  echo "##   $(cut -c1-32 ctr.hex)...$(tail -c 16 ctr.hex)"
  [ "$(cat ctr.hex)" = "${C3:0:120}" ] || fail "openssl CTR half"
  echo "##   equal to veil's ciphertext: yes"
  echo "## the seal half: openssl's GMAC, the GCM tag of associated data alone"
  echo "## \$ openssl mac -cipher AES-128-GCM -macopt hexkey:$K3" \
       "-macopt hexiv:$N3 -in a4.bin GMAC"
  G=$("$OPENSSL" mac -cipher AES-128-GCM -macopt hexkey:$K3 \
        -macopt hexiv:$N3 -in a4.bin GMAC | tr 'A-F' 'a-f')
  echo "##   $G"
  V=$("$VEIL" gcm seal k3.bin $N3 $A4 < /dev/null | xxd -p)
  echo "## \$ veil gcm seal k3.bin $N3 $A4 < /dev/null | xxd -p"
  echo "##   $V"
  [ "$G" = "$V" ] || fail "GMAC"
  echo
  echo "## cargo test gcm"
  (cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 --lib gcm 2>&1 \
     | grep -E '^test result')
} > "$R/ch05-vectors-$M.txt"

# --- 4. The relay again: Alice seals with veil gcm send, Bob opens with
# veil gcm receive and a counter of the last message number he accepted ---
ACCT='account 4711'
bob_receives() {  # FILE OUT: Bob's terminal for one delivery
  "$VEIL" gcm receive key.bin bob.count < "$1" > "$2" 2>&1 || true
}
for n in 1 2 3; do
  "$VEIL" gcm send key.bin $n "$ACCT" < pay.txt > msg$n.env
done
through_relay - msg1.env got1.env      # honest
bob_receives got1.env bob1.txt
cp "$O/capture-1.bin" replay.env
through_relay 40:08 msg2.env got2.env  # "pay 900"
bob_receives got2.env bob2.txt
through_relay 24:08 msg3.env got3.env  # "account 4719"
bob_receives got3.env bob3.txt
# Mallory replays message 1, as captured, straight to Bob
nc -l "$BOB" > got4.env &
NCB=$!
sleep 0.3
"${NC_SEND[@]}" 127.0.0.1 "$BOB" < replay.env
wait $NCB
bob_receives got4.env bob4.txt
# ... and relabelled as message 4, to get past Bob's counter
{ head -c 11 replay.env; printf '\004'; tail -c +13 replay.env; } > got5.env
bob_receives got5.env bob5.txt
AAD_HEX=$(printf '%s' "$ACCT" | xxd -p)
tail -c +26 replay.env | "$VEIL" gcm open key.bin $N1 "$AAD_HEX" \
  > replay.open
grep -q "pay Carol 100" bob1.txt || fail "honest message"
grep -q "tag does not match" bob2.txt || fail "pay 900 not refused"
grep -q "tag does not match" bob3.txt || fail "header flip not refused"
grep -q "not after 1" bob4.txt || fail "replay not refused"
grep -q "tag does not match" bob5.txt || fail "relabelled replay"
cmp -s replay.open pay.txt || fail "replayed tag"
{
  header "The relay again (section 5.8)"
  echo "## key.bin (a test key): 6b9b22dcd216cbde8d7b2a2845220d6b"
  echo "## Alice: veil gcm send key.bin N '$ACCT' < pay.txt |" \
       "nc 127.0.0.1 $LISTEN"
  echo "## Bob:   nc -l $BOB | veil gcm receive key.bin bob.count"
  echo "## message 1, the envelope (xxd msg1.env):"
  xxd msg1.env
  echo
  echo "## message 1, relay without Mallory; Bob's terminal:"
  cat bob1.txt; echo
  echo "## message 2, Mallory: relay $LISTEN $BOB --xor 40:08 ('1' of 100)"
  grep Mallory got2.env.relay
  echo "## Bob's terminal:"; cat bob2.txt
  echo "## message 3, Mallory: relay $LISTEN $BOB --xor 24:08" \
       "(last digit of the header)"
  grep Mallory got3.env.relay
  echo "## Bob's terminal:"; cat bob3.txt
  echo "## Mallory replays capture-1.bin: nc 127.0.0.1 $BOB < capture-1.bin"
  echo "## Bob's terminal:"; cat bob4.txt
  echo "## its tag is genuine: veil gcm open key.bin $N1 $AAD_HEX on it:"
  cat replay.open; echo
  echo "## Mallory changes the nonce's last byte to 04 and sends it again"
  echo "## Bob's terminal:"; cat bob5.txt
  echo "## bob.count: $(cat bob.count)"
} > "$R/ch05-relay-$M.txt"

# --- 5. One nonce, two messages ---
M1='Meet me at the north gate of the park at nine tonight.'
M2='The password for the office wifi is purple-otter-47.'
printf '%s' "$M1" | "$VEIL" gcm seal key.bin $N1 > r1.sealed
printf '%s' "$M2" | "$VEIL" gcm seal key.bin $N1 > r2.sealed
head -c $(( $(wc -c < r1.sealed) - 16 )) r1.sealed > r1.ct
head -c $(( $(wc -c < r2.sealed) - 16 )) r2.sealed > r2.ct
{
  header "One nonce, two messages (section 5.9)"
  echo "## veil gcm seal key.bin $N1, twice; the tags cut off"
  echo "## \$ cribdrag r1.ct r2.ct \" the \""
  "$BIN/cribdrag" r1.ct r2.ct " the "
  "$BIN/cribdrag" r1.ct r2.ct "$M1" 0
  echo "## cargo run --example gcm_reuse"
  "$EX/gcm_reuse"
} > "$R/ch05-reuse-$M.txt"
grep -q "at 0: \"$M2\"" "$R/ch05-reuse-$M.txt" || fail "crib drag"
grep -q "the mask cancelled: true" "$R/ch05-reuse-$M.txt" || fail "mask"

# --- 6. Speed: veil (release build) against openssl, with and without the
# CPU's AES and carry-less multiply instructions ---
case "$(uname -m)" in
  arm64|aarch64) NOHW=(env OPENSSL_armcap=0) ;;
  *) NOHW=(env OPENSSL_ia32cap='~0x200000200000000') ;;
esac
speed() {  # 5 runs of openssl speed, 16 KiB buffers, 1 s each
  local i
  for i in 1 2 3 4 5; do
    nice -n 19 "$@" "$OPENSSL" speed -evp aes-128-gcm -seconds 1 \
      -bytes 16384 2>/dev/null | awk '/^AES-128-GCM/ {print $2}' \
      | tr -d k
  done | sort -n | awk '{v[NR] = $1 / 1000}
    END {printf "median %.1f MB/s (min %.1f, max %.1f)\n", v[3], v[1], v[5]}'
}
{
  header "AES-128-GCM speed, --release (section 5.10)"
  echo "## $(sysctl -n machdep.cpu.brand_string 2>/dev/null \
            || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | grep . \
            || echo "$(uname -m), $(nproc) CPUs")"   # Arm Linux: no model name
  echo "## cargo run --release --example gcm_speed"
  "$EX/gcm_speed"
  echo "## cargo run --release --example ctr_speed (chapter 3)"
  "$EX/ctr_speed"
  echo "openssl speed -evp aes-128-gcm, 16384-byte buffers:"
  echo "  with the CPU's AES and multiply instructions: $(speed)"
  echo "  without them (${NOHW[1]}): $(speed "${NOHW[@]}")"
  echo "## MB/s = 10^6 bytes per second; openssl prints 1000s of bytes"
} > "$R/ch05-speed-$M.txt"

(cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1) \
  | { header "cargo test ($("$VEIL" --version))"; cat; } \
  > "$R/ch05-tests-$M.txt"
grep -q "test result: ok" "$R/ch05-tests-$M.txt" || fail "tests"
! grep -q "FAILED" "$R/ch05-tests-$M.txt" || fail "tests"
[ "$("$VEIL" --version)" = "veil 0.5.0" ] || fail "version"

echo "ch05: all runs match (results/raw/ch05-*-$M.txt)"
