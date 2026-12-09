#!/usr/bin/env bash
# Chapter 2, every run in the text: AES-128 against FIPS 197 (Appendix B, and
# the 2001 edition's Appendix C.1 round by round) and against openssl; the
# S-box veil computes; avalanche; a message and a picture encrypted block by
# block (ECB); and speed next to openssl's. Writes results/raw/ch02-*-mac.txt
# (or -linux.txt) and exits non-zero if a referee disagrees.
#   bash code/ch02-aes/run.sh
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
HERE=$BOOK/code/ch02-aes
O=$OUT/ch02
R=$RESULTS/raw
rm -rf "$O" && mkdir -p "$O" "$R"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q --release -j 2)
VEIL=$BOOK/code/veil/target/release/veil

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version);" \
       "$("$OPENSSL" version | cut -d' ' -f1-2); $(date -u +%Y-%m-%d)"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
hex_to_file() { printf "$(echo "$1" | sed 's/../\\x&/g')" > "$2"; }
cd "$O"

# 1. The wall from chapter 1: a 16-byte key and a longer message.
hex_to_file 2b7e151628aed2a6abf7158809cf4f3c key.bin  # FIPS 197 App. B key
printf 'Meet me at the north gate of the park at nine tonight.' > note.txt
{
  header "Chapter 1's XOR with a 16-byte key (chapter 2 opening)"
  echo '$ veil encrypt key.bin < note.txt'
  "$VEIL" encrypt key.bin < note.txt 2>&1 || true
} > "$R/ch02-wall-$M.txt"

# 2. The test values: Appendix B with veil and with openssl, both ways.
hex_to_file 3243f6a8885a308d313198a2e0370734 block.bin
B_OUT=3925841d02dc09fbdc118597196a0b32
{
  header "AES-128 against FIPS 197 and openssl"
  echo "## FIPS 197 Appendix B: key 2b7e1516..., block 3243f6a8..."
  echo "## expected   $B_OUT"
  V=$("$VEIL" aes encrypt key.bin < block.bin | xxd -p)
  S=$("$OPENSSL" enc -aes-128-ecb -nopad -K "$(xxd -p key.bin)" \
        -in block.bin | xxd -p)
  D=$(printf "$(echo $B_OUT | sed 's/../\\x&/g')" \
        | "$VEIL" aes decrypt key.bin | xxd -p)
  echo "## veil       $V"
  echo "## openssl    $S"
  echo "## veil aes decrypt of the expected answer: $D"
  [ "$V" = $B_OUT ] && [ "$S" = $B_OUT ] || fail "Appendix B"
  [ "$D" = 3243f6a8885a308d313198a2e0370734 ] || fail "Appendix B decrypt"
  echo
  echo "## FIPS 197 (2001) Appendix C.1, every step of every round"
  hex_to_file 000102030405060708090a0b0c0d0e0f key-c1.bin
  hex_to_file 00112233445566778899aabbccddeeff block-c1.bin
  "$VEIL" aes trace key-c1.bin < block-c1.bin | tee trace.txt
  tr -s ' ' < trace.txt > trace.norm
  grep -v '^#' "$HERE/fips197-2001-c1.txt" > c1.norm
  if diff c1.norm trace.norm > /dev/null; then
    echo "## diff with FIPS 197 (2001) C.1: all $(wc -l < c1.norm | tr -d ' ')" \
         "lines equal"
  else
    fail "C.1 trace differs"
  fi
  echo
  echo "## the S-box veil computes (FIPS 197 Table 4 layout)"
  "$VEIL" aes sbox
  echo
  echo "## cargo test (aes)"
  (cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 --lib aes 2>&1 \
     | grep -E '^test result')
} > "$R/ch02-vectors-$M.txt"

# 3. Avalanche.
{
  header "Avalanche (cargo run --release --example aes_avalanche)"
  (cd "$BOOK/code/veil" && nice -n 19 cargo run -q --release -j 2 \
     --example aes_avalanche)
} > "$R/ch02-avalanche-$M.txt"

# 4. ECB: a message with repeated blocks, then a picture.
printf '%-16s' 'balance: 100' 'balance: 100' 'balance: 900' 'balance: 100' \
  > ledger.txt
"$VEIL" aes encrypt key.bin < ledger.txt > ledger.enc
"$OPENSSL" enc -aes-128-ecb -nopad -K "$(xxd -p key.bin)" -in ledger.txt \
  | cmp -s - ledger.enc || fail "ECB message differs from openssl"
"$VEIL" aes decrypt key.bin < ledger.enc | cmp -s - ledger.txt \
  || fail "ECB message does not decrypt"
python3 "$HERE/picture.py" draw padlock.pgm
head -c 15 padlock.pgm > padlock-ecb.pgm   # the header: P5 256 256 255
tail -c +16 padlock.pgm | "$VEIL" aes encrypt key.bin >> padlock-ecb.pgm
tail -c +16 padlock.pgm \
  | "$OPENSSL" enc -aes-128-ecb -nopad -K "$(xxd -p key.bin)" \
  | cmp -s - <(tail -c +16 padlock-ecb.pgm) || fail "picture differs"
tail -c +16 padlock-ecb.pgm | "$VEIL" aes decrypt key.bin \
  | cmp -s - <(tail -c +16 padlock.pgm) || fail "picture does not decrypt"
python3 "$HERE/picture.py" png padlock.pgm "$R/ch02-padlock-plain.png"
python3 "$HERE/picture.py" png padlock-ecb.pgm "$R/ch02-padlock-ecb.png"
blocks() {  # how many 16-byte blocks, and how many different ones
  local n u
  n=$(xxd -p -c 16 "$1" | wc -l | tr -d ' ')
  u=$(xxd -p -c 16 "$1" | sort -u | wc -l | tr -d ' ')
  echo "$n blocks, $u different"
}
{
  header "ECB: equal blocks in, equal blocks out"
  echo '$ xxd -c 16 ledger.txt'
  xxd -c 16 ledger.txt
  echo '$ veil aes encrypt key.bin < ledger.txt | xxd -c 16'
  xxd -c 16 ledger.enc
  echo "## openssl enc -aes-128-ecb -nopad gives the same bytes;" \
       "veil aes decrypt gives ledger.txt back"
  echo
  echo "## the padlock: 256 x 256 pixels, one byte each, 15-byte header kept"
  echo "## pixels:    $(tail -c +16 padlock.pgm > px.bin; blocks px.bin)"
  echo "## encrypted: $(tail -c +16 padlock-ecb.pgm > ex.bin; blocks ex.bin)"
  echo "## most common encrypted blocks (count, block):"
  xxd -p -c 16 ex.bin | sort | uniq -c | sort -rn | head -3
  echo "## openssl's ECB of the pixels: the same bytes;" \
       "veil aes decrypt: the same pixels"
  echo "## sha of the encrypted pixels (shasum -a 256):" \
       "$(shasum -a 256 < ex.bin | cut -c1-64)"
} > "$R/ch02-ecb-$M.txt"

# 5. Speed: veil's AES, and openssl with and without the CPU's AES
# instructions (OPENSSL_armcap=0 or OPENSSL_ia32cap turn them off).
case "$(uname -m)" in
  arm64|aarch64) NOHW=(env OPENSSL_armcap=0) ;;
  *) NOHW=(env OPENSSL_ia32cap='~0x200000200000000') ;;
esac
speed() {  # 5 runs of openssl speed, 16 KiB buffers, 1 s each
  local i
  for i in 1 2 3 4 5; do
    nice -n 19 "$@" "$OPENSSL" speed -evp aes-128-ecb -seconds 1 \
      -bytes 16384 2>/dev/null | awk '/^AES-128-ECB/ {print $2}' \
      | tr -d k
  done | sort -n | awk '{v[NR] = $1 / 1000}
    END {printf "median %.1f MB/s (min %.1f, max %.1f), %d runs\n",
         v[3], v[1], v[5], NR}'
}
{
  header "AES-128 speed, one block after another, --release"
  echo "## $(sysctl -n machdep.cpu.brand_string 2>/dev/null \
            || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | grep . \
            || echo "$(uname -m), $(nproc) CPUs")"   # Arm Linux: no model name
  (cd "$BOOK/code/veil" && nice -n 19 cargo run -q --release -j 2 \
     --example aes_speed)
  echo "openssl speed -evp aes-128-ecb, 16384-byte buffers:"
  echo "  with the CPU's AES instructions:    $(speed)"
  echo "  without them (${NOHW[1]}): $(speed "${NOHW[@]}")"
  echo "## MB/s = 10^6 bytes per second; openssl prints 1000s of bytes"
} > "$R/ch02-speed-$M.txt"

cat "$R"/ch02-*-$M.txt | grep -E '^## (veil|openssl|diff)' >&2
echo "ch02: all referees agree ($M)" >&2
