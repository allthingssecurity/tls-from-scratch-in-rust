#!/usr/bin/env bash
# Chapter 8, every run in the text: RSA and ECDSA by hand on tiny numbers,
# the cost of factoring by trial, RSA signatures from openssl checked by
# veil (PKCS #1 v1.5 and PSS, SHA-256 and SHA-384), RFC 6979's answers on
# P-256 and P-384, ECDSA between veil and openssl in both directions, a
# reused nonce giving away a private key, the signed key exchange through
# the relay with Mallory in the middle, and the speed against openssl.
# Writes results/raw/ch08-*-mac.txt (or -linux.txt) and exits non-zero if a
# referee disagrees.
#   bash code/ch08-signatures/run.sh
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch08
R=$RESULTS/raw
KEYS=$BOOK/code/ch08-signatures/keys
rm -rf "$O" && mkdir -p "$O" "$R"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2 &&
  nice -n 19 cargo build -q -j 2 --release --bins --examples)
BIN=$BOOK/code/veil/target/release
VEIL=$BIN/veil

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version);" \
       "$("$OPENSSL" version | cut -d' ' -f1-2); $(date -u +%Y-%m-%d)"
}
fail() { echo "FAIL: $*"; exit 1; }
# flip FILE POS OUT: OUT is FILE with byte POS XORed with 01
flip() {
  local h b
  h=$(xxd -p "$1" | tr -d '\n')
  b=$((16#${h:$((2 * $2)):2} ^ 1))
  printf '%s%02x%s' "${h:0:$((2 * $2))}" $b "${h:$((2 * $2 + 2))}" \
    | xxd -r -p > "$3"
}
cd "$O"

# Bob's test keys: made once for the book with openssl genpkey (README.md)
# and kept in keys/, so every deterministic byte repeats. They protect
# nothing.
cp "$KEYS"/bob-rsa.key "$KEYS"/bob-p256.key "$KEYS"/bob-p384.key .
MSG='Bob, pay Carol 100 euros today. Alice'
printf '%s' "$MSG" > msg.txt

# --- 1. By hand: RSA on the 15- and 3233-hour clocks, ECDSA on the tiny
# curve, and the nonce reuse on it (sections 8.2 to 8.4, 8.9 and 8.11) ---
{
  header "Signatures by hand"
  echo "## cargo run --example rsa_tiny"
  "$BIN/examples/rsa_tiny"
  echo
  echo "## cargo run --example ecdsa_tiny"
  "$BIN/examples/ecdsa_tiny"
} > "$R/ch08-tiny-$M.txt"
grep -q "123^2753 mod 3233 = 2746" "$R/ch08-tiny-$M.txt" || fail "tiny RSA"
grep -q "Bob's private number is 7: found" "$R/ch08-tiny-$M.txt" \
  || fail "tiny nonce reuse"

# --- 2. Factoring by trial: timed on 62 bits, worked out for 2048 ---
{
  header "Trying every divisor, --release (section 8.3)"
  echo "## $(sysctl -n machdep.cpu.brand_string 2>/dev/null \
            || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | grep . \
            || echo "$(uname -m), $(nproc) CPUs")"   # Arm Linux: no model name
  echo "## cargo run --release --example factor_time"
  "$BIN/examples/factor_time"
} > "$R/ch08-factor-$M.txt"

# --- 3. RSA: openssl signs, veil checks (sections 8.5 to 8.7) ---
"$OPENSSL" pkey -in bob-rsa.key -pubout -out bob-rsa.pub
"$OPENSSL" pkey -pubin -in bob-rsa.pub -noout -text > bob-rsa.txt
{
  header "RSA-2048 signatures from openssl, checked by veil"
  echo "## openssl pkey -pubin -in bob-rsa.pub -noout -text > bob-rsa.txt"
  sed -n '1,3p' bob-rsa.txt
  echo "    ..."
  grep '^Exponent' bob-rsa.txt
  for h in sha256 sha384; do
    for pad in pkcs1 pss; do
      opt=()
      [ $pad = pss ] && opt=(-sigopt rsa_padding_mode:pss)
      "$OPENSSL" dgst -$h -sign bob-rsa.key ${opt[@]+"${opt[@]}"} -out $pad.$h msg.txt
      echo "## openssl dgst -$h -sign bob-rsa.key ${opt[*]-} -out $pad.$h" \
           "msg.txt"
      echo "## veil rsa verify $pad $h bob-rsa.txt $pad.$h < msg.txt"
      "$VEIL" rsa verify $pad $h bob-rsa.txt $pad.$h < msg.txt \
        || fail "veil refused openssl's $pad $h"
      "$OPENSSL" dgst -$h -verify bob-rsa.pub ${opt[@]+"${opt[@]}"} \
        -signature $pad.$h msg.txt > /dev/null || fail "openssl $pad $h"
    done
  done
  echo "## (openssl dgst -verify agrees on all four)"
  echo "## the PKCS #1 v1.5 SHA-256 signature, opened with e: s^e mod n"
  "$BIN/examples/rsa_open" bob-rsa.txt pkcs1.sha256
  echo "## veil sha256 < msg.txt"
  "$VEIL" sha256 < msg.txt
  echo "## the PSS SHA-256 signature, opened the same way"
  "$BIN/examples/rsa_open" bob-rsa.txt pss.sha256
  echo "## PKCS #1 v1.5 is deterministic: sign again, compare"
  "$OPENSSL" dgst -sha256 -sign bob-rsa.key -out again msg.txt
  cmp -s again pkcs1.sha256 && echo "  the same 256 bytes"
  echo "## PSS is salted: sign again, compare"
  "$OPENSSL" dgst -sha256 -sign bob-rsa.key -sigopt rsa_padding_mode:pss \
    -out again msg.txt
  cmp -s again pss.sha256 || echo "  different bytes; veil:" \
    "$("$VEIL" rsa verify pss sha256 bob-rsa.txt again < msg.txt)"
  echo "## Mallory changes one byte: 100 becomes 900"
  printf '%s' "${MSG/100/900}" > msg900.txt
  for pad in pkcs1 pss; do
    echo "## veil rsa verify $pad sha256 bob-rsa.txt $pad.sha256 < msg900.txt"
    "$VEIL" rsa verify $pad sha256 bob-rsa.txt $pad.sha256 < msg900.txt \
      2>&1 && fail "accepted a changed message"
  done
  echo "## ... and one bit of the signature: byte 100 XOR 01"
  flip pss.sha256 100 flipped
  echo "## veil rsa verify pss sha256 bob-rsa.txt flipped < msg.txt"
  "$VEIL" rsa verify pss sha256 bob-rsa.txt flipped < msg.txt 2>&1 \
    && fail "accepted a flipped signature"
  echo "## veil rsa verify pss sha256 bob-rsa.txt pkcs1.sha256 < msg.txt"
  "$VEIL" rsa verify pss sha256 bob-rsa.txt pkcs1.sha256 < msg.txt 2>&1 \
    && fail "accepted v1.5 as PSS"
  true
} > "$R/ch08-rsa-$M.txt"

# --- 4. RFC 6979's answers through the veil command (section 8.13) ---
# keytext NAME D_HEX X_HEX Y_HEX CURVE: a key in openssl's text layout
keytext() {
  local colon
  colon() { echo "$1" | sed 's/../&:/g; s/:$//' | fold -w 45 | sed 's/^/    /'; }
  { echo "priv:"; colon "$2"; echo "pub:"; colon "04$3$4"
    echo "NIST CURVE: $5"; } > "$1"
}
P256_X=c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721
P256_UX=60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6
P256_UY=7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299
P384_X=6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8
P384_X+=96d5724e4c70a825f872c9ea60d2edf5
P384_UX=ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64
P384_UX+=def8f0ea9055866064a254515480bc13
P384_UY=8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1
P384_UY+=288b231c3ae0d4fe7344fd2533264720
keytext rfc-p256.txt $P256_X $P256_UX $P256_UY P-256
keytext rfc-p384.txt $P384_X $P384_UX $P384_UY P-384
# the RFC's r and s, and what veil's signature holds
R256=efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716
S256=f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8
R256T=f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367
S256T=019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083
R384=94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c
R384+=81a648152e44acf96e36dd1e80fabe46
S384=99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f
S384+=a329c145786e679e7b82c71a38628ac8
# rs FILE: r and s from openssl's layout (30 len 02 len r 02 len s)
rs() {
  local h rl
  h=$(xxd -p "$1" | tr -d '\n')
  rl=$((16#${h:6:2}))
  r=${h:8:$((2 * rl))}
  s=${h:$((12 + 2 * rl))}
  r=${r#00}; s=${s#00}
}
vector() {  # NAME KEYTEXT HASH MESSAGE R S
  printf '%s' "$4" > m.txt
  "$VEIL" ecdsa sign $3 $2 < m.txt > v.sig
  rs v.sig
  echo "## $1: printf '$4' | veil ecdsa sign $3 $2 | xxd"
  xxd v.sig
  echo "##   RFC r = ${5:0:16}...${5: -8}"
  echo "##   veil r = ${r:0:16}...${r: -8}"
  echo "##   RFC s = ${6:0:16}...${6: -8}"
  echo "##   veil s = ${s:0:16}...${s: -8}"
  [ "$r" = "$5" ] && [ "${s#0}" = "${6#0}" ] || fail "$1: $r $s"
  "$VEIL" ecdsa verify $3 $2 v.sig < m.txt
}
{
  header "RFC 6979's answers (A.2.5 and A.2.6)"
  echo "## rfc-p256.txt, the RFC's P-256 test key in openssl's text layout:"
  cat rfc-p256.txt
  vector "A.2.5, P-256, SHA-256, \"sample\"" rfc-p256.txt sha256 sample \
    $R256 $S256
  vector "A.2.5, P-256, SHA-256, \"test\"" rfc-p256.txt sha256 test \
    $R256T $S256T
  vector "A.2.6, P-384, SHA-384, \"sample\"" rfc-p384.txt sha384 sample \
    $R384 $S384
  echo "## cargo test rfc6979 (the k values too)"
  (cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 --lib rfc6979 \
    2>&1 | grep "test result")
} > "$R/ch08-vectors-$M.txt"

# --- 5. ECDSA with openssl, both directions (section 8.13) ---
{
  header "ECDSA between veil and openssl"
  for kh in p256:sha256 p384:sha384; do
    k=${kh%%:*}; h=${kh##*:}
    "$OPENSSL" pkey -in bob-$k.key -noout -text > bob-$k.txt
    "$OPENSSL" pkey -in bob-$k.key -pubout -out bob-$k.pub
    echo "## openssl pkey -in bob-$k.key -noout -text > bob-$k.txt"
    echo "## openssl dgst -$h -sign bob-$k.key -out openssl.$k msg.txt"
    "$OPENSSL" dgst -$h -sign bob-$k.key -out openssl.$k msg.txt
    echo "## veil ecdsa verify $h bob-$k.txt openssl.$k < msg.txt"
    "$VEIL" ecdsa verify $h bob-$k.txt openssl.$k < msg.txt \
      || fail "veil refused openssl's $k"
    echo "## veil ecdsa sign $h bob-$k.txt < msg.txt > veil.$k"
    "$VEIL" ecdsa sign $h bob-$k.txt < msg.txt > veil.$k
    xxd veil.$k | sed -n '1,2p'; echo "..."
    echo "## openssl dgst -$h -verify bob-$k.pub -signature veil.$k msg.txt"
    "$OPENSSL" dgst -$h -verify bob-$k.pub -signature veil.$k msg.txt \
      || fail "openssl refused veil's $k"
    echo "## veil ecdsa sign twice: $(cmp -s <("$VEIL" ecdsa sign $h \
      bob-$k.txt < msg.txt) veil.$k && echo the same bytes)"
    echo "## veil ecdsa verify $h bob-$k.txt veil.$k < msg900.txt"
    "$VEIL" ecdsa verify $h bob-$k.txt veil.$k < msg900.txt 2>&1 \
      && fail "accepted a changed message"
    echo "## openssl dgst -$h -verify bob-$k.pub -signature veil.$k" \
         "msg900.txt"
    "$OPENSSL" dgst -$h -verify bob-$k.pub -signature veil.$k msg900.txt \
      2>/dev/null && fail "openssl accepted a changed message"
    true
  done
} > "$R/ch08-ecdsa-$M.txt"
grep -c "^Verified OK" "$R/ch08-ecdsa-$M.txt" | grep -q 2 || fail "openssl"

# --- 6. One nonce, two signatures, at real size (section 8.11) ---
{
  header "A reused nonce on P-256, --release"
  echo "## cargo run --release --example nonce_reuse"
  "$BIN/examples/nonce_reuse"
} > "$R/ch08-reuse-$M.txt"
grep -q "good signature" "$R/ch08-reuse-$M.txt" || fail "nonce reuse"

# --- 7. The wall and the signed key exchange, through the relay ---
# Chapter 7's keys: RFC 7748 6.1's Alice and Bob, and Mallory's test key.
LISTEN=$RELAY_PORT
BOB=$((RELAY_PORT + 1))
echo 77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a \
  | xxd -r -p > alice.key
echo 5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb \
  | xxd -r -p > bob.key
echo 10795a8c817c1a8994d061d1351e0281f5589d0db717cce0f5ca9dfca06e14e2 \
  | xxd -r -p > mallory.key
# Bob's signing key (P-256): his private text, and the public half that
# Alice got from him before the conversation
"$OPENSSL" pkey -in bob-p256.key -noout -text > bob-p256.txt
"$OPENSSL" pkey -in bob-p256.key -pubout \
  | "$OPENSSL" pkey -pubin -noout -text > bob-p256-public.txt
MA='Meet me at the north gate of the park at nine tonight.'
MB='See you there. Bob'
# talk NAME "BOB OPTIONS" "ALICE OPTIONS" [RELAY OPTIONS]
talk() {
  local name=$1 bobopt=$2 aliceopt=$3; shift 3
  "$BIN/relay" "$LISTEN" "$BOB" "$@" > relay-$name.txt 2>&1 &
  local relay=$!
  sleep 0.5
  # shellcheck disable=SC2086
  printf '%s' "$MB" | "$VEIL" x25519 listen "$BOB" bob.key $bobopt \
    > bob-$name.txt 2>&1 &
  local bobpid=$!
  sleep 0.3
  # shellcheck disable=SC2086
  printf '%s' "$MA" | "$VEIL" x25519 connect "$LISTEN" alice.key $aliceopt \
    > alice-$name.txt 2>&1 || true
  wait $bobpid || true
  sleep 0.2
  kill $relay; wait $relay 2>/dev/null || true
}
talk wall "" "" --mallory mallory.key north south
talk signed "--sign bob-p256.txt" "--check bob-p256-public.txt"
talk mallory "--sign bob-p256.txt" "--check bob-p256-public.txt" \
  --mallory mallory.key north south --signed
{
  header "The wall: chapter 7's Mallory in the middle (opening)"
  echo "## Mallory: relay $LISTEN $BOB --mallory mallory.key north south"
  cat relay-wall.txt
  echo "## Alice: printf '%s' '$MA' | veil x25519 connect $LISTEN alice.key"
  cat alice-wall.txt
  echo "## Bob: printf '%s' '$MB' | veil x25519 listen $BOB bob.key"
  cat bob-wall.txt
} > "$R/ch08-wall-$M.txt"
grep -q "bob: Alice says: \"${MA/north/south}\"" bob-wall.txt \
  || fail "the wall: Mallory's change did not reach Bob"
{
  header "The signed key exchange through the relay (section 8.14)"
  echo "## Bob's public signing key, which Alice got earlier:"
  echo "## openssl pkey -in bob-p256.key -pubout |" \
       "openssl pkey -pubin -noout -text > bob-p256-public.txt"
  echo "## 1. the relay only passes bytes on: relay $LISTEN $BOB"
  echo "## Bob: printf '%s' '$MB' | veil x25519 listen $BOB bob.key" \
       "--sign bob-p256.txt"
  cat bob-signed.txt
  echo "## Alice: printf '%s' '$MA' | veil x25519 connect $LISTEN" \
       "alice.key --check bob-p256-public.txt"
  cat alice-signed.txt
  echo
  echo "## 2. Mallory: relay $LISTEN $BOB --mallory mallory.key north south" \
       "--signed"
  cat relay-mallory.txt
  echo "## Bob: the same command"
  cat bob-mallory.txt
  echo "## Alice: the same command"
  cat alice-mallory.txt
} > "$R/ch08-relay-$M.txt"
grep -q "alice: Bob says: \"$MB\"" alice-signed.txt || fail "signed: Alice"
grep -q "bob: Alice says: \"$MA\"" bob-signed.txt || fail "signed: Bob"
grep -q "Bob's signature: .*refused" alice-mallory.txt \
  || fail "Alice accepted Mallory's key"
grep -q "Alice says" bob-mallory.txt && fail "Bob heard from Mallory"

# --- 8. Speed: veil against openssl speed (section 8.15) ---
"$OPENSSL" dgst -sha256 -sign bob-rsa.key -out speed.sig msg.txt
speed() {  # 3 runs of openssl speed, 1 s per operation
  local i
  for i in 1 2 3; do
    nice -n 19 "$OPENSSL" speed -seconds 1 rsa2048 ecdsap256 2>/dev/null \
      | awk '/^rsa +2048 bits/ {c = NF > 7 ? 8 : 6; rs = $c; rv = $(c + 1)}
             /bits ecdsa \(nistp256\)/ {es = $(NF-1); ev = $NF}
             END {print rv, es, ev, rs}'
  done
}
med() {  # COLUMN LABEL: median, min and max of one column of speed.txt
  awk "{print \$$1}" speed.txt | sort -n | awk -v l="$2" '{v[NR] = $1}
    END {printf "%s: median %.0f/s (min %.0f, max %.0f)\n", l, v[2], v[1],
         v[3]}'
}
speed > speed.txt
{
  header "Signatures per second, --release (section 8.15)"
  echo "## $(sysctl -n machdep.cpu.brand_string 2>/dev/null \
            || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | grep . \
            || echo "$(uname -m), $(nproc) CPUs")"   # Arm Linux: no model name
  echo "## cargo run --release --example sig_speed bob-rsa.txt speed.sig" \
       "msg.txt"
  "$BIN/examples/sig_speed" bob-rsa.txt speed.sig msg.txt
  echo "## openssl speed -seconds 1 rsa2048 ecdsap256, 3 runs:"
  med 1 "openssl RSA-2048 verify"
  med 2 "openssl ECDSA P-256 sign"
  med 3 "openssl ECDSA P-256 verify"
  med 4 "openssl RSA-2048 sign"
} > "$R/ch08-speed-$M.txt"

(cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1) \
  | { header "cargo test ($("$VEIL" --version))"; cat; } \
  > "$R/ch08-tests-$M.txt"
grep -q "test result: ok" "$R/ch08-tests-$M.txt" || fail "tests"

echo "ch08: all runs match (results/raw/ch08-*-$M.txt)"
