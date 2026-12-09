#!/usr/bin/env bash
# Chapter 7, every run in the text: the tiny curve y^2 = x^3 + 2x + 2 on the
# 17-hour clock (its points, one addition, the walk of a point, a tiny
# exchange); X25519 against RFC 7748's test values and openssl in both
# directions; Alice and Bob agreeing on a key through the relay with X25519;
# the speed against chapter 6's 2048-bit clock and openssl; Mallory in the
# middle. Writes results/raw/ch07-*-mac.txt (or -linux.txt) and exits
# non-zero if a referee disagrees.
#   bash code/ch07-curves/run.sh
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch07
R=$RESULTS/raw
rm -rf "$O" && mkdir -p "$O" "$R"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2)
BIN=$BOOK/code/veil/target/debug
VEIL=$BIN/veil

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version);" \
       "$("$OPENSSL" version | cut -d' ' -f1-2); $(date -u +%Y-%m-%d)"
}
hex_to_file() { printf "$(echo "$1" | sed 's/../\\x&/g')" > "$2"; }
fail() { echo "FAIL: $*"; exit 1; }
cd "$O"

# openssl keeps X25519 keys in a wrapping of its own (chapter 9 reads it):
# a fixed prefix, then the 32 key bytes. These put 32 bytes in and take
# them out again.
PRIV_PREFIX=302e020100300506032b656e04220420
PUB_PREFIX=302a300506032b656e032100
wrap_private() { hex_to_file "$PRIV_PREFIX$1" "$2"; }
wrap_public() { hex_to_file "$PUB_PREFIX$1" "$2"; }
last32() { tail -c 32 | xxd -p -c 64; }
ossl_public() { "$OPENSSL" pkey -inform DER -in "$1" -pubout -outform DER | last32; }
ossl_derive() {
  "$OPENSSL" pkeyutl -derive -keyform DER -inkey "$1" -peerform DER \
    -peerkey "$2" | xxd -p -c 64
}

# --- 1. The tiny curve (sections 7.2 to 7.5) ---
{
  header "The tiny curve y^2 = x^3 + 2x + 2 on the 17-hour clock"
  echo "## veil curve points"
  "$VEIL" curve points
  echo "## veil curve add 5,1 5,1   (doubling, the tangent)"
  "$VEIL" curve add 5,1 5,1
  echo "## veil curve add 5,1 6,3   (two points, the chord)"
  "$VEIL" curve add 5,1 6,3
  echo "## veil curve add 5,1 5,16  (a point and its mirror image)"
  "$VEIL" curve add 5,1 5,16
  echo "## veil curve walk 5,1"
  "$VEIL" curve walk 5,1
  echo "## the tiny exchange, a = 6 and b = 15"
  "$VEIL" curve mul 6 5,1
  "$VEIL" curve mul 15 5,1
  "$VEIL" curve mul 6 3,16
  "$VEIL" curve mul 15 16,13
  echo "## Eve's search: walk from (5,1) until (16,13) comes up"
  "$VEIL" curve walk 5,1 | grep '(16,13)$'
  echo "## python3: every (x, y) with y^2 = x^3 + 2x + 2 on the 17-hour clock"
  python3 -c 'print([(x, y) for x in range(17) for y in range(17)
               if (y * y - x**3 - 2*x - 2) % 17 == 0])'
} > "$R/ch07-tiny-$M.txt"
grep -q '^19 points' "$R/ch07-tiny-$M.txt" || fail "19 points"
grep -q '(5,1) + (5,1) = (6,3)' "$R/ch07-tiny-$M.txt" || fail "2G"
grep -q '(5,1) + (6,3) = (10,6)' "$R/ch07-tiny-$M.txt" || fail "3G"
grep -q '^19P = zero' "$R/ch07-tiny-$M.txt" || fail "walk"
[ "$("$VEIL" curve mul 6 3,16)" = "6 * (3,16) = (9,1)" ] || fail "tiny dh a"
[ "$("$VEIL" curve mul 15 16,13)" = "15 * (16,13) = (9,1)" ] || fail "tiny dh b"

# --- 2. RFC 7748 section 5.2 and 6.1, with openssl beside veil ---
K1=a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4
U1=e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c
W1=c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552
K2=4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d
U2=e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493
W2=95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957
# 6.1: Alice and Bob (test keys from the RFC)
A=77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
AP=8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
B=5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb
BP=de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
K=4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
{
  header "X25519 against RFC 7748 (sections 5.2 and 6.1) and openssl"
  for n in 1 2; do
    k=K$n; u=U$n; w=W$n
    hex_to_file "${!k}" k$n.bin
    wrap_private "${!k}" k$n.der; wrap_public "${!u}" u$n.der
    v=$("$VEIL" x25519 secret k$n.bin "${!u}")
    o=$(ossl_derive k$n.der u$n.der)
    echo "## 5.2, test $n: k ${!k:0:16}..., u ${!u:0:16}...${!u:56:8}"
    echo "  RFC 7748: ${!w}"
    echo "  veil:     $v"
    echo "  openssl:  $o"
    [ "$v" = "${!w}" ] && [ "$o" = "$v" ] || fail "5.2 test $n"
  done
  hex_to_file $A alice.key; hex_to_file $B bob.key
  wrap_private $A alice.der; wrap_private $B bob.der
  echo "## 6.1, Alice's public key: veil x25519 public alice.key"
  va=$("$VEIL" x25519 public alice.key); oa=$(ossl_public alice.der)
  echo "  RFC 7748: $AP"; echo "  veil:     $va"; echo "  openssl:  $oa"
  echo "## 6.1, Bob's public key: veil x25519 public bob.key"
  vb=$("$VEIL" x25519 public bob.key); ob=$(ossl_public bob.der)
  echo "  RFC 7748: $BP"; echo "  veil:     $vb"; echo "  openssl:  $ob"
  [ "$va" = $AP ] && [ "$oa" = $AP ] && [ "$vb" = $BP ] && [ "$ob" = $BP ] \
    || fail "6.1 public keys"
  wrap_public $AP alice.pub.der; wrap_public $BP bob.pub.der
  echo "## 6.1, the shared secret"
  sa=$("$VEIL" x25519 secret alice.key $BP)
  sb=$("$VEIL" x25519 secret bob.key $AP)
  oa=$(ossl_derive alice.der bob.pub.der); ob=$(ossl_derive bob.der alice.pub.der)
  echo "  RFC 7748:                $K"
  echo "  veil, Alice's side:      $sa"
  echo "  veil, Bob's side:        $sb"
  echo "  openssl, Alice's side:   $oa"
  echo "  openssl, Bob's side:     $ob"
  for s in "$sa" "$sb" "$oa" "$ob"; do [ "$s" = $K ] || fail "6.1 secret"; done
  echo "## a public key of all zeros (a point from one of the small loops)"
  "$VEIL" x25519 secret alice.key "$(printf '0%.0s' $(seq 64))" 2>&1 || true
} > "$R/ch07-vectors-$M.txt"

# --- 3. openssl's own random key against veil's, both directions ---
"$OPENSSL" genpkey -algorithm X25519 -outform DER -out carol.der
CP=$(ossl_public carol.der)
"$OPENSSL" pkey -inform DER -in carol.der -outform DER | tail -c 32 > carol.key
{
  header "A random key from openssl genpkey against veil (section 7.9)"
  echo "## openssl genpkey -algorithm X25519: a fresh random key each run"
  echo "## openssl's public key:              $CP"
  vc=$("$VEIL" x25519 public carol.key)
  echo "## veil x25519 public, same private:  $vc"
  [ "$vc" = "$CP" ] || fail "veil and openssl differ on carol's public key"
  echo "## veil (Alice's test key) with openssl's public key:"
  v=$("$VEIL" x25519 secret alice.key "$CP"); echo "  $v"
  wrap_public "$AP" alice.pub.der
  echo "## openssl pkeyutl -derive, openssl's key with veil's public key:"
  o=$(ossl_derive carol.der alice.pub.der); echo "  $o"
  [ "$v" = "$o" ] || fail "random key: veil $v, openssl $o"
  echo "## equal"
} > "$R/ch07-openssl-$M.txt"

# --- 4. Alice and Bob through the relay, with X25519 (section 7.10) ---
LISTEN=$RELAY_PORT
BOB=$((RELAY_PORT + 1))
MA='Meet me at the north gate of the park at nine tonight.'
MB='See you there. Bob'
# talk NAME [RELAY OPTIONS]: Bob listens, the relay sits in front of him,
# Alice connects to the relay; each sends one sealed message
talk() {
  local name=$1; shift
  "$BIN/relay" "$LISTEN" "$BOB" "$@" > relay-$name.txt 2>&1 &
  local relay=$!
  sleep 0.5
  printf '%s' "$MB" | "$VEIL" x25519 listen "$BOB" bob.key \
    > bob-$name.txt 2>&1 &
  local bobpid=$!
  sleep 0.3
  printf '%s' "$MA" | "$VEIL" x25519 connect "$LISTEN" alice.key \
    > alice-$name.txt 2>&1 || true
  wait $bobpid || true
  sleep 0.2
  kill $relay; wait $relay 2>/dev/null || true
}
talk plain
{
  header "Two strangers through the relay, with X25519 (section 7.10)"
  echo "## Bob: printf '%s' '$MB' | veil x25519 listen $BOB bob.key"
  cat bob-plain.txt
  echo "## Alice: printf '%s' '$MA' | veil x25519 connect $LISTEN alice.key"
  cat alice-plain.txt
  echo "## the relay (Eve): relay $LISTEN $BOB"
  cat relay-plain.txt
  echo "## capture-1.bin, all Alice sent: $(wc -c < capture-1.bin | tr -d ' ')" \
       "bytes"
} > "$R/ch07-relay-$M.txt"
grep -q "bob: Alice says: \"$MA\"" bob-plain.txt || fail "Bob did not read Alice"
grep -q "alice: Bob says: \"$MB\"" alice-plain.txt || fail "Alice did not read Bob"
grep -Eq "shared secret +${K:0:16}" alice-plain.txt || fail "not RFC 6.1's K"

# --- 5. Mallory in the middle (section 7.11) ---
# Mallory's private key: a test key made once for the book with
# veil keygen 32. It protects nothing.
hex_to_file 10795a8c817c1a8994d061d1351e0281f5589d0db717cce0f5ca9dfca06e14e2 \
  mallory.key
talk mallory --mallory mallory.key north south
{
  header "Mallory in the middle (section 7.11)"
  echo "## Mallory: relay $LISTEN $BOB --mallory mallory.key north south"
  cat relay-mallory.txt
  echo "## Bob: printf '%s' '$MB' | veil x25519 listen $BOB bob.key"
  cat bob-mallory.txt
  echo "## Alice: printf '%s' '$MA' | veil x25519 connect $LISTEN alice.key"
  cat alice-mallory.txt
  echo "## Mallory's public key: veil x25519 public mallory.key"
  "$VEIL" x25519 public mallory.key
} > "$R/ch07-mallory-$M.txt"
grep -q "bob: Alice says: \"${MA/north/south}\"" bob-mallory.txt \
  || fail "Mallory's change did not reach Bob"
grep -q "alice: Bob says: \"$MB\"" alice-mallory.txt || fail "Alice, Mallory"
MP=$("$VEIL" x25519 public mallory.key)
grep -Eq "Bob's public key +${MP:0:16}" alice-mallory.txt \
  || fail "Alice did not get Mallory's key"

# --- 6. Speed: X25519 against chapter 6's 2048-bit clock, veil and openssl ---
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q --release -j 2 --examples)
REL=$BOOK/code/veil/target/release
ospeed() {  # 5 runs of openssl speed ALG, 1 s each: operations per second
  local i
  for i in 1 2 3 4 5; do
    nice -n 19 "$OPENSSL" speed -seconds 1 "$1" 2>/dev/null \
      | awk -v pat="$2" '$0 ~ pat {print $NF}'
  done | sort -n | awk '{v[NR] = $1}
    END {printf "median %.0f per second, %.1f us each (min %.0f, max %.0f)\n",
         v[3], 1e6 / v[3], v[1], v[5]}'
}
{
  header "Speed, --release (section 7.10)"
  echo "## $(sysctl -n machdep.cpu.brand_string 2>/dev/null \
            || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | grep . \
            || echo "$(uname -m), $(nproc) CPUs")"   # Arm Linux: no model name
  echo "## cargo run --release --example x25519_speed"
  nice -n 19 "$REL/examples/x25519_speed" | tee x25519_speed.txt
  echo "## cargo run --release --example modpow_speed (chapter 6)"
  nice -n 19 "$REL/examples/modpow_speed"
  echo "## openssl speed -seconds 1 ecdhx25519 (one shared secret per op)," \
       "5 runs:"
  echo "  $(ospeed ecdhx25519 'ecdh \\(X25519\\)')"
  echo "## openssl speed -seconds 1 ffdh2048 (one shared secret per op)," \
       "5 runs:"
  echo "  $(ospeed ffdh2048 'bits ffdh')"
  echo "## the walk of section 7.5 at veil's speed: 2^126 additions"
  awk '{for (i = 1; i <= NF; i++) if ($i == "median") r = $(i + 1)}
    END {steps = r * 255
         printf "  one X25519 = 255 ladder steps: %.2e steps per second\n", steps
         s = 2^126 / steps; y = s / 31557600
         printf "  2^126 steps: %.1e s = %.1e years on one core\n", s, y
         printf "  on a billion cores: %.1e years\n", y / 1e9}' x25519_speed.txt
  echo "## cargo test --release -- --ignored (RFC 7748, a million rounds)"
  start=$(date +%s)
  (cd "$BOOK/code/veil" && nice -n 19 cargo test -q --release -j 2 --lib \
     -- --ignored 2>&1) | grep "test result"
  echo "  $(( $(date +%s) - start )) s in all, build included"
} > "$R/ch07-speed-$M.txt"
grep -q "1 passed" "$R/ch07-speed-$M.txt" || fail "a million rounds"

(cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1) \
  | { header "cargo test ($("$VEIL" --version))"; cat; } \
  > "$R/ch07-tests-$M.txt"
grep -q "test result: FAILED" "$R/ch07-tests-$M.txt" && fail "tests"
grep -q "test result: ok" "$R/ch07-tests-$M.txt" || fail "tests"
grep -q "57 passed" "$R/ch07-tests-$M.txt" || fail "test count"
[ "$("$VEIL" --version)" = "veil 0.7.0" ] || fail "version"

echo "ch07: all runs match (results/raw/ch07-*-$M.txt)"
