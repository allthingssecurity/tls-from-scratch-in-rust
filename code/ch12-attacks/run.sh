#!/usr/bin/env bash
# Chapter 12, every run in the text: how long a tag comparison takes by
# where the tags differ; Mallory's timing attack on Bob's tag checker,
# leaky and constant-time (a fixed seed, about a minute in all, each server
# started and stopped here); the noisy clock; RSA key transport on tiny
# numbers; and, from the real sites, TLS 1.2's downgrade bytes and the
# post-quantum key share. Writes results/raw/ch12-*-mac.txt (or
# -linux.txt) and exits non-zero if a referee disagrees.
#   bash code/ch12-attacks/run.sh             (with the real sites)
#   OFFLINE=1 bash code/ch12-attacks/run.sh   (only what runs on this machine)
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch12
R=$RESULTS/raw
OFFLINE=${OFFLINE:-0}
TAG_PORT=${TAG_PORT:-7412}      # Bob's tag checker, on 127.0.0.1
SAMPLES=21                      # answers per guessed value
AMP=10000                       # the amplifier: ns of waiting per byte
WAIT=15                         # seconds to wait for a real site
rm -rf "$O" && mkdir -p "$O" "$R"
(cd "$BOOK/code/veil" &&
  nice -n 19 cargo build -q -j 2 --release --bins --examples)
BIN=$BOOK/code/veil/target/release
VEIL=$BIN/veil

machine() {
  if [ $M = mac ]; then sysctl -n machdep.cpu.brand_string
  else echo "$(nproc) CPUs, $(uname -m) (a VM: timings are not bare metal)"
  fi
}
header() {
  echo "# $1. $M: $(uname -sr), $(uname -m), $(machine);" \
       "$(cd "$BOOK/code/veil" && rustc --version);" \
       "$("$OPENSSL" version | cut -d' ' -f1-2); $(date -u +%Y-%m-%dT%H:%MZ)"
}
fail() { echo "FAIL: $*"; exit 1; }
cd "$O"

# --- 1. One comparison of two 16-byte tags, by where they differ ---
{
  header "Comparing two 16-byte tags, --release (section 12.2)"
  echo "## cargo run --release --example compare_speed (ns per comparison)"
  "$BIN/examples/compare_speed"
} > "$R/ch12-compare-$M.txt"

# --- 2. The timing attack (sections 12.3 to 12.5) ---
# Alice's sealed message (chapter 5's test key and message, no header),
# and Mallory's change: byte 15 XOR 08 turns "100" into "900" (chapter 3)
echo 6b9b22dcd216cbde8d7b2a2845220d6b | xxd -r -p > key.bin
printf 'Bob, pay Carol 100 euros today. Alice' > pay.txt
NONCE=000000000000000000000001
"$VEIL" gcm seal key.bin $NONCE < pay.txt > sealed.bin
CT=$(head -c 37 sealed.bin | xxd -p | tr -d '\n')
B15=$(printf '%02x' $((16#${CT:30:2} ^ 0x08)))
FORGED=$NONCE${CT:0:30}$B15${CT:32}
# the referee: the tag Alice would have sent with "900", which Mallory
# cannot compute without the key
RIGHT=$(printf 'Bob, pay Carol 900 euros today. Alice' \
  | "$VEIL" gcm seal key.bin $NONCE | tail -c 16 | xxd -p)

# Linux: Bob and Mallory share one CPU. With the two on different CPUs of
# the Linux box (a VM), the answers' times were noisier than the 10 us per
# byte and Mallory lost the tag; on one CPU she wins. macOS has no taskset.
PIN=
if command -v taskset > /dev/null; then PIN="taskset -c 0"; fi
# attack HOW NANOS NAME: start Bob's server, let Mallory run against it,
# and wait for the server to stop (it exits when Mallory hangs up)
attack() {
  timeout 150 $PIN "$BIN/tagserver" $TAG_PORT key.bin "$1" "$2" > "server-$3.txt" &
  local server=$!
  for _ in $(seq 50); do   # until it says it listens (it serves only one
    grep -q listening "server-$3.txt" 2> /dev/null && break   # connection)
    sleep 0.1
  done
  timeout 120 $PIN "$BIN/guesstag" $TAG_PORT "$FORGED" $SAMPLES "dump-$3.txt" \
    > "mallory-$3.txt"
  wait $server
}
{
  header "The timing attack, --release, $SAMPLES answers per guessed value"
  echo "## Alice's message: $(cat pay.txt)"
  echo "## sealed (veil gcm seal key.bin $NONCE): $(xxd -p sealed.bin | tr -d '\n')"
  echo "## Mallory's version, byte 15 XOR 08 (nonce, ciphertext): $FORGED"
  echo "## the right tag for it (from veil gcm seal of the 900 message): $RIGHT"
  for run in "leaky 0 plain" "leaky $AMP leaky" "constant $AMP constant"; do
    set -- $run
    attack "$1" "$2" "$3"
    echo
    echo "## tagserver $TAG_PORT key.bin $1 $2"
    echo "## guesstag $TAG_PORT <Mallory's version> $SAMPLES"
    head -1 "server-$3.txt"
    cat "mallory-$3.txt"
    tail -1 "server-$3.txt"
  done
} > "$R/ch12-timing-$M.txt"
{
  header "Every guessed value's fastest answer, in ns (line: byte, then 256 values)"
  for name in plain leaky constant; do
    case $name in plain) echo "## leaky, 0 ns per byte" ;;
      *) echo "## $name, $AMP ns per byte" ;; esac
    cat "dump-$name.txt"
  done
} > "$R/ch12-timing-data-$M.txt"
grep -q "^tag: $RIGHT$" mallory-leaky.txt || fail "leaky: tag not recovered"
grep -q "bob: accepted: Bob, pay Carol 900" mallory-leaky.txt \
  || fail "leaky: Bob did not accept"
grep -q "no value accepted" mallory-constant.txt \
  || fail "constant-time: Mallory got in"
grep -q "0 accepted" server-constant.txt || fail "constant-time: accepted"
# veil's own gcm open (now constant-time) agrees with Bob's server
printf '%s%s' "${FORGED:24}" "$RIGHT" | xxd -r -p > forged.bin
"$VEIL" gcm open key.bin $NONCE < forged.bin | grep -q "pay Carol 900" \
  || fail "veil gcm open refused the recovered tag"

# --- 3. The noisy clock (section 12.11) ---
{
  header "The noisy clock"
  echo "## cargo run --release --bin noisyclock"
  "$BIN/noisyclock"
} > "$R/ch12-noisy-$M.txt"
grep -q "only for s = \[31\]" "$R/ch12-noisy-$M.txt" || fail "noisy clock"

# --- 4. RSA key transport on chapter 8's tiny key (section 12.8) ---
{
  header "RSA key transport, tiny numbers (n = 3233, e = 17, d = 2753)"
  echo "## Alice's secret 1234, sent as 1234^17 mod 3233; Bob opens it"
  echo "## with d; years later Eve, holding the recording and the stolen d,"
  echo "## does the same: echo 'powmod ...' | veil calc"
  printf 'powmod 1234 17 3233\npowmod 2183 2753 3233\n' | tee calc.in
  echo "## veil calc:"
  "$VEIL" calc < calc.in | tee calc.out
} > "$R/ch12-rsa-$M.txt"
[ "$(tr '\n' ' ' < calc.out)" = "2183 1234 " ] || fail "tiny RSA"

# --- 5. The real sites: TLS 1.2 and the post-quantum key share ---
if [ "$OFFLINE" != 1 ]; then
  {
    header "TLS 1.2 at the real sites: openssl s_client -tls1_2"
    for host in $REAL_SITES; do
      echo "## $host: openssl s_client -connect $host:443 -tls1_2 -trace"
      timeout $WAIT "$OPENSSL" s_client -connect "$host:443" \
        -servername "$host" -tls1_2 -trace < /dev/null > t12.txt 2>&1 || true
      awk '/ServerHello, Length/ {f = 1} f {print} f && /random_bytes/ {exit}' \
        t12.txt
      grep -E "^New, |Peer Temp Key" t12.txt || echo "  no answer"
      echo "## $host, offering only RSA key transport:" \
           "-tls1_2 -cipher AES128-GCM-SHA256"
      timeout $WAIT "$OPENSSL" s_client -connect "$host:443" \
        -servername "$host" -tls1_2 -cipher AES128-GCM-SHA256 \
        < /dev/null 2>&1 | grep -E "^New, |Peer Temp Key|alert" | head -2 \
        || true
    done
  } > "$R/ch12-tls12-$M.txt"
  grep -q "444F574E47524401" "$R/ch12-tls12-$M.txt" \
    || fail "no DOWNGRD bytes in any TLS 1.2 ServerHello"
  {
    header "Post-quantum key shares: openssl s_client -trace, default groups"
    for host in $REAL_SITES; do
      echo "## $host: openssl s_client -connect $host:443 -trace"
      timeout $WAIT "$OPENSSL" s_client -connect "$host:443" \
        -servername "$host" -trace < /dev/null > pq.txt 2>&1 || true
      # the hellos' sizes, the offered groups, each key share's group and
      # size (not its bytes), and what the server picked
      awk '/ClientHello, Length|ServerHello, Length/ {print}
           /supported_groups/ {g = 1; print; next}
           g && /^ +extension_type/ {g = 0}
           g {print}
           /extension_type=key_share/ {print}
           /NamedGroup:/ {print}
           /key_exchange:/ {sub(/\): .*/, ")"); print}' pq.txt
      grep -E "Negotiated TLS1.3 group|Peer Temp Key|^New, " pq.txt \
        || echo "  no answer"
    done
    echo "## for comparison, offering X25519 alone:" \
         "openssl s_client -connect cloudflare.com:443 -groups x25519 -trace"
    timeout $WAIT "$OPENSSL" s_client -connect cloudflare.com:443 \
      -servername cloudflare.com -groups x25519 -trace < /dev/null 2>&1 \
      | awk '/ClientHello, Length|ServerHello, Length/ {print}
             /key_exchange:/ {sub(/\): .*/, ")"); print}'
  } > "$R/ch12-pq-$M.txt"
fi

# --- 6. What the clients on this machine offer: each one connects once to
# openssl s_server on 127.0.0.1, which prints the ClientHello it got ---
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj /CN=localhost -days 1 -keyout srv.key -out srv.pem 2> /dev/null
hello_from() {  # NAME COMMAND...: the groups and key shares NAME offers
  local name=$1
  shift
  timeout 30 "$OPENSSL" s_server -accept "127.0.0.1:$SERVER_PORT" \
    -naccept 1 -www -key srv.key -cert srv.pem -trace \
    > "hello-$name.txt" 2>&1 &
  local server=$!
  for _ in $(seq 50); do
    grep -q ACCEPT "hello-$name.txt" 2> /dev/null && break
    sleep 0.1
  done
  "$@" > /dev/null 2>&1 || true
  wait $server || true
  echo "## $name: $*" | sed "s|$OPENSSL|openssl|; s|$VEIL|veil|; s|$HOME|~|g"
  awk '/ServerHello/ {exit}
       /ClientHello, Length/ {print}
       /supported_groups/ {g = 1; print; next}
       g && /^ +extension_type/ {g = 0}
       g {print}
       /NamedGroup:/ {print}
       /key_exchange:/ {sub(/\): .*/, ")"); print}' "hello-$name.txt"
}
{
  header "What the clients here offer, seen by openssl s_server -trace"
  hello_from curl "$CURL" -sk "https://127.0.0.1:$SERVER_PORT/"
  hello_from openssl "$OPENSSL" s_client -connect "127.0.0.1:$SERVER_PORT"
  hello_from veil "$VEIL" get "https://127.0.0.1:$SERVER_PORT/" srv.pem
} < /dev/null > "$R/ch12-clients-$M.txt"

# --- 7. Unit tests ---
{
  header "cargo test"
  (cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1 | grep -E \
    "^test result|running" | head -2)
} > "$R/ch12-tests-$M.txt"
grep -q "FAILED" "$R/ch12-tests-$M.txt" && fail "cargo test"

echo "chapter 12: all referees agree ($R/ch12-*-$M.txt)"
