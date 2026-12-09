#!/usr/bin/env bash
# Chapter 11, every run in the text: chapter 10's veil against a real site
# (the wall), veil get against the four real sites with each page compared
# to curl's, a server veil cannot talk to (P-256 only), veil serve with
# chapter 9's authority and localhost certificate, reached by curl, by
# openssl s_client (also through a HelloRetryRequest) and by a headless
# Chromium, twig cloning from GitHub through veil proxy, and handshake
# times against curl's.
# Writes results/raw/ch11-*-mac.txt (or -linux.txt) and exits non-zero if
# a referee disagrees.
#   bash code/ch11-https/run.sh
#   OFFLINE=1 bash code/ch11-https/run.sh     # only the steps on 127.0.0.1
# Optional: TWIG=path/to/twig (the Git book's tool) for the clone, and
# Playwright with Chromium (CHROME=path/to/executable) for the browser.
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch11
R=$RESULTS/raw
HERE=$BOOK/code/ch11-https
rm -rf "$O" && mkdir -p "$O" "$R" "$CACHE"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2 --release)
VEIL=$BOOK/code/veil/target/release/veil
PORT=$SERVER_PORT        # veil serve
FAILPORT=$((PORT + 1))   # the P-256-only openssl s_server
PROXYPORT=8080           # veil proxy, for twig
RUNS=${RUNS:-15}         # handshakes timed per client and server

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version);" \
       "$("$OPENSSL" version | cut -d' ' -f1-2);" \
       "$("$CURL" --version | head -1 | cut -d' ' -f1-2);" \
       "$(date -u '+%Y-%m-%d %H:%M UTC')"
}
fail() { echo "FAIL: $*"; exit 1; }
# no home folders in saved files
clean() { sed -e "s|$HOME|~|g"; }
port_free() {
  if nc -z 127.0.0.1 "$1" 2>/dev/null; then
    fail "port $1 is in use: stop whatever listens there first"
  fi
}
# wait until a server's log shows it is listening (a test connection
# would count as one of its connections)
wait_log() {
  for _ in $(seq 100); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  fail "$1: no \"$2\""
}
# stop a background server and wait until its port is free again
stop() {
  kill "$1" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
  for _ in $(seq 50); do nc -z 127.0.0.1 "$2" 2>/dev/null || return 0; sleep 0.1; done
  fail "port $2 still open"
}
# every background server, stopped on exit even if a step fails
PIDS=""
trap 'for p in $PIDS; do kill "$p" 2>/dev/null || true; done' EXIT
cd "$O"

ONLINE=1
if [ "${OFFLINE:-0}" = 1 ] || ! "$CURL" -s -m 10 -o /dev/null https://example.com/; then
  ONLINE=0
  echo "network: skipped (offline): the wall, the real sites, twig and the"
  echo "  example.com timing need https://example.com and https://github.com"
fi

# The Mac's roots (the Linux box's are already a PEM file)
if [ "$M" = mac ]; then
  security find-certificate -a -p "$MAC_ROOTS_KEYCHAIN" > "$ROOTS_PEM"
else
  cp "$LINUX_ROOTS" "$ROOTS_PEM"
fi

# --- 0. unit tests: HTTP framing in pieces, the server's messages ---
{
  header "cargo test (chapter 11's modules)"
  (cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 --lib -- http tls 2>&1) \
    | grep -E "^test result|passed|failed" | head -3
} > "$R/ch11-tests-$M.txt"
grep -q " 0 failed" "$R/ch11-tests-$M.txt" || fail "cargo test"

# --- 1. The wall: chapter 10's veil connect reaches a real server, which
# expects HTTP (section 11 opening) ---
if [ $ONLINE = 1 ]; then
  {
    header "Chapter 10's veil connect against example.com"
    echo "## printf 'hello\\n' | veil connect example.com:443 roots.pem"
    printf 'hello\n' | timeout 30 "$VEIL" connect example.com:443 "$ROOTS_PEM" 2>&1 \
      | grep -v -E "^veil:    " | sed -e 's/^Date: .*/Date: .../' -e 's/^CF-RAY: .*/CF-RAY: .../'
  } > "$R/ch11-wall-$M.txt"
  grep -q "400 Bad Request" "$R/ch11-wall-$M.txt" || fail "the wall"
fi

# --- 2. veil get against the real sites, each page beside curl's ---
if [ $ONLINE = 1 ]; then
  {
    header "veil get against the real sites, and curl -s with the same User-Agent"
    echo "roots: $(grep -c 'BEGIN CERTIFICATE' "$ROOTS_PEM") (the machine's trust store)"
    for site in $REAL_SITES; do
      url=https://$site/
      echo
      echo "## veil get $url roots.pem > veil.html"
      timeout 60 "$VEIL" get "$url" "$ROOTS_PEM" > "$site-veil.html" 2> "$site.log" \
        || { cat "$site.log"; fail "veil get $url"; }
      cat "$site.log"
      "$CURL" -s -m 30 -A "veil/$("$VEIL" --version | cut -d' ' -f2)" "$url" > "$site-curl.html"
      v=$(wc -c < "$site-veil.html" | tr -d ' ')
      c=$(wc -c < "$site-curl.html" | tr -d ' ')
      if cmp -s "$site-veil.html" "$site-curl.html"; then
        echo "## page: veil $v bytes, curl $c bytes: identical"
      else
        lines=$(diff "$site-veil.html" "$site-curl.html" | grep -c '^[<>]' || true)
        echo "## page: veil $v bytes, curl $c bytes: differ ($lines lines of diff)"
        # what differs: the first few changed spots, 60 characters each
        python3 "$HERE/pagediff.py" "$site-veil.html" "$site-curl.html"
      fi
    done
  } 2>&1 | clean > "$R/ch11-sites-$M.txt"
  # example.com comes first, and its page must be curl's, byte for byte
  grep "^## page:" "$R/ch11-sites-$M.txt" | head -1 | grep -q identical \
    || fail "example.com's page differs from curl's"
  cp example.com.log "$R/ch11-get-example-$M.txt.tmp"
  { header "veil get https://example.com/ (stderr)"; cat "$R/ch11-get-example-$M.txt.tmp"; } \
    > "$R/ch11-get-example-$M.txt"
  rm "$R/ch11-get-example-$M.txt.tmp"
fi

# --- 3. Chapter 9's authority and localhost certificate, made again with
# the book's fixed keys but dated today, so that curl and a browser accept
# them whenever this runs. The keys protect nothing. ---
ROOT_D=5e2bb27e7431dd82420c6f7bb2938d8ba49d1ccb87899af535ba39d08492079c
HOST_D=ab749776bce3bb3d77ba31bc5f420a5adfa0c32b94cf4a6aa69dc00aa97e7c3e
TODAY=$(date -u +%Y%m%d000000Z)
{
  "$VEIL" ca key ourroot.key $ROOT_D
  "$VEIL" ca key localhost.key $HOST_D
  "$VEIL" ca root ourroot.key ourroot.pem "veil Book Root CA" --at "$TODAY"
  "$VEIL" ca issue ourroot.key ourroot.pem localhost.key localhost.pem \
    localhost 127.0.0.1 --at "$TODAY"
} > ca.txt
"$OPENSSL" verify -CAfile ourroot.pem localhost.pem > /dev/null \
  || fail "openssl does not accept localhost.pem"

# --- 4. A server veil cannot talk to: key exchange on P-256 only ---
port_free "$FAILPORT"
"$OPENSSL" s_server -accept "127.0.0.1:$FAILPORT" -cert localhost.pem \
  -key localhost.key -tls1_3 -groups P-256 -www > p256-server.txt 2>&1 &
SPID=$!; PIDS="$PIDS $!"
wait_log p256-server.txt ACCEPT
{
  header "veil against a server that offers only P-256 key exchange"
  echo "## openssl s_server -accept 127.0.0.1:$FAILPORT -cert localhost.pem" \
       "-key localhost.key -tls1_3 -groups P-256 -www"
  echo "## veil get https://localhost:$FAILPORT/ ourroot.pem"
  "$VEIL" get "https://localhost:$FAILPORT/" ourroot.pem 2>&1 && fail "P-256 accepted"
  echo "(exit $?)"
  stop $SPID "$FAILPORT"
  echo "## what s_server printed"
  grep -E "error" p256-server.txt | sed 's/^[0-9A-F]*:error:/error:/'
} > "$R/ch11-p256-$M.txt" 2>&1
grep -q "handshake_failure (40)" "$R/ch11-p256-$M.txt" || fail "P-256 alert"

# --- 5. veil serve, reached by curl, openssl and a browser ---
port_free "$PORT"
"$VEIL" serve --cert localhost.pem --key localhost.key --port "$PORT" \
  > serve.txt 2>&1 &
VPID=$!; PIDS="$PIDS $!"
wait_log serve.txt serving
URL=https://localhost:$PORT/
{
  header "curl and openssl against veil serve"
  echo "## curl --cacert ourroot.pem $URL"
  "$CURL" -s -m 20 --cacert ourroot.pem "$URL"
  echo "(exit $?)"
  echo "## curl $URL (the machine's own roots only)"
  "$CURL" -s -m 20 "$URL" > /dev/null 2> curl-err.txt && fail "curl trusted us"
  echo "(exit $?) $(cat curl-err.txt)"
  echo "## printf 'GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n' |" \
       "openssl s_client -connect localhost:$PORT -tls1_3 -CAfile ourroot.pem" \
       "-servername localhost -ign_eof"
  printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' \
    | "$OPENSSL" s_client -connect "localhost:$PORT" -tls1_3 \
      -CAfile ourroot.pem -servername localhost -ign_eof 2>&1 \
    | grep -E "^(Protocol|Ciphersuite|Peer|Verif|Verify return|Server Temp|Negotiated|Signature|HTTP/|Content-Length|subject=|issuer=|depth=)|^<h1>"
  echo "## openssl s_client ... -groups P-256:X25519 -msg (a key share veil" \
       "cannot use: HelloRetryRequest)"
  "$OPENSSL" s_client -connect "localhost:$PORT" -tls1_3 -CAfile ourroot.pem \
    -servername localhost -groups P-256:X25519 -msg < /dev/null 2>&1 \
    | grep -E "ClientHello|ServerHello|Verify return code"
} > "$R/ch11-clients-$M.txt" 2>&1
grep -q "Hello from veil" "$R/ch11-clients-$M.txt" || fail "curl"
grep -c "Verify return code: 0 (ok)" "$R/ch11-clients-$M.txt" | grep -q 2 \
  || fail "openssl s_client did not verify veil"

# The browser: a headless Chromium through Playwright, if this machine has
# it. Its only trust change is a flag naming our localhost key, for this
# one process; no keychain or trust setting is touched.
SPKI=$("$OPENSSL" x509 -in localhost.pem -pubkey -noout \
  | "$OPENSSL" pkey -pubin -outform DER | "$OPENSSL" dgst -sha256 -binary \
  | "$OPENSSL" base64)
BROWSER=0
if command -v node > /dev/null && NODE_PATH=$(npm root -g 2>/dev/null) \
   node -e "require('playwright')" 2>/dev/null; then
  BROWSER=1
  : "${CHROME:=$(ls -d "$HOME"/Library/Caches/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell 2>/dev/null | tail -1)}"
  export CHROME NODE_PATH=$(npm root -g)
  {
    header "A headless Chromium against veil serve"
    echo "## node browser.cjs $URL (no flags)"
    node "$HERE/browser.cjs" "$URL" || true
    echo "## node browser.cjs $URL $SPKI page.png"
    echo "## (SPKI: base64 of SHA-256 of localhost.pem's public key)"
    node "$HERE/browser.cjs" "$URL" "$SPKI" "$R/ch11-browser-$M.png"
  } 2>&1 | clean > "$R/ch11-browser-$M.txt"
  grep -q "^status: 200" "$R/ch11-browser-$M.txt" || fail "browser"
else
  echo "browser: skipped (no Playwright here); the text says what to do"
  # the connections the browser would have made
  for _ in 1 2; do "$CURL" -s -m 5 --cacert ourroot.pem "$URL" > /dev/null || true; done
fi
stop $VPID "$PORT"
{
  header "What veil serve printed, one connection after another"
  sed -E 's/127\.0\.0\.1:[0-9]+/127.0.0.1:PORT/' serve.txt
} > "$R/ch11-serve-$M.txt"
grep -q "HelloRetryRequest" "$R/ch11-serve-$M.txt" || fail "no HelloRetryRequest"

# --- 6. twig clones from GitHub through veil proxy ---
TWIG=${TWIG:-$(command -v twig || true)}
if [ $ONLINE = 1 ] && [ -n "$TWIG" ]; then
  port_free "$PROXYPORT"
  "$VEIL" proxy "$PROXYPORT" github.com "$ROOTS_PEM" --count 3 > proxy.txt 2>&1 &
  PPID_=$!; PIDS="$PIDS $!"
  wait_log proxy.txt "http://127.0.0.1"
  {
    header "twig clone through veil proxy, then git fsck"
    echo "## $(basename "$TWIG") --version: $("$TWIG" --version)"
    echo "## veil proxy $PROXYPORT github.com roots.pem"
    echo "## twig clone http://127.0.0.1:$PROXYPORT/octocat/Hello-World.git hello"
    timeout 120 "$TWIG" clone "http://127.0.0.1:$PROXYPORT/octocat/Hello-World.git" hello 2>&1
    stop $PPID_ "$PROXYPORT"
    echo "## what veil proxy printed"
    cat proxy.txt
    echo "## git -C hello fsck --full; echo \$?"
    git -C hello fsck --full 2>&1; echo "$?"
    echo "## git -C hello log --oneline"
    git -C hello log --oneline
  } 2>&1 | clean > "$R/ch11-twig-$M.txt"
  grep -q "^0$" "$R/ch11-twig-$M.txt" || fail "git fsck"
elif [ $ONLINE = 1 ]; then
  echo "twig: skipped (set TWIG=path/to/twig, built from the Git book)"
fi

# --- 7. Handshake times: veil get against curl, $RUNS of each, taking
# turns, against example.com and against veil serve on this machine ---
stats() {
  python3 -c '
import statistics, sys
xs = sorted(float(x) for x in sys.stdin.read().split())
print(f"median {statistics.median(xs):.1f} ms, min {xs[0]:.1f}, max {xs[-1]:.1f} ({len(xs)} runs)")'
}
time_pair() {   # time_pair URL CAFILE
  : > veil.ms; : > check.ms; : > curl.ms
  for _ in $(seq "$RUNS"); do
    "$VEIL" get "$1" "$2" 2> get.txt > /dev/null
    sed -n 's/^veil: handshake: \(.*\) ms$/\1/p' get.txt >> veil.ms
    sed -n 's/^veil: .*signature: \(.*\) ms)$/\1/p' get.txt >> check.ms
    "$CURL" -s -o /dev/null --cacert "$2" -w '%{time_connect} %{time_appconnect}\n' "$1" \
      | awk '{ printf "%.1f\n", ($2 - $1) * 1000 }' >> curl.ms
  done
  echo "veil: $(stats < veil.ms)"
  echo "      of which checking signatures: $(stats < check.ms)"
  echo "curl: $(stats < curl.ms)"
}
port_free "$PORT"
"$VEIL" serve --cert localhost.pem --key localhost.key --port "$PORT" \
  --count $((2 * RUNS)) > serve-timing.txt 2>&1 &
VPID=$!; PIDS="$PIDS $!"
wait_log serve-timing.txt serving
{
  header "Handshake time (TCP connected to handshake done), --release"
  echo "## against veil serve on 127.0.0.1 (no network)"
  time_pair "$URL" ourroot.pem
  stop $VPID "$PORT"
  if [ $ONLINE = 1 ]; then
    echo "## against example.com (over the network)"
    time_pair https://example.com/ "$ROOTS_PEM"
  fi
} > "$R/ch11-timing-$M.txt"
cat "$R/ch11-timing-$M.txt"

grep -rn -E "/Users/|/home/" "$R"/ch11-*-$M.txt && fail "home path in results"
echo "ch11: all checks passed ($M)"
