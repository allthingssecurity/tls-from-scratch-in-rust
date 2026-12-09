#!/usr/bin/env bash
# Chapter 10, every run in the text: HKDF against RFC 5869 and openssl;
# RFC 8448's example handshake replayed through veil, every value compared;
# a real handshake between openssl s_client and openssl s_server on
# localhost, captured with -msg; veil connecting to openssl s_server with
# chapter 9's certificate authority; and one failure, veil refusing a
# certificate from an authority it does not trust, with the alert both
# sides print. Writes results/raw/ch10-*-mac.txt (or -linux.txt) and exits
# non-zero if a referee disagrees.
#   bash code/ch10-handshake/run.sh
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch10
R=$RESULTS/raw
rm -rf "$O" && mkdir -p "$O" "$R" "$CACHE"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2 --bins --examples)
BIN=$BOOK/code/veil/target/debug
VEIL=$BIN/veil
PORT=$SERVER_PORT

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version);" \
       "$("$OPENSSL" version | cut -d' ' -f1-2); $(date -u +%Y-%m-%d)"
}
fail() { echo "FAIL: $*"; exit 1; }
cd "$O"

# The RFCs, once, from the addresses env.sh pins
for rfc in 5869 8448; do
  f=$CACHE/rfc$rfc.txt
  url=RFC$rfc; [ -s "$f" ] || curl -fsS -o "$f" "${!url}.txt"
done

# --- the server: openssl s_server on 127.0.0.1, one connection, never
# left running. A port check first, and a watchdog that stops it after
# 30 s whatever happens (its own output goes nowhere). ---
SERVER_PID=
port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; }
start_server() {  # start_server LOGFILE [s_server options]
  local log=$1; shift
  port_open && fail "port $PORT is in use; set SERVER_PORT"
  "$OPENSSL" s_server -accept "127.0.0.1:$PORT" -tls1_3 -naccept 1 "$@" \
    > "$log" 2>&1 &
  SERVER_PID=$!
  ( sleep 30; kill "$SERVER_PID" ) > /dev/null 2>&1 &
  # s_server prints ACCEPT once it listens (a test connection would use
  # up its one connection)
  local i
  for i in $(seq 50); do grep -q ACCEPT "$log" && return 0; sleep 0.1; done
  fail "s_server did not start: $(cat "$log")"
}
stop_server() {
  kill "$SERVER_PID" 2> /dev/null || true
  wait "$SERVER_PID" 2> /dev/null || true
}
trap stop_server EXIT

# --- 1. HKDF (section 10.5): RFC 5869 A.1 to A.3, veil and openssl ---
ossl_hkdf() {  # ossl_hkdf SALT IKM INFO LEN
  local opts=(-kdfopt digest:SHA256 -kdfopt "hexkey:$2")
  [ -n "$1" ] && opts+=(-kdfopt "hexsalt:$1")
  [ -n "$3" ] && opts+=(-kdfopt "hexinfo:$3")
  "$OPENSSL" kdf -keylen "$4" "${opts[@]}" HKDF | tr -d ':' \
    | tr 'A-F' 'a-f'
}
seq_hex() { python3 -c "print(bytes(range($1, $2)).hex())"; }
{
  header "HKDF-SHA-256 against RFC 5869 (appendix A.1 to A.3) and openssl"
  n=0
  while read -r name salt ikm info len prk okm; do
    [ "$salt" = - ] && salt=
    [ "$info" = - ] && info=
    p=$("$VEIL" hkdf extract "$salt" "$ikm")
    k=$("$VEIL" hkdf expand "$p" "$info" "$len")
    o=$(ossl_hkdf "$salt" "$ikm" "$info" "$len")
    echo "## $name: salt ${#salt} hex digits, IKM ${#ikm}, info ${#info}," \
         "L = $len"
    echo "  PRK, RFC 5869:  $prk"
    echo "  PRK, veil:      $p"
    echo "  OKM, RFC 5869:  $okm"
    echo "  OKM, veil:      $k"
    echo "  OKM, openssl:   $o"
    [ "$p" = "$prk" ] && [ "$k" = "$okm" ] && [ "$o" = "$okm" ] \
      || fail "HKDF $name"
    n=$((n + 1))
  done <<EOF
A.1 000102030405060708090a0b0c 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b f0f1f2f3f4f5f6f7f8f9 42 077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5 3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865
A.2 $(seq_hex 96 176) $(seq_hex 0 80) $(seq_hex 176 256) 82 06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244 b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87
A.3 - 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b - 42 19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04 8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8
EOF
  echo "## $n test cases, all equal"
} > "$R/ch10-hkdf-$M.txt"

# --- 2. RFC 8448 section 3, replayed (section 10.10) ---
# openssl's -attime takes seconds since 1970: 2026-07-29 00:00:00 UTC, the
# day before the RFC's certificate expired, and FIXED_NOW, 2026-12-09.
BEFORE=1785283200
FIXED=1796774400
{
  header "RFC 8448 section 3 replayed through veil"
  echo "## cargo run -q --example rfc8448 -- rfc8448.txt"
  "$BIN/examples/rfc8448" "$CACHE/rfc8448.txt" "$O"
  echo "## openssl, the referee, on the same certificate and signature"
  "$OPENSSL" x509 -inform DER -in cert.der -out cert.pem
  "$OPENSSL" x509 -in cert.pem -noout -subject -issuer -dates
  echo "## openssl verify -attime $BEFORE (2026-07-29) -CAfile cert.pem cert.pem"
  "$OPENSSL" verify -attime $BEFORE -CAfile cert.pem cert.pem 2>&1
  echo "## openssl verify -attime $FIXED (2026-12-09) -CAfile cert.pem cert.pem"
  "$OPENSSL" verify -attime $FIXED -CAfile cert.pem cert.pem 2>&1 || true
  echo "## openssl dgst -sha256 -sigopt rsa_padding_mode:pss" \
       "-sigopt rsa_pss_saltlen:32 -verify (the CertificateVerify)"
  "$OPENSSL" x509 -in cert.pem -noout -pubkey > cert.pub
  "$OPENSSL" dgst -sha256 -sigopt rsa_padding_mode:pss \
    -sigopt rsa_pss_saltlen:32 -verify cert.pub -signature cv-signature.bin \
    cv-signed.bin
} > "$R/ch10-rfc8448-$M.txt" || fail "RFC 8448: $(tail -3 "$R/ch10-rfc8448-$M.txt")"
grep -q '^41 values computed by veil 0.10.0, 41 equal to RFC 8448$' \
  "$R/ch10-rfc8448-$M.txt" || fail "RFC 8448 count"
grep -q 'CertificateVerify: rsa_pss_rsae_sha256.*: valid$' \
  "$R/ch10-rfc8448-$M.txt" \
  || fail "RFC 8448 CertificateVerify"

# --- chapter 9's certificate authority and its localhost certificate,
# made exactly as chapter 9 made them: the same two test keys, the same
# root (dated FIXED_NOW, valid ten years). The localhost certificate is
# issued with today's date, because chapter 9's ran out on 2027-03-09
# and veil checks a live server's dates against the clock. ---
ROOT_D=5e2bb27e7431dd82420c6f7bb2938d8ba49d1ccb87899af535ba39d08492079c
HOST_D=ab749776bce3bb3d77ba31bc5f420a5adfa0c32b94cf4a6aa69dc00aa97e7c3e
"$VEIL" ca key ourroot.key $ROOT_D > /dev/null
"$VEIL" ca key localhost.key $HOST_D > /dev/null
"$VEIL" ca root ourroot.key ourroot.pem "veil Book Root CA" \
  --at "$FIXED_NOW" > /dev/null
"$VEIL" ca issue ourroot.key ourroot.pem localhost.key localhost.pem \
  localhost 127.0.0.1 > /dev/null
SERVE=(-cert localhost.pem -key localhost.key -rev)

# --- 3. a real handshake, openssl with openssl (section 10.2) ---
start_server s_server-capture.txt "${SERVE[@]}"
(printf 'hello\n'; sleep 1) | timeout 10 "$OPENSSL" s_client \
  -connect 127.0.0.1:$PORT -servername localhost -tls1_3 \
  -ciphersuites TLS_AES_128_GCM_SHA256 -groups x25519 -CAfile ourroot.pem -msg \
  > s_client-capture.txt 2>&1 || true
stop_server
{
  header "openssl s_client -msg against openssl s_server on localhost"
  echo "## openssl s_server -accept 127.0.0.1:$PORT -tls1_3" \
       "-cert localhost.pem -key localhost.key -rev"
  echo "## openssl s_client -connect 127.0.0.1:$PORT -servername localhost" \
       "-tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -groups x25519" \
       "-CAfile ourroot.pem -msg"
  cat s_client-capture.txt
  echo "## what s_server printed"
  cat s_server-capture.txt
  echo "## python3 dissect.py s_client-capture.txt: the ClientHello, field" \
       "by field"
  python3 "$BOOK/code/ch10-handshake/dissect.py" s_client-capture.txt
} > "$R/ch10-capture-$M.txt"
grep -q 'Verification: OK' s_client-capture.txt || fail "s_client capture"
grep -q 'ClientHello' s_client-capture.txt || fail "no ClientHello in -msg"

# --- 4. veil connects (section 10.11) ---
start_server s_server-veil.txt "${SERVE[@]}"
printf 'Hello from veil\n' | timeout 10 "$VEIL" connect localhost:$PORT \
  ourroot.pem > veil-connect.txt 2>&1 || true
stop_server
{
  header "veil connect to openssl s_server -rev on localhost"
  echo "## printf 'Hello from veil\\n' | veil connect localhost:$PORT ourroot.pem"
  cat veil-connect.txt
  echo "## what s_server printed"
  cat s_server-veil.txt
} > "$R/ch10-connect-$M.txt"
grep -q '^liev morf olleH$' veil-connect.txt || fail "no reversed reply"
grep -q 'CONNECTION ESTABLISHED' s_server-veil.txt || fail "s_server"

# --- 5. an authority veil does not trust (section 10.12) ---
case "$M" in
  mac) security find-certificate -a -p "$MAC_ROOTS_KEYCHAIN" > roots.pem ;;
  *) cp "$LINUX_ROOTS" roots.pem ;;
esac
start_server s_server-alert.txt "${SERVE[@]}"
printf 'Hello from veil\n' | timeout 10 "$VEIL" connect localhost:$PORT \
  roots.pem > veil-alert.txt 2>&1 && fail "veil trusted an unknown CA"
stop_server
{
  header "veil connect with the system's roots: chapter 9's CA is not one"
  echo "## printf 'Hello from veil\\n' | veil connect localhost:$PORT roots.pem"
  cat veil-alert.txt
  echo "## exit status non-zero"
  echo "## what s_server printed"
  cat s_server-alert.txt
} > "$R/ch10-alert-$M.txt"
grep -q 'alert number 48' s_server-alert.txt || fail "no unknown_ca at s_server"

# --- 6. the unit tests ---
(cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1) \
  | { header "cargo test ($("$VEIL" --version))"; cat; } \
  > "$R/ch10-tests-$M.txt"
grep -q "test result: FAILED" "$R/ch10-tests-$M.txt" && fail "tests"
grep -q "test result: ok" "$R/ch10-tests-$M.txt" || fail "tests"

echo "ch10: all runs match (results/raw/ch10-*-$M.txt)"
