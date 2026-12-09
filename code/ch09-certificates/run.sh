#!/usr/bin/env bash
# Chapter 9, every run in the text: DER read by hand and by `veil der`, a
# real certificate's fields by `veil cert show` next to openssl's, the
# chains of the four real sites checked by `veil verify-chain` and by
# `openssl verify`, three failures on purpose, PEM keys in both labels,
# and veil as its own certificate authority for localhost, checked by
# openssl. Writes results/raw/ch09-*-mac.txt (or -linux.txt) and exits
# non-zero if a referee disagrees.
#   bash code/ch09-certificates/run.sh          (saved chains, offline)
#   FETCH=1 bash code/ch09-certificates/run.sh  (fetch the chains again)
set -eo pipefail
source "$(dirname "$0")/../lab/env.sh"
set -u

case "$(uname -s)" in Darwin) M=mac ;; *) M=linux ;; esac
O=$OUT/ch09
R=$RESULTS/raw
CHAINS=$R/ch09-chains          # the sites' chains as fetched, kept in git
FETCH=${FETCH:-0}
WAIT=15                         # seconds to wait for a site
rm -rf "$O" && mkdir -p "$O" "$R" "$CHAINS"
(cd "$BOOK/code/veil" && nice -n 19 cargo build -q -j 2 --release --bins)
VEIL=$BOOK/code/veil/target/release/veil

header() {
  echo "# $1. $M: $(uname -sr), $(uname -m);" \
       "$(cd "$BOOK/code/veil" && rustc --version);" \
       "$("$OPENSSL" version | cut -d' ' -f1-2); $(date -u +%Y-%m-%d)"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
# seconds since 1970 for a time like 20261209000000Z (openssl -attime)
epoch() {
  python3 -c "import calendar, time, sys
print(calendar.timegm(time.strptime(sys.argv[1], '%Y%m%d%H%M%SZ')))" "$1"
}
cd "$O"
NOW=$FIXED_NOW                  # 2026-12-09, the day the chains were fetched
LATER=20270301000000Z           # after every leaf below has expired

# --- 0. The trust store: the roots this machine ships with ---
if [ $M = mac ]; then
  security find-certificate -a -p "$MAC_ROOTS_KEYCHAIN" > roots.pem
else
  cp "$LINUX_ROOTS" roots.pem
fi
NROOTS=$(grep -c 'BEGIN CERTIFICATE' roots.pem)

# --- 1. The four sites' chains. openssl is the only thing here that can
# talk to a website: veil cannot, yet. Each site is asked twice: as openssl
# asks by default (the ECDSA chain) and offering RSA signatures only. ---
fetch() {  # HOST KIND OUT
  local extra=""
  [ "$2" = rsa ] && extra="-sigalgs rsa_pss_rsae_sha256:rsa_pkcs1_sha256"
  # shellcheck disable=SC2086
  timeout $WAIT "$OPENSSL" s_client -connect "$1:443" -servername "$1" \
    -showcerts $extra < /dev/null > fetched.txt 2> /dev/null || true
  grep -q 'BEGIN CERTIFICATE' fetched.txt \
    || fail "no answer from $1 within $WAIT s: check the network, or run" \
            "without FETCH=1 to use the chains saved in $CHAINS"
  {
    echo "# $1, $2 chain as sent, fetched $(date -u +%Y-%m-%dT%H:%MZ) with" \
         "$("$OPENSSL" version | cut -d' ' -f1-2) s_client -showcerts $extra"
    awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' fetched.txt
  } > "$3"
}
for host in $REAL_SITES; do
  for kind in ecdsa rsa; do
    f=$CHAINS/$host-$kind.pem
    if [ "$FETCH" = 1 ] || [ ! -s "$f" ]; then fetch "$host" $kind "$f"; fi
  done
done

# --- 2. DER by hand: an INTEGER, a SEQUENCE, two OIDs (section 9.4) ---
{
  header "DER by hand (section 9.4)"
  for bytes in 020105 30060201050101ff 0603550403 06072a8648ce3d0201; do
    echo "$bytes" | xxd -r -p > tiny.der
    echo "## $bytes: veil der tiny.der"
    "$VEIL" der tiny.der
    echo "## openssl asn1parse -inform DER -in tiny.der"
    "$OPENSSL" asn1parse -inform DER -in tiny.der
  done
} > "$R/ch09-tiny-$M.txt"
grep -q "OID 1.2.840.10045.2.1" "$R/ch09-tiny-$M.txt" || fail "tiny OID"

# --- 3. A real certificate: github.com's, as veil and openssl read it ---
cp "$CHAINS"/*.pem .            # the commands below name them as they are
GH=github.com-ecdsa.pem
{
  header "github.com's certificate, read (sections 9.7 and 9.8)"
  echo "## veil der $GH 24"
  "$VEIL" der $GH 24
  echo "## openssl asn1parse -in $GH (first 24 lines)"
  "$OPENSSL" asn1parse -in $GH | head -24
  echo "## veil cert show $GH"
  "$VEIL" cert show $GH
  echo "## openssl x509 -in $GH -noout -text"
  "$OPENSSL" x509 -in $GH -noout -text
} > "$R/ch09-show-$M.txt"
grep -q "subjectAltName: DNS:github.com" "$R/ch09-show-$M.txt" \
  || fail "veil cert show"

# --- 4. Every chain: veil verify-chain and openssl verify (section 9.9) ---
AT=$(epoch $NOW)
ossl_verify() {  # HOST CHAINFILE TIME: openssl's verdict, one line
  "$OPENSSL" x509 -in "$2" -out leaf.pem
  "$OPENSSL" verify -attime "$(epoch "$3")" -CAfile roots.pem \
    -untrusted "$2" -purpose sslserver -verify_hostname "$1" leaf.pem 2>&1 \
    | grep -E '^error [0-9]+ at|: OK$' | head -1 | sed 's/^leaf.pem: //' \
    || true
}
veil_verdict() {  # the last line veil printed: the verdict or the error
  tail -1 "$1" | sed 's/^veil: error: //; s/^verdict: //'
}
{
  header "The real sites' chains, checked at $NOW (section 9.9)"
  echo "## trust store: $NROOTS root certificates"
  echo "## chains in results/raw/ch09-chains, fetched on the date in their" \
       "first line"
  for host in $REAL_SITES; do
    for kind in ecdsa rsa; do
      f=$host-$kind.pem
      echo
      echo "## veil verify-chain $host $host-$kind.pem roots.pem --at $NOW"
      "$VEIL" verify-chain "$host" "$f" roots.pem --at $NOW > v.txt 2>&1 \
        || true
      cat v.txt
      o=$(ossl_verify "$host" "$f" $NOW)
      echo "## openssl verify -attime $AT -CAfile roots.pem -untrusted" \
           "$host-$kind.pem -purpose sslserver -verify_hostname $host" \
           "leaf.pem"
      echo "$o"
      grep -q '^verdict: OK' v.txt || fail "veil refused $host $kind"
      [ "$o" = OK ] || fail "openssl refused $host $kind: $o"
    done
  done
  # No real chain above uses PSS, so openssl makes one certificate that
  # does (a fresh random RSA key each run; only the verdict is the point).
  echo
  echo "## openssl req -x509 -newkey rsa:2048 -sha256 -sigopt" \
       "rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -subj /CN=pss.test" \
       "-addext subjectAltName=DNS:pss.test ... -out pss.pem"
  "$OPENSSL" req -x509 -newkey rsa:2048 -keyout pss.key -nodes -out pss.pem \
    -subj /CN=pss.test -days 30 -sha256 -sigopt rsa_padding_mode:pss \
    -sigopt rsa_pss_saltlen:32 -addext subjectAltName=DNS:pss.test \
    2> /dev/null
  echo "## veil verify-chain pss.test pss.pem pss.pem (now)"
  "$VEIL" verify-chain pss.test pss.pem pss.pem > v.txt 2>&1 || true
  cat v.txt
  grep -q '^verdict: OK' v.txt || fail "veil refused the PSS certificate"
} > "$R/ch09-chains-$M.txt"

# --- 5. Three failures on purpose (section 9.10) ---
# a broken byte: the last byte of github.com's signature, XORed with 01
"$OPENSSL" x509 -in "$GH" -outform DER -out leaf.der
python3 -c "import sys
b = bytearray(open(sys.argv[1], 'rb').read()); b[-1] ^= 1
open(sys.argv[2], 'wb').write(b)" leaf.der broken.der
{
  "$OPENSSL" x509 -inform DER -in broken.der
  awk '/BEGIN/ {n++} n > 1' "$GH"
} > broken-chain.pem
CF=cloudflare.com-ecdsa.pem
{
  header "Three failures on purpose (section 9.10)"
  i=0
  for run in "github.com $CF $NOW" "github.com $GH $LATER" \
             "github.com broken-chain.pem $NOW"; do
    set -- $run
    i=$((i + 1))
    echo
    echo "## $i. veil verify-chain $1 $2 roots.pem --at $3"
    "$VEIL" verify-chain "$1" "$2" roots.pem --at "$3" > v.txt 2>&1 \
      && fail "veil accepted failure $i"
    cat v.txt
    echo "## openssl verify -attime $(epoch "$3") ... -verify_hostname $1"
    o=$(ossl_verify "$1" "$2" "$3")
    echo "$o"
    [ "$o" != OK ] || fail "openssl accepted failure $i"
  done
} > "$R/ch09-failures-$M.txt"

# --- 6. Keys in PEM: veil reads "EC PRIVATE KEY" and openssl's
# "PRIVATE KEY" (PKCS #8) alike (section 9.11) ---
# The book's two test keys, made once with `veil ca key FILE` and fixed
# here so every byte repeats. They protect nothing.
ROOT_D=5e2bb27e7431dd82420c6f7bb2938d8ba49d1ccb87899af535ba39d08492079c
HOST_D=ab749776bce3bb3d77ba31bc5f420a5adfa0c32b94cf4a6aa69dc00aa97e7c3e
{
  header "Keys in PEM, both labels (section 9.11)"
  echo "## veil ca key ourroot.key <the book's fixed root key>"
  "$VEIL" ca key ourroot.key $ROOT_D
  echo "## veil ca key localhost.key <the book's fixed localhost key>"
  "$VEIL" ca key localhost.key $HOST_D
  echo "## openssl pkey -in localhost.key -out localhost.p8"
  "$OPENSSL" pkey -in localhost.key -out localhost.p8
  echo "## veil key show localhost.key"
  "$VEIL" key show localhost.key
  echo "## veil key show localhost.p8"
  "$VEIL" key show localhost.p8
  echo "## openssl pkey -in localhost.p8 -noout -text (the pub: lines)"
  "$OPENSSL" pkey -in localhost.p8 -noout -text \
    | sed -n '/^pub:/,/^ASN1/p' | sed '$d'
} > "$R/ch09-keys-$M.txt"
A=$("$VEIL" key show localhost.key | tail -1)
B=$("$VEIL" key show localhost.p8 | tail -1)
P=$("$OPENSSL" pkey -in localhost.p8 -pubout -outform DER | tail -c 65 \
  | xxd -p | tr -d '\n')
[ "$A" = "$B" ] && [ "$A" = "P-256 public point: $P" ] || fail "PEM keys"

# --- 7. Our own certificate authority (sections 9.12 and 9.13) ---
{
  header "veil as a certificate authority, at $NOW (section 9.12)"
  echo "## veil ca root ourroot.key ourroot.pem \"veil Book Root CA\"" \
       "--at $NOW"
  "$VEIL" ca root ourroot.key ourroot.pem "veil Book Root CA" --at $NOW
  echo "## veil ca issue ourroot.key ourroot.pem localhost.key" \
       "localhost.pem localhost 127.0.0.1 --at $NOW"
  "$VEIL" ca issue ourroot.key ourroot.pem localhost.key localhost.pem \
    localhost 127.0.0.1 --at $NOW
  echo "## shasum -a 256 ourroot.pem localhost.pem (the same on any machine)"
  shasum -a 256 ourroot.pem localhost.pem 2>/dev/null \
    || sha256sum ourroot.pem localhost.pem
  echo "## openssl verify -CAfile ourroot.pem localhost.pem"
  if [ "$(date -u +%Y%m%d%H%M%SZ)" \< 20270309000000Z ]; then
    "$OPENSSL" verify -CAfile ourroot.pem localhost.pem
  else
    echo "(skipped: localhost.pem expired on 2027-03-09; see -attime below)"
  fi
  echo "## openssl verify -attime $AT -CAfile ourroot.pem -purpose" \
       "sslserver -verify_hostname localhost -verify_ip 127.0.0.1" \
       "localhost.pem"
  "$OPENSSL" verify -attime "$AT" -CAfile ourroot.pem -purpose sslserver \
    -verify_hostname localhost -verify_ip 127.0.0.1 localhost.pem
  echo "## veil verify-chain localhost localhost.pem ourroot.pem --at $NOW"
  "$VEIL" verify-chain localhost localhost.pem ourroot.pem --at $NOW
  echo "## veil verify-chain 127.0.0.1 localhost.pem ourroot.pem --at $NOW" \
       "| tail -1"
  "$VEIL" verify-chain 127.0.0.1 localhost.pem ourroot.pem --at $NOW \
    | tail -1
  echo "## openssl verify -attime $AT -CAfile roots.pem localhost.pem" \
       "(the Mac's roots do not know ours)"
  "$OPENSSL" verify -attime "$AT" -CAfile roots.pem localhost.pem 2>&1 \
    | grep -E '^error' | head -1 || true
} > "$R/ch09-ca-$M.txt"
grep -q "^localhost.pem: OK" "$R/ch09-ca-$M.txt" || fail "openssl verify"
{
  header "Our certificates, read by openssl and veil (section 9.13)"
  echo "## openssl x509 -in ourroot.pem -noout -text"
  "$OPENSSL" x509 -in ourroot.pem -noout -text
  echo "## openssl x509 -in localhost.pem -noout -text"
  "$OPENSSL" x509 -in localhost.pem -noout -text
  echo "## veil cert show localhost.pem"
  "$VEIL" cert show localhost.pem
  echo "## veil der localhost.pem"
  "$VEIL" der localhost.pem
} > "$R/ch09-ourcerts-$M.txt"
grep -q "DNS:localhost, IP Address:127.0.0.1" "$R/ch09-ourcerts-$M.txt" \
  || fail "openssl x509 -text of localhost.pem"

(cd "$BOOK/code/veil" && nice -n 19 cargo test -q -j 2 2>&1) \
  | { header "cargo test ($("$VEIL" --version))"; cat; } \
  > "$R/ch09-tests-$M.txt"
grep -q "test result: ok" "$R/ch09-tests-$M.txt" || fail "tests"
[ "$("$VEIL" --version)" = "veil 0.9.0" ] || fail "version"

echo "ch09: all runs match (results/raw/ch09-*-$M.txt)"
