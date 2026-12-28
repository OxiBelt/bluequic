#!/bin/sh
# Generates the certificates of one run: gen-pki.sh DIR SERVER_NAME LEAF_URL CA_URL
#
#   root ── inter ── good, revoked, unknown   certificates for SERVER_NAME
#    │        ├───── client-good, client-revoked
#    │        └───── delegate                 may sign the status of the others
#    └ (its responder is at CA_URL; that of `inter` at LEAF_URL)
#   stranger                                  another authority
#
# NAME.pem is a certificate, NAME.key its key and NAME.chain what a peer sends.
# ISSUER.good and ISSUER.revoked list the certificates that a responder for
# ISSUER knows, one `NAME STATUS` per line; `unknown` is in no list. The keys
# are for one run: everybody may read them.
set -eu
dir=$1 name=$2 leaf_url=$3 ca_url=$4
mkdir -p "$dir"
cd "$dir"

key() {
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"
}

# self_signed NAME
self_signed() {
  key "$1"
  openssl req -new -x509 -key "$1.key" -out "$1.pem" -days 2 -subj "/CN=bluequic e2e $1" \
    -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign,digitalSignature
}

# issue NAME ISSUER EXTENSIONS
issue() {
  key "$1"
  printf '%b' "$3" > "$1.ext"
  openssl req -new -key "$1.key" -subj "/CN=bluequic e2e $1" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -days 2 \
    -set_serial "0x7$(openssl rand -hex 15)1" -extfile "$1.ext" -out "$1.pem"
  rm "$1.csr" "$1.ext"
}

leaf() {
  issue "$1" inter "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n$2\nauthorityInfoAccess=OCSP;URI:$leaf_url\n"
  cat "$1.pem" inter.pem > "$1.chain"
}

self_signed root
self_signed stranger
issue inter root "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign,digitalSignature\nauthorityInfoAccess=OCSP;URI:$ca_url\n"
issue delegate inter "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,OCSPSigning\nnoCheck=ignored\n"
for cert in good revoked unknown; do
  leaf "$cert" "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:$name"
done
for cert in client-good client-revoked; do
  leaf "$cert" "extendedKeyUsage=clientAuth"
done

printf '%s\n' 'good good' 'revoked revoked' 'client-good good' 'client-revoked revoked' > inter.good
echo 'inter good' > root.good
echo 'inter revoked' > root.revoked
chmod -R a+rX .
