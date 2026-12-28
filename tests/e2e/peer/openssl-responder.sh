#!/bin/sh
# Serves the certificate status of an authority with OpenSSL:
# responder.sh ISSUER LIST SIGNER PORT
#
# LIST is a file of gen-pki.sh, and SIGNER signs the responses.
set -eu
issuer=$1 list=$2 signer=$3 port=$4
index=$(mktemp)
while read -r cert status; do
  serial=$(openssl x509 -in "/pki/$cert.pem" -noout -serial | cut -d= -f2)
  case $status in
    good) printf 'V\t490101000000Z\t\t' ;;
    revoked) printf 'R\t490101000000Z\t250101000000Z,keyCompromise\t' ;;
  esac
  printf '%s\tunknown\t/CN=%s\n' "$serial" "$cert"
done < "/pki/$list" > "$index"
exec openssl ocsp -index "$index" -port "$port" -CA "/pki/$issuer.pem" \
  -rsigner "/pki/$signer.pem" -rkey "/pki/$signer.key" -ndays 1 -ignore_err -text
