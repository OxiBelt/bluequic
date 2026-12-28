#!/bin/sh
# Serves the certificate status of an authority with cfssl:
# responder.sh ISSUER LIST SIGNER PORT
#
# LIST is a file of gen-pki.sh, and SIGNER signs the responses.
set -eu
issuer=$1 list=$2 signer=$3 port=$4
responses=$(mktemp)
while read -r cert status; do
  set -- -status "$status"
  if [ "$status" = revoked ]; then
    set -- "$@" -reason 1 -revoked-at 2025-01-01
  fi
  answer=$(cfssl ocspsign -loglevel 2 -ca "/pki/$issuer.pem" -responder "/pki/$signer.pem" \
    -responder-key "/pki/$signer.key" -cert "/pki/$cert.pem" "$@")
  printf '%s\n' "$answer" | sed -n 's/.*"ocspResponse": *"\([^"]*\)".*/\1/p'
done < "/pki/$list" > "$responses"
exec cfssl ocspserve -address 0.0.0.0 -port "$port" -responses "$responses" -loglevel 0
