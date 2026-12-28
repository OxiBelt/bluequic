# The OCSP responder of OpenSSL 3.5 (`openssl ocsp -port`).
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY gen-pki.sh /usr/local/share/bluequic-e2e/
COPY openssl-responder.sh /usr/local/share/bluequic-e2e/responder.sh
