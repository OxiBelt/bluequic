# The OCSP responder of OpenSSL 3.0 (`openssl ocsp -port`).
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY gen-pki.sh /usr/local/share/bluequic-e2e/
COPY openssl-responder.sh /usr/local/share/bluequic-e2e/responder.sh
