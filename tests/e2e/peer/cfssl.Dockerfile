# The OCSP responder of cfssl (`cfssl ocspserve`), which serves responses that
# were signed before. Go checks the modules against its checksum database.
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
RUN CGO_ENABLED=0 GOTOOLCHAIN=local go install -trimpath github.com/cloudflare/cfssl/cmd/cfssl@v1.7.2 \
 && go version -m /go/bin/cfssl | awk '$1 == "mod" { print $2, $3 }' > /go/version

# With the OpenSSL command-line tool, for gen-pki.sh.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /go/bin/cfssl /usr/local/bin/cfssl
COPY --from=build /go/version /usr/local/share/bluequic-e2e/version
COPY gen-pki.sh /usr/local/share/bluequic-e2e/
COPY cfssl-responder.sh /usr/local/share/bluequic-e2e/responder.sh
