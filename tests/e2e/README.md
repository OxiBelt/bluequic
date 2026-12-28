# Docker end-to-end tests

These tests run bluequic over a real network against software of others. So far
that is OCSP responders: a bluequic client, a bluequic server and the
responder that knows the status of their certificates each run in a container
of their own on a Docker network. The bluequic side is the release build of
[`bluequic-e2e`](../../crates/bluequic-e2e/src/main.rs), linked statically,
which depends on the `bluequic` facade alone.
[`e2e.py`](e2e.py) defines the matrix, the scenarios and the checks, and the
[workflow](../../.github/workflows/e2e.yml) runs them in CI. The structure
follows the harness of browntls.

A passing run is evidence for the configurations listed here only. Both ends
of every QUIC connection are bluequic, so it says nothing about
interoperability with other QUIC implementations. The responders run inside
the test: no public CA is asked.

## Matrix

| Architecture | Runner |
|---|---|
| `amd64` | GitHub-hosted `ubuntu-26.04` |
| `arm64` | GitHub-hosted `ubuntu-26.04-arm` |
| `riscv64` | RISE `ubuntu-24.04-riscv` |

| Suite | Responder |
|---|---|
| `openssl` | `openssl ocsp` of OpenSSL 3.5 from Ubuntu 26.04, which signs each response when asked; not on `riscv64`, whose runner lacks the RVA23 profile that this Ubuntu needs |
| `openssl-3.0` | The same of OpenSSL 3.0 from Ubuntu 24.04 |
| `cfssl` | `cfssl ocspserve` 1.7.2, which serves responses signed in advance |

For a certificate it does not know, OpenSSL answers with the status "unknown",
and cfssl with the error "unauthorized".

## Scenarios

`python3 tests/e2e/e2e.py list` prints their names. Unless noted, the client
checks the server's certificate, asks its responder during the handshake, and
insists on an answer.

- **Good:** with GET and POST, with SHA-256 and SHA-1 certificate identifiers, and
  signed by the issuer or by a responder certificate it issued. Three
  connections in a row cause one request.
- **Revoked:** the connection is refused with the alert `certificate_revoked`,
  also with the best-effort policy.
- **Unknown:** refused, or accepted as indeterminate with best effort.
- **Signed by another authority:** refused under both policies.
- **Whole chain:** the intermediate certificate has a responder of its own, which
  calls it good or revoked.
- **Responder down, silent or not allowed:** refused, for a silent one at the
  lookup's deadline. With best effort, a responder that is down is no
  obstacle.
- **Slow responder:** it is paused for three seconds. The handshake waits and then
  completes.
- **Client certificate:** the server asks for its status; good and revoked.
- **Stapled:** the server gets the status of its own certificate from the
  responder and staples it. The client asks nobody.

Every scenario checks both sides: the negotiated status or the browntls error,
the TLS alert that the other side received, the data exchanged, the exit
status, and the HTTP requests made.

## Running locally

Docker, Python 3.10 or later, the Rust of `rust-toolchain.toml` and its musl
target for the architecture are needed:

```sh
rustup target add x86_64-unknown-linux-musl
python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'
python3 -B tests/e2e/e2e.py build --arch amd64
python3 -B tests/e2e/e2e.py run --arch amd64 --suite openssl
```

`--scenario NAME` runs one scenario, and `--artifact-dir DIR` keeps the output of
every container. A run generates its certificates in a volume of its own and
removes its containers, network and volume at the end; the images stay.
