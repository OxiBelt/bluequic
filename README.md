# bluequic

An independent Rust QUIC library project that uses
[browntls](https://github.com/OxiBelt/browntls) for TLS.

The project is under construction: endpoints run connections over UDP, tested
on loopback only so far. It has a Sans-IO transport core
(`bluequic-core`), a browntls session for it (`bluequic-tls`), the beginnings
of HTTP/3 (`bluequic-http3`), Tokio endpoints (`bluequic-tokio`), and a facade
that applications depend on (`bluequic`). The
[architecture](docs/Architecture.md) describes them and lists what is
implemented. There are no releases, stable API guarantees, audits, or
production-readiness claims.

## Development

Rust 1.101.0 is pinned in `rust-toolchain.toml`, including rustfmt and Clippy.
Run these commands from the repository root:

```sh
cargo build --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --all-features --no-deps --locked
```

On x86-64 the build needs a CPU with x86-64-v3 (AVX2), and an explicit
`RUSTFLAGS` must keep the flag in `.cargo/config.toml`.

The only executable is the peer of the
[Docker end-to-end tests](tests/e2e/README.md). Maintenance tooling has its own
regression tests.

## Contributing

- [Repository guidelines](AGENTS.md)
- [Contributor workflow and checks](CONTRIBUTING.md)
- [Architecture and status](docs/Architecture.md)
- [Using QUIC through bluequic](docs/Applicability.md)
- [Roadmap and deferred design](docs/Roadmap.md)
- [Maintenance and release prerequisites](docs/Maintenance.md)
- [Security policy](SECURITY.md)

The contributor workflow is adapted from
[OxiBelt](https://github.com/OxiBelt/OxiBelt) and
[browntls](https://github.com/OxiBelt/browntls).

## License

[Apache-2.0](LICENSE).
