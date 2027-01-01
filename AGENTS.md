# Repository Guidelines

## Project Structure & Module Organization

bluequic is an independent Rust QUIC library project that uses browntls for TLS,
under construction. [Architecture](docs/Architecture.md) describes the
design and lists what is implemented. Current layout:

- `crates/bluequic-core/`: the Sans-IO transport (`no_std` with `alloc`) and the
  `crypto` traits that TLS plugs into. It has no dependencies.
- `crates/bluequic-tls/`: the browntls session behind those traits, Sans-IO.
- `crates/bluequic-http3/`: HTTP/3, QPACK and priorities, Sans-IO.
- `crates/bluequic-tokio/`: Tokio endpoints; its `tls` module is the TLS I/O.
- `crates/bluequic/`: the facade applications depend on; it holds no code.
- `crates/bluequic-e2e/`: the client and server of the Docker end-to-end tests.

`docs/` holds architecture, applicability, roadmap and maintenance guidance;
`tests/scripts/` contains repository checks and their Python regression tests;
`tests/e2e/` contains the Docker end-to-end matrix and its harness tests;
`scripts/ci/` contains toolchain setup; `.github/` contains workflows and templates.
No runtime assets exist yet. Add protocol tests alongside the implementation.

## Build, Test, and Development Commands

Run from the repository root with pinned Rust 1.101.0:

```sh
cargo build --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --all-features --no-deps --locked
```

These build, format-check, lint, test, and document the workspace. The only
executable is the peer of the [Docker tests](tests/e2e/README.md). See [CONTRIBUTING.md](CONTRIBUTING.md#local-checks) for Python,
Markdown, module-size, whitespace, and pinned actionlint checks.

## Coding Style & Naming Conventions

Use rustfmt, four-space Rust indentation, and two spaces for Markdown, YAML,
and TOML. Use `snake_case` modules/functions, `UpperCamelCase` types, and
`SCREAMING_SNAKE_CASE` constants. Unsafe code is forbidden. Review modules above
750 lines and split before exceeding the enforced 1,000-line limit.

## Testing Guidelines

Rust uses Cargo's test harness. Python checks use `unittest` with `test_*.py`
names. Add descriptive regression and negative tests for implemented behavior;
the `testing` feature of `bluequic-core` has a TLS session without security for
them. No numerical coverage target exists. Passing CI does not establish QUIC
correctness.

## Commit & Pull Request Guidelines

The initial commit is `Create LICENSE`; going forward, require signed Conventional
Commits, such as `docs: clarify roadmap`. Include purpose, compatibility effects,
tests, and limitations in PRs; link relevant issues. Disclose every LLM-assisted
contribution; Codex commits require `Assisted-by: Codex <codex@openai.com>`.

[CONTRIBUTING.md](CONTRIBUTING.md) governs workflow and independent review.
Use the [delegation skill](.agents/skills/subagent-delegation/SKILL.md) when useful.
Keep secrets and undisclosed findings private; follow [SECURITY.md](SECURITY.md).
