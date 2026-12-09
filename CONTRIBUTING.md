# Contributing to Samurai Browser

Thank you for your interest in contributing to Samurai!

## Before You Start

1. Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ROADMAP.md](docs/ROADMAP.md), and the relevant [ADRs](docs/adr/) so your change aligns with the architecture and memory/size budgets.
2. Open an issue first for non-trivial features or architectural changes.

## Local Checks

Samurai compiles **one JS engine family per binary** (`chrome` by default, `firefox` via `--no-default-features --features firefox`). Never run `cargo build --all-features`, because enabling both engines is intentionally rejected at compile time.

Before opening a pull request, run all checks for both families:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Firefox family checks
cargo test -p samurai -p lb-js --no-default-features --features firefox
cargo clippy -p samurai -p lb-js --no-default-features --features firefox -- -D warnings
```

## Coding Conventions

- **Persona via `Arc<Persona>`, never globals.** No statics, environment variables, or `thread_local` for fingerprint data.
- **No disk writes by default.** Cookies, caches, and storage live in memory unless explicitly configured.
- **Engine isolation.** Keep engine-specific code strictly behind `lb-js::JsEngine`.
- **Minimize `unsafe`.** Use `unsafe` only where FFI genuinely requires it, accompanied by a `// SAFETY:` comment.
- **Loopback tests only.** Automated tests must target local loopback servers (`127.0.0.1`), never live third-party sites.
- **Keep docs in sync.** Update `docs/ARCHITECTURE.md`, `docs/ROADMAP.md`, or the relevant ADR in the same PR when design decisions evolve.

## Licensing

Contributions are licensed under the project's license ([LICENSE](LICENSE), GNU AGPL-3.0) and dual-licensing terms. By submitting a pull request, you confirm you have the right to contribute your changes under these terms.
