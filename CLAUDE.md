# Samurai Browser: CLAUDE.md

## Overview
Samurai Browser (`samurai-browser`) is a from-scratch headless browser in Rust
for bot-detection testing, security research, and lightweight web automation.
It is driven over CDP, so stock Playwright `connectOverCDP` works. It presents
either a Chrome or Firefox persona.

`docs/ARCHITECTURE.md` and `docs/ROADMAP.md` are the source of truth. Read them
first and do not contradict them. Current state: M1 (network), M1b (TCP stack),
M2 core (DOM + embedded V8 + Web APIs + event loop), M3 core (lazy CSS cascade,
on-demand `taffy` layout, core CDP WebSocket + `POST /render`), and M4 Chrome
device fingerprints (Persona v2 + `R01–R10` validation, CPU Canvas 2D, WebGL,
`OfflineAudioContext`, font metrics, `screen`/`matchMedia`/`Intl`/WebRTC) are
implemented and verified on loopback. Remaining milestones: full Playwright CDP
domain parity, M4b (Firefox SpiderMonkey + TLS gaps in ADR 0003), M5, and M6.

## Testing etiquette
- Point automated tests only at local loopback servers (`127.0.0.1`) and
  authorized test servers, never at third-party sites or external detection
  services. `bench/` runs locally.

## Crate map
Internal workspace library crates use the compact `lb-*` prefix.

| Crate | Role | State |
|---|---|---|
| `lb-persona` | Persona v2 JSON schema, `BrowserFamily`, `R01–R10` consistency validator, `sfc32` | M4 done |
| `lb-js` | `JsEngine` trait; V8 158 (`chrome`, ptrcomp + snapshots) or SpiderMonkey (`firefox` stub) | M2 done (Chrome) |
| `lb-net` | BoringSSL, hyper h1, forked h2 (`vendor/h2`), cookies, decoding, SOCKS5/HTTP proxies, `fetch`, `tcpfp` | M1, M1b, proxies done |
| `lb-fptest` | Test support only, never shipped: ClientHello parser, JA3/JA4, Akamai H2, loopback capture server, profile builder, TCP SYN capture and JA4T | M1, M1b done |
| `lb-dom` | Arena DOM, `html5ever` sink, CSS selectors, HTML5/text serializer | M2 done |
| `lb-ax` | Agent accessibility tree (`@e1..@eN` refs), hidden-text prompt-injection sanitizer, Markdown, semantic diffs | v0.2 done |
| `lb-agent` | Stateful multi-session manager, checkpoints/restore, domain policy, audit traces | v0.2 done |
| `lb-webidl-gen` | WebIDL to Rust codegen (build time) | M2/M4 |
| `lb-webapi` | DOM bindings, interactive actions, `fetch`, XHR, timers, storage, `URL`, `navigator`/UA-CH, Canvas 2D, WebGL, `OfflineAudioContext`, `screen`/`matchMedia`/`Intl`/WebRTC | M2 + M4 + v0.2 done |
| `lb-css` | Lazy CSS stylesheet parser and cascade (`cssparser`) | M3/M4 done |
| `lb-layout` | On-demand `taffy` layout + persona font metric tables | M3/M4 done |
| `lb-paint` | Lazy CPU Canvas 2D + wireframe / Set-of-Marks PNG renderer (`tiny-skia` + `png`) | M4 + v0.2 done |
| `lb-page` | Navigation, parallel `<script>` & fetch loader, HTML event loop, interactive DOM actions | M2 + M4 + v0.2 done |
| `lb-cdp` | Playwright-compatible CDP WebSocket server, Agent `/sessions/*` REST API, and `POST /render` | v0.2 done |
| `lb-behavior` | Human input simulation | M5 |
| `bin/samurai` | CLI; picks family by feature; `fetch`, `serve`, `mcp`, `tcp-shim` | v0.2 done |

## Commands
```bash
cargo build --workspace                       # chrome (default)
cargo build --release                         # release, chrome
cargo build --release --no-default-features --features firefox   # release, firefox
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
# Firefox family checks
cargo test -p samurai -p lb-js --no-default-features --features firefox
cargo clippy -p samurai -p lb-js --no-default-features --features firefox -- -D warnings
./target/release/samurai --version            # prints the compiled family
# Network fingerprint check vs profiles/tls (loopback only, prints JA3/JA4/H2)
cargo test -p lb-net --test fingerprint -- --nocapture
# TCP profile values vs real traffic in profiles/reference/tcp_public.json (ADR 0009)
cargo test -p lb-net --test public_reference -- --nocapture
# TCP SYN check (Windows/macOS/Linux stack) on loopback; needs root, skips without it
cargo test -p lb-net --test tcp_fingerprint -- --nocapture --test-threads=1
# Run the packet shim, then fetch with a persona's TCP stack (ADR 0007)
sudo ./target/debug/samurai tcp-shim &
./target/debug/samurai fetch http://127.0.0.1:PORT/ --tcp-profile persona
# Fetch from a local test server (self-signed cert)
./target/debug/samurai fetch https://127.0.0.1:PORT/ --insecure --dump text
```
Both families output to `target/release/samurai`; the last build wins.
Run the chrome and firefox checks before finishing any change that touches
`lb-js`, `lb-persona`, or the binary. Do not run
`cargo build --all-features`: it enables both engines.

### Re-capturing a TLS profile
For a new Chrome version, capture from a local Chromium binary. Full steps are
in `tests/README.md`.
```bash
cargo build -p lb-fptest
./target/debug/lb-fptest capture --out profiles/tls/chrome_<MAJOR>_linux.json \
    --listen 127.0.0.1:18445 --count 2 --browser-version <FULL_VERSION>
# other shell, twice, fresh --user-data-dir each time:
chromium --headless=new --no-sandbox --ignore-certificate-errors \
    --user-data-dir="$(mktemp -d)" --no-proxy-server \
    --host-resolver-rules="MAP fptest.localhost 127.0.0.1" \
    --dump-dom https://fptest.localhost:18445/
```
Then update `Persona::default_chrome()` (UA, `sec-ch-ua`, `tls_profile_id`)
and run the fingerprint test. Only capture on loopback with a local browser.

## Conventions
- **One engine per binary.** Exactly one of `chrome` / `firefox` is enabled.
  Engine-specific code stays behind `lb-js::JsEngine`. Everything else is shared
  and picks per-family data from `persona.browser.family`.
- **Persona via `Arc`, never globals.** Every fingerprint value (UA, screen,
  GPU, fonts, seeds, TLS/H2 profile) comes from the context's immutable
  `Arc<Persona>`. No statics, env vars, or `thread_local` for fingerprint data.
- **No disk writes by default.** Cache, cookies, and storage live in memory.
  Disk is used only when an explicit flag is passed (e.g. `--cache-dir`).
- **Deterministic SFC32.** `lb-persona::sfc32` must remain deterministic and
  keep passing its reference vector test.
- **TCP profile matches the UA's OS.** `persona.tcp_profile_id` names a
  `profiles/tcp/` profile for the same OS as the User-Agent. Windows and macOS
  profiles need `tcp-shim` and fail closed without it; never send the host's SYN
  by accident (ADR 0007). The shim also sets the IP ID and the SYN retransmit
  schedule of every packet (ADR 0008). Profile values must be seen in the public
  traffic data (`profiles/reference/tcp_public.json`, ADR 0009); do not copy that
  dataset's source file into the repo (its license forbids it).
- **Nothing automation-related is visible to the page world** (`webdriver`,
  CDP leaks). CDP helper code runs in an isolated world.
- **Keep docs current.** When a decision changes, update
  `docs/ARCHITECTURE.md`, `docs/ROADMAP.md`, and the matching ADR in
  `docs/adr/` in the same change. Add a new ADR for new decisions.
- Rust edition 2024, stable toolchain, `unsafe` only where an engine binding
  needs it, with a comment explaining why.
- Docs: concise, plain English.
