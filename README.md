<p align="center">
  <img src="assets/logo.jpg" alt="Samurai Browser" width="220" />
</p>

<h1 align="center">Samurai Browser</h1>

<p align="center">
  <strong>A razor-thin headless browser written from scratch in Rust.</strong>
</p>

No GUI. Built from scratch in Rust for AI agents, high-throughput automation, and persona fidelity: speaks **native MCP (`samurai mcp`)**, a **stateful Agent Session REST API (`/sessions/*` with `@e1..@eN` refs, hidden-text prompt-injection sanitization, semantic diffs, in-memory checkpoints, and Set-of-Marks wireframe PNGs)**, **Playwright-compatible CDP WebSocket**, and a fast native `POST /render` endpoint — all inside a single `48 MB` binary using `15–25 MB` RAM.

[![CI](https://github.com/samuelseidel/samurai-browser/actions/workflows/ci.yml/badge.svg)](https://github.com/samuelseidel/samurai-browser/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)

> **Status (`v0.2.0`):** **M1/M1b (BoringSSL TLS/H2 + pooled H2/H1 + SOCKS5/HTTP proxies + TCP SYN shaping + default SSRF guard)**, **M2 (Arena DOM + `html5ever` + embedded V8 158 + snapshots + parallel event loop)**, **M3/Agent Core (`lb-ax` `@eN` accessibility tree & Markdown/diff/sanitizer, `lb-agent` stateful sessions & checkpoints, native `samurai mcp`, `lb-paint` wireframe/Set-of-Marks PNG, Playwright CDP domains)**, and **M4 Chrome device fingerprints (Persona v2 + `R01–R10`, Canvas 2D, WebGL, `OfflineAudioContext`, font metrics, `Intl`/WebRTC)** are implemented and verified. See [docs/ROADMAP.md](docs/ROADMAP.md).

---

## Why Samurai?

Running Chromium/Playwright for high-volume crawling, testing, or security validation burns hundreds of megabytes per tab and gigabytes of disk. Even lighter headless browsers still carry heavy runtime overhead on pages that don't need full rendering — and often fail strict TLS or HTTP/2 fingerprinting checks.

Samurai is designed from the wire up in Rust:

- **Profile-driven TLS & HTTP/2 (`lb-net`)**: BoringSSL ClientHello (GREASE, per-connection extension permutation, ALPS, Brotli cert compression, ML-KEM/ML-DSA) + a minimally forked `h2` (`vendor/h2`) controlling `SETTINGS` order, `WINDOW_UPDATE`, `HEADERS` priority, and pseudo-header order (`m,a,s,p` for Chrome, `m,p,a,s` for Firefox).
- **TCP/IP stack shaping (`samurai tcp-shim`)**: Optional Linux NFQUEUE shim + socket tuning that shapes TCP SYN options, TTL, window, MSS, scale, IP ID, and SYN retransmit schedules for Windows, macOS, and Linux personas (fail-closed — never leaks the host stack).
- **One JS engine family per binary**: Compile-time `chrome` (V8, default) or `firefox` (SpiderMonkey, M4b) builds so engine-level quirks match the claimed persona without linking both engines.
- **Zero disk writes by default**: Cookies, HTTP cache, and storage stay in memory unless explicitly configured.
- **No global fingerprint state**: Every layer reads an immutable `Arc<Persona>` owned by the browsing context.

---

## Early Benchmark (M1 Network Stack vs Lightpanda 1.0.7)

Measured live on macOS arm64 comparing Samurai's M1 release binary (**`3.7 MB`** stripped) against **Lightpanda `1.0.7`** (**`87.6 MB`** Zig + V8 binary):

| Portal Endpoint | `samurai` (`3.7 MB`) | `Lightpanda 1.0.7` (`87.6 MB`) | Result |
|---|---|---|---|
| **`bezrealitky.cz` SSR** (`__NEXT_DATA__`) | **502 ms · 6.6 MB RSS** (`387 KB`) | 1,383 ms · 101.1 MB RSS (`402 KB`) | **2.8× faster, 15× less RAM** |
| **`reality.idnes.cz` HTML** | **6.3 MB RSS** (`171 KB`, full page) | 24.3 MB RSS (`15 B` — **blocked**) | **BoringSSL TLS/H2 passed** |
| **`wohnnet.at` HTML** | **745 ms · 6.6 MB RSS** (`152 KB`) | 1,004 ms · 47.6 MB RSS (`152 KB`) | **35% faster, 7× less RAM** |
| **`immowelt.de` HTML** | **1,300 ms · 8.4 MB RSS** (`1.12 MB`) | 2,612 ms · 176.3 MB RSS (`1.23 MB`) | **2× faster, 21× less RAM** |
| **`onthemarket.com` HTML** | **209 ms · 7.0 MB RSS** (`594 KB`) | 566 ms · 91.2 MB RSS (`598 KB`) | **2.7× faster, 13× less RAM** |
| **`flatfox.ch` JSON API** | **738 ms · 6.2 MB RSS** (`16.7 KB`) | 1,051 ms · 25.8 MB RSS (`16.8 KB`) | **30% faster, 4× less RAM** |
| **`flatfox.ch` React SPA** *(JS-rendered)* | 246 ms · 6.3 MB RSS (`12.7 KB` shell) | **1,082 ms · 134.7 MB RSS** (**`892 KB` full JS DOM**) | **Lightpanda wins today** *(Samurai M2 V8 is next)* |

*Honest note:* M1 covers the network, TLS/H2, and TCP stack layers without JavaScript execution yet. Client-side React SPAs require M2 (embedded V8 + arena DOM). Full local reproducible benchmarks arrive in `bench/` (M6).

---

## Performance Budgets

| Metric | Target |
|---|---|
| Crawl benchmark (wall time, peak RSS, CPU time) | <= Lightpanda on the same machine |
| Idle process RSS | < 15 MB |
| Binary size (per family, stripped) | < 40 MB (dominated by embedded JS engine) |
| Disk writes during a session | None by default |
| Isolate / realm creation | < 5 ms (V8 startup snapshot) |

---

## Quick Start

Requires the stable Rust toolchain (`rust-version = 1.88`, edition 2024) and a C/C++ toolchain + `cmake` (for BoringSSL).

```bash
# Build Chrome family (default)
cargo build --release
./target/release/samurai --version        # samurai 0.2.0 (chrome)

# Fetch a page, execute V8 JS, and dump post-JS HTML or text
./target/release/samurai fetch https://example.com --dump text
./target/release/samurai fetch https://example.com --dump html --wait-ms 500 -v
./target/release/samurai fetch https://example.com --eval "document.title"

# Raw HTTP/TLS fetch without JS (M1 fast path) or via SOCKS5/Tor proxy
./target/release/samurai fetch https://example.com --no-js --dump html
./target/release/samurai fetch https://example.com --proxy socks5h://127.0.0.1:9050 --dump text

# Fetch with a validated Persona v2 JSON file
./target/release/samurai fetch https://example.com --persona profiles/personas/chrome_153_win10.json --dump text

# Start the native MCP server for AI agents (stdio JSON-RPC 2.0, SSRF-safe by default)
./target/release/samurai mcp --persona profiles/personas/chrome_153_win10.json

# Start the CDP WebSocket + Agent /sessions/* + POST /render server (SSRF-safe by default)
./target/release/samurai serve --host 127.0.0.1 --port 9222 --persona profiles/personas/chrome_153_win10.json

# Build Firefox family
cargo build --release --no-default-features --features firefox
./target/release/samurai --version        # samurai 0.2.0 (firefox)
```

> Both family builds output `./target/release/samurai`. Pass `--target-dir` to keep both side by side. Never pass `--all-features`, because enabling both JS engines in one binary is rejected at compile time.

### Testing & Verification

All automated tests run strictly against in-process loopback (`127.0.0.1`) servers:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Verify Chrome JA3 / JA4 / Akamai H2 wire fingerprints against profiles/tls/
cargo test -p lb-net --test fingerprint -- --nocapture

# Verify TCP profiles against public traffic distributions (no root required)
cargo test -p lb-net --test public_reference -- --nocapture

# Firefox family checks
cargo test -p samurai -p lb-js --no-default-features --features firefox
cargo clippy -p samurai -p lb-js --no-default-features --features firefox -- -D warnings
```

On Linux with `CAP_NET_ADMIN` + `CAP_NET_RAW`, you can also run the loopback TCP SYN / IP ID / retransmit verification suite:

```bash
sudo cargo test -p lb-net --test tcp_fingerprint -- --nocapture --test-threads=1
```

---

## Roadmap

| Milestone | Scope | Status |
|---|---|---|
| **M0 Foundations** | Architecture, ADRs, workspace skeleton, CI, deterministic SFC32 PRNG | Done |
| **M1 Network** | BoringSSL TLS ClientHello profiles, hyper h1 + forked `h2`, cookies, decompression, SOCKS5/HTTP proxies, `samurai fetch` | Done (Chrome) |
| **M1b TCP Stack** | Windows / macOS / Linux SYN profiles, socket tuning, `samurai tcp-shim` (NFQUEUE: SYN, IP ID, retransmits) | Done (loopback) |
| **M2 DOM + V8** | Arena DOM, `html5ever` sink, CSS selectors, embedded V8 158 + pointer compression + startup snapshot, Web APIs, event loop, `fetch`/XHR | Done (core) |
| **M3 Layout + CDP** | Lazy CSS cascade (`lb-css`), on-demand `taffy` layout + font metrics (`lb-layout`), core CDP WebSocket + `POST /render` (`samurai serve`) | Core done (full Playwright CDP domains & AX tree remaining) |
| **M4 Fingerprints** | Persona v2 + `R01–R10` consistency validator, `--persona PATH.json`, `navigator`/UA-CH, CPU Canvas 2D (`tiny-skia`), WebGL/WebGL2, `OfflineAudioContext`, font metrics, `screen`/`matchMedia`, `Intl`/timezone, WebRTC stub | Done (Chrome) |
| **M4b Firefox Family** | SpiderMonkey (`mozjs`), Gecko IDL set, Firefox TLS/H2/header parity | Planned |
| **M5 Behavior + SDK** | Human-like input (`lb-behavior`), Python Playwright SDK (`sdk/python`) | Planned |
| **M6 Performance** | Reproducible `bench/` harness vs Lightpanda & Chromium, memory tuning | Planned |

---

## Workspace Layout

```text
bin/samurai/        CLI binary (`fetch`, `serve`, `mcp`, `tcp-shim`)
crates/
  lb-persona/       Persona v2 schema, BrowserFamily, R01-R10 consistency validator, SFC32 PRNG
  lb-net/           BoringSSL TLS, pooled H2/H1 + DNS cache, cookies, proxies, TCP shaping, SSRF guard
  lb-fptest/        Test-only ClientHello/JA3/JA4/H2/SYN capture server (never shipped)
  lb-js/            JsEngine trait boundary (V8 158 for chrome, SpiderMonkey stub for firefox)
  lb-dom/           Arena DOM, html5ever tree sink, CSS selectors
  lb-ax/            Agent accessibility tree (@e1..@eN refs), hidden-text sanitizer, Markdown, semantic diffs
  lb-agent/         Stateful agent sessions, checkpoints/restore, domain policy, audit traces
  lb-webapi/        Web APIs: DOM, interactive actions, fetch, XHR, timers, storage, Canvas 2D, WebGL, Audio, Intl, WebRTC
  lb-webidl-gen/    WebIDL -> Rust codegen (planned)
  lb-page/          Navigation, parallel `<script>` & fetch loader, HTML event loop, interactive DOM actions
  lb-css/           Lazy CSS stylesheet parser & cascade (`cssparser`)
  lb-layout/        On-demand `taffy` layout & persona font metric tables
  lb-paint/         Lazy CPU Canvas 2D + wireframe / Set-of-Marks PNG renderer (`tiny-skia` + `png`)
  lb-cdp/           Playwright-compatible CDP WebSocket server, Agent `/sessions/*` REST API, and `POST /render`
  lb-behavior/      Human input dynamics (M5)
vendor/h2/          Minimally patched hyperium/h2 for H2 fingerprint control
profiles/           TLS/H2 (`profiles/tls/`), TCP (`profiles/tcp/`), and Persona v2 (`profiles/personas/`) JSON profiles
docs/               Architecture, roadmap, TCP analysis, and ADRs
```

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — system layers, stack choices, fingerprint surfaces, and memory strategy
- [docs/ROADMAP.md](docs/ROADMAP.md) — milestones M0–M6, current status, and engineering risks
- [docs/adr/](docs/adr/) — Architecture Decision Records (`0001`–`0009`)
- [docs/tcp-handshake/](docs/tcp-handshake/) — TCP SYN, IP ID, and retransmission shaping analysis
- [tests/README.md](tests/README.md) — fingerprint testing and profile capture workflows
- [CONTRIBUTING.md](CONTRIBUTING.md) — contributor guidelines and CI checklist
- [SECURITY.md](SECURITY.md) — responsible vulnerability disclosure

---

## Intended Use

Samurai Browser is intended for authorized testing, bot-detection engineering, security research, and compliant web automation. Always respect target systems' terms of service, rate limits, and applicable laws. Automated tests in this repository target local loopback servers only.

---

## License & Attribution

Copyright (c) 2026 **Samuel Seidel**.

Samurai Browser is dual-licensed:

1. **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** — see [LICENSE](LICENSE) and [NOTICE](NOTICE). You may use, study, modify, and redistribute this software for open-source and non-commercial projects under AGPL-3.0, provided you retain attribution to Samuel Seidel and share modifications (including for network/SaaS usage) under AGPL-3.0.
2. **Commercial License** — if you want to use Samurai Browser in a commercial product, SaaS, or closed-source deployment without AGPL-3.0 obligations, please contact **Samuel Seidel** via GitHub ([`@samuelseidel`](https://github.com/samuelseidel)) for a commercial license.
