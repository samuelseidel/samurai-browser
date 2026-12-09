# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Samurai Browser (for example, memory safety issues in FFI boundaries, packet-handling bugs in `tcp-shim`, TLS verification bypasses, or sandbox/isolation bugs):

- **Do not** open a public GitHub issue.
- Report it privately using [GitHub Security Advisories](https://github.com/samuelseidel/samurai-browser/security/advisories/new) on this repository.

Please include:
- A clear description of the vulnerability and its impact.
- Steps to reproduce or a minimal proof-of-concept (against a local loopback server).
- Affected versions/commits and platform details.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Supported Versions

Samurai is currently in active early development (`0.0.x`, Milestones M1/M1b complete). Security fixes are applied to the `main` branch.
