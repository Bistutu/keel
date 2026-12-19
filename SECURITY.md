# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | ✅ Active |

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities.

Instead, report privately via **GitHub Security Advisories** (`Security` → `Report a vulnerability` on `https://github.com/Bistutu/keel`). Include reproduction steps, affected version, and impact. We aim to acknowledge reports within 72 hours.

## Core Security Invariants

See [docs/SECURITY.md](./docs/SECURITY.md) for Keel's threat model (loopback-by-default binding, PBKDF2-HMAC-SHA256, TOTP 2FA, CSRF, scoped MCP tokens isolating `read_sensitive` from `propose_only`, file jail, strict CSP, and firewall Deadman rollback).
