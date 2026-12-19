# Keel Security Model

1. **Loopback-by-default**: binds to `127.0.0.1:8090`. Non-loopback bindings trigger a persistent startup warning and dashboard alert. Access remotely via SSH tunnel (`ssh -L 8090:127.0.0.1:8090 user@host`), Tailscale, or WireGuard.
2. **No weak default password**: first-run setup requires creating an admin account (8–128 chars). Passwords hashed with pure-stdlib PBKDF2-HMAC-SHA256 (210,000 iterations, random 16-byte salt, constant-time compare). Optional RFC 6238 TOTP 2FA.
3. **Strict API hygiene**: proper HTTP status codes, `DisallowUnknownFields()`, 4 MiB body limit, `Cache-Control: no-store`, CSP (`script-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, per-IP login backoff.
4. **CSRF & scoped tokens**: cookie mutations require `X-Keel-CSRF`; API tokens (`keel_...`) store only SHA-256 hashes at rest and isolate `read_sensitive` from `propose_only`.
5. **Injection resistance (no "trusted admin" shortcut)**:
   - Site domains/upstreams/headers reject CRLF, quotes, and block delimiters (`;`, `{`, `}`).
   - File browser & editor strictly jailed inside `KEEL_DATA_DIR` with symlink-escape protection and `auth/` directory blocked.
   - Safe diagnostic console defaults to a strict read-only binary allow-list rejecting shell metacharacters; full shell requires BOTH `--allow-shell` CLI flag AND interactive admin session.
6. **Firewall safety**: protected SSH port warnings, optimistic concurrency (`expected_revision` / `409 rule_stale`), `DOCKER-USER` guard rendering, and persisted 60s Deadman auto-rollback.
7. **Backup encryption**: optional AES-256-GCM (`KEELENC1`) with PBKDF2-HMAC-SHA256 key derivation.
