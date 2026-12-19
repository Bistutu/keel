# Keel Architecture

Keel follows five core invariants: **Config-as-Source**, **Diff Before Apply**, **Always Reversible**, **Agent Proposes / Human Approves**, and **Zero Lock-in**.

## Data Directory Layout (`KEEL_DATA_DIR`)

- `sites/<name>.json` — declarative site specs
- `reverse-proxy/Caddyfile` & `reverse-proxy/nginx/<name>.conf` — standard configs usable without Keel
- `stacks/<name>/{compose.yaml, meta.json, .env}` — Compose is a first-class citizen (`.env` stored `0600`, never committed to git or revisions)
- `services/<name>.{json,service}` — native systemd unit specs & rendered units
- `firewall/{rules.json, rules.nft, deadman.json}` — declarative firewall rules, `DOCKER-USER` guard, persisted Deadman state
- `plans/<id>.json` — AI/MCP Change Plans awaiting human Diff approval
- `revisions/{blobs/, meta/, manifest.json}` — SHA-256 content-addressed snapshots & drift manifest
- `backups/{policies.json, archives.json, archives/}` — `tar.gz` and `KEELENC1` (AES-256-GCM) backups
- `audit/events.jsonl` — append-only structured audit log
- `auth/{admin.json, sessions.json, tokens.json}` — `0600` credential records (PBKDF2-HMAC-SHA256 & SHA-256 hashes only)

## Atomic Change Pipeline

1. **Stage & Validate**: strict schema validation, CRLF/delimiter injection rejection, optimistic lock check (`expected_revision`).
2. **Unified Diff**: pure-Go Myers diff against current disk state + rendered equivalent native commands.
3. **Snapshot**: pre-change and post-change blobs written to `revisions/blobs/<sha256>` (deletes preserve rollback blob).
4. **Atomic Write**: same-directory temp file -> `chmod` -> `fsync` -> `os.Rename`.
5. **Manifest & Optional Git Commit**: updates expected SHA-256 manifest; commits non-secret files if `git_sync` is enabled.
6. **Deadman Timer (Firewall)**: arms persisted timer (`firewall/deadman.json`) that auto-rolls back if unconfirmed within window; recovers across server restarts.
7. **Audit**: appends event to `audit/events.jsonl`.
