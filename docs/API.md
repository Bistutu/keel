# Keel REST API Reference

Base prefix: `/api/v1` (except unauthenticated `GET /healthz` and Bearer-protected `POST /mcp`).

Envelope:
- Success: `{"ok": true, "data": ...}` (always proper HTTP 2xx)
- Error: `{"ok": false, "error": {"code": "...", "message": "..."}}` (always proper HTTP 4xx/5xx)

Mutations using cookie auth require header `X-Keel-CSRF: <csrf_token>`. Bearer tokens (`Authorization: Bearer keel_...`) bypass CSRF and enforce scopes: `read_only`, `read_sensitive`, `propose_only`, `operator`.

## Key Route Groups
- **Auth**: `GET /auth/status`, `POST /auth/setup`, `POST /auth/login`, `POST /auth/logout`, `POST /auth/totp/{setup,verify,disable}`, `POST /auth/password`, `GET /auth/sessions`, `DELETE /auth/sessions/{id}`, `POST /auth/sessions/revoke-others`
- **Tokens**: `GET/POST /tokens`, `DELETE /tokens/{id}`
- **Overview, Host & Topology**: `GET /overview`, `GET /host/metrics`, `GET /host/history`, `GET /topology`
- **Sites**: `GET/POST /sites`, `POST /sites/preview`, `GET/PUT/DELETE /sites/{name}`, `POST /sites/{name}/probe`, `GET /sites/{name}/revisions`
- **Stacks**: `GET/POST /stacks`, `POST /stacks/preview`, `GET/PUT/DELETE /stacks/{name}`, `POST /stacks/{name}/{action,adopt}`, `GET /stacks/{name}/env` (`read_sensitive`)
- **Services**: `GET/POST /services`, `POST /services/preview`, `GET/PUT/DELETE /services/{name}`, `POST /services/{name}/action`
- **Firewall**: `GET/PUT /firewall`, `POST /firewall/{preview,confirm,rollback}`
- **Plans**: `GET/POST /plans` (`POST` requires `propose_only`), `GET /plans/{id}`, `POST /plans/{id}/{approve,reject}` (`operator`)
- **Revisions & Drift & Audit**: `GET /revisions`, `GET /revisions/{id}`, `GET /revisions/{id}/diff`, `POST /revisions/{id}/rollback`, `GET /drift`, `POST /drift/adopt`, `GET /audit`
- **Backups & Schedules**: `GET/PUT /backups/policies`, `GET /backups/archives`, `POST /backups/run`, `GET /backups/archives/{id}/download`, `POST /backups/archives/{id}/{verify,restore-preview,restore}`, `DELETE /backups/archives/{id}`, `GET/POST /schedules`, `PUT/DELETE /schedules/{id}`, `POST /schedules/{id}/run`
- **Files (jailed)**: `GET /files`, `GET/PUT /files/content`, `POST /files/preview`
- **Logs & Console**: `GET /logs/tail`, `GET /logs/stream` (SSE), `POST /console/exec` (session-only; read-only allow-list unless `--allow-shell`)
- **Settings**: `GET/PUT /settings`
