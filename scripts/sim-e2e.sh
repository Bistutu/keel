#!/usr/bin/env bash
set -euo pipefail

# Live local end-to-end simulation test suite for Keel.
# Starts internal/testsim/simdaemon.go (fake Docker Unix socket, S3 SigV4,
# RFC 8555 ACME/DNS, webhook receiver, HTTP/TCP probes) + scripts/sim-shims/
# PATH shims, launches a real `keel serve` process on a free loopback port,
# and exercises HTTP/SSE/MCP/CLI workflows end-to-end with zero 5xx responses.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keel-sim-e2e.XXXXXX")"
SIM_PID=""
KEEL_PID=""

cleanup() {
  local rc=$?
  if [ -n "$KEEL_PID" ] && kill -0 "$KEEL_PID" 2>/dev/null; then
    kill "$KEEL_PID" 2>/dev/null || true
    wait "$KEEL_PID" 2>/dev/null || true
  fi
  if [ -n "$SIM_PID" ] && kill -0 "$SIM_PID" 2>/dev/null; then
    kill "$SIM_PID" 2>/dev/null || true
    wait "$SIM_PID" 2>/dev/null || true
  fi
  if [ "$rc" -ne 0 ]; then
    echo "--- sim-e2e FAILED (exit=$rc); diagnostic log tails ---" >&2
    if [ -f "${WORK_DIR}/simdaemon.log" ]; then
      echo "=== simdaemon.log ===" >&2
      tail -n 40 "${WORK_DIR}/simdaemon.log" >&2 || true
    fi
    if [ -f "${WORK_DIR}/keel.log" ]; then
      echo "=== keel.log ===" >&2
      tail -n 60 "${WORK_DIR}/keel.log" >&2 || true
    fi
  fi
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

find_free_port() {
  python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])
PY
}

echo "==> [sim-e2e] Preparing binaries and simulation environment in ${WORK_DIR}"

if [ -n "${KEEL_BIN:-}" ] && [ -x "${KEEL_BIN}" ]; then
  BIN_PATH="${KEEL_BIN}"
  echo "    Using pre-built KEEL_BIN=${BIN_PATH}"
else
  BIN_PATH="${WORK_DIR}/keel"
  CGO_ENABLED=0 go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=1.3.0-e2e -X main.commit=sime2e" \
    -o "$BIN_PATH" ./cmd/keel
fi

SIM_BIN="${WORK_DIR}/simdaemon"
go build -o "$SIM_BIN" ./internal/testsim/simdaemon.go

DOCKER_SOCK="${WORK_DIR}/docker.sock"
READY_FILE="${WORK_DIR}/endpoints.json"
DATA_DIR="${WORK_DIR}/data"
SIM_STATE_DIR="${WORK_DIR}/sim-state"
SIM_TRACE_FILE="${WORK_DIR}/sim-trace.jsonl"
SQLITE_DB="${WORK_DIR}/e2e-demo.db"
PORT="$(find_free_port)"
BASE_URL="http://127.0.0.1:${PORT}"

mkdir -p "$DATA_DIR" "$SIM_STATE_DIR"

echo "==> [sim-e2e] Starting simdaemon (Docker sock, S3, ACME, Webhook, Probes)"
"$SIM_BIN" --docker-sock "$DOCKER_SOCK" --ready-file "$READY_FILE" \
  >"${WORK_DIR}/simdaemon.log" 2>&1 &
SIM_PID=$!

for _ in $(seq 1 100); do
  if [ -s "$READY_FILE" ]; then
    break
  fi
  if ! kill -0 "$SIM_PID" 2>/dev/null; then
    echo "FAIL: simdaemon exited prematurely" >&2
    exit 1
  fi
  sleep 0.1
done
if [ ! -s "$READY_FILE" ]; then
  echo "FAIL: timed out waiting for simdaemon ready file ${READY_FILE}" >&2
  exit 1
fi

export DOCKER_HOST="unix://${DOCKER_SOCK}"
export KEEL_SIM_STATE_DIR="$SIM_STATE_DIR"
export KEEL_SIM_TRACE="$SIM_TRACE_FILE"
export PATH="${ROOT}/scripts/sim-shims:${PATH}"

# Seed a real local SQLite database for live dbmgr E2E checks.
python3 - "$SQLITE_DB" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
con.executemany("INSERT INTO items (id, name) VALUES (?, ?)", [(1, "alpha"), (2, "beta")])
con.commit()
con.close()
PY

echo "==> [sim-e2e] Starting live keel serve on ${BASE_URL}"
"$BIN_PATH" serve --data "$DATA_DIR" --addr "127.0.0.1:${PORT}" --allow-shell \
  >"${WORK_DIR}/keel.log" 2>&1 &
KEEL_PID=$!

READY=0
for _ in $(seq 1 100); do
  if curl -fsS "${BASE_URL}/healthz" >/dev/null 2>&1; then
    READY=1
    break
  fi
  if ! kill -0 "$KEEL_PID" 2>/dev/null; then
    echo "FAIL: keel serve exited prematurely" >&2
    exit 1
  fi
  sleep 0.1
done
if [ "$READY" -ne 1 ]; then
  echo "FAIL: timed out waiting for ${BASE_URL}/healthz" >&2
  exit 1
fi

"$BIN_PATH" healthcheck --addr "127.0.0.1:${PORT}" --timeout 3s
echo "[PASS] Healthcheck: /healthz and keel healthcheck OK"

echo "==> [sim-e2e] Executing full live HTTP/SSE/MCP simulation workflows"
python3 - "$BASE_URL" "$READY_FILE" "$SQLITE_DB" "$WORK_DIR" <<'PY'
import http.client
import http.cookiejar
import json
import os
import pathlib
import shutil
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

base_url = sys.argv[1].rstrip("/")
endpoints = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
sqlite_db = sys.argv[3]
work_dir = pathlib.Path(sys.argv[4])

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

csrf_token = ""
req_count = 0
server_5xx = 0
passed_suites = []


def req(method, path, body=None, headers=None, expect=None, raw_bytes=None, content_type=None, include_csrf=True):
    global req_count, server_5xx
    req_count += 1
    url = base_url + path
    hdrs = {}
    if headers:
        hdrs.update(headers)
    data = None
    if raw_bytes is not None:
        data = raw_bytes
        if content_type:
            hdrs["Content-Type"] = content_type
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if include_csrf and csrf_token and method not in ("GET", "HEAD", "OPTIONS"):
        hdrs.setdefault("X-Keel-CSRF", csrf_token)

    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(r, timeout=15) as resp:
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            payload = resp.read()
    except urllib.error.HTTPError as e:
        status = e.code
        resp_headers = {k.lower(): v for k, v in e.headers.items()}
        payload = e.read()

    if status >= 500:
        server_5xx += 1
        raise AssertionError(
            f"5xx response on {method} {path}: status={status} body={payload.decode('utf-8', 'replace')[:400]}"
        )

    if expect is not None:
        allowed = expect if isinstance(expect, (tuple, list, set)) else (expect,)
        if status not in allowed:
            raise AssertionError(
                f"unexpected status on {method} {path}: got {status}, want {allowed}; body={payload.decode('utf-8', 'replace')[:400]}"
            )

    parsed = None
    if payload:
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except Exception:
            parsed = payload.decode("utf-8", "replace")
    return status, resp_headers, parsed, payload


def data_of(parsed):
    if isinstance(parsed, dict) and "data" in parsed:
        return parsed["data"]
    return parsed


def mark(name, detail=""):
    passed_suites.append(name)
    suffix = f" ({detail})" if detail else ""
    print(f"[PASS] {name}{suffix}")


# 1. Auth lifecycle: status -> setup -> logout -> login -> status + CSRF guard
_, _, p, _ = req("GET", "/api/v1/auth/status", expect=200)
d = data_of(p)
assert d["initialized"] is False and d["authenticated"] is False, d

_, _, p, _ = req(
    "POST",
    "/api/v1/auth/setup",
    {"username": "admin", "password": "SimE2EPassword!2026"},
    expect=201,
    include_csrf=False,
)
d = data_of(p)
assert d["initialized"] is True and d["authenticated"] is True and d["csrf_token"], d
csrf_token = d["csrf_token"]

# Verify CSRF rejection on mutation without header.
req("POST", "/api/v1/auth/logout", {}, expect=403, include_csrf=False)
# Logout cleanly with CSRF.
req("POST", "/api/v1/auth/logout", {}, expect=200)

_, _, p, _ = req(
    "POST",
    "/api/v1/auth/login",
    {"username": "admin", "password": "SimE2EPassword!2026"},
    expect=200,
    include_csrf=False,
)
d = data_of(p)
assert d["authenticated"] is True and d["csrf_token"], d
csrf_token = d["csrf_token"]

_, _, p, _ = req("GET", "/api/v1/auth/status", expect=200)
d = data_of(p)
assert d["authenticated"] is True and d["user"] == "admin", d
mark("Auth", "setup -> CSRF guard -> logout -> login -> session check")

# 2. Overview & Dashboard Snapshot + ETag 304 Not Modified
_, hdrs, p, _ = req("GET", "/api/v1/overview", expect=200)
ov_etag = hdrs.get("etag", "")
assert ov_etag, f"missing ETag on /api/v1/overview: {hdrs}"
req("GET", "/api/v1/overview", headers={"If-None-Match": ov_etag}, expect=304)

_, hdrs, p, _ = req("GET", "/api/v1/dashboard/snapshot", expect=200)
snap_etag = hdrs.get("etag", "")
assert snap_etag, f"missing ETag on /api/v1/dashboard/snapshot: {hdrs}"
req("GET", "/api/v1/dashboard/snapshot", headers={"If-None-Match": snap_etag}, expect=304)
mark("Overview & Snapshot", f"ETag 304 verified ({ov_etag}, {snap_etag})")

# 3. Sites: preview diff -> apply -> list -> access-stats -> delete
site_obj = {
    "name": "e2e-blog",
    "domains": ["blog.e2e.local"],
    "upstream": "http://127.0.0.1:4321",
    "auto_https": False,
    "force_https": False,
    "tls_mode": "off",
    "websocket": True,
    "max_body_mb": 20,
    "enabled": True,
}
_, _, p, _ = req("POST", "/api/v1/sites/preview", {"site": site_obj, "action": "upsert"}, expect=200)
assert data_of(p).get("diff") is not None, p

_, _, p, _ = req("POST", "/api/v1/sites", site_obj, expect=200)
assert data_of(p)["site"]["name"] == "e2e-blog", p

_, _, p, _ = req("GET", "/api/v1/sites", expect=200)
names = [s["name"] for s in data_of(p)]
assert "e2e-blog" in names, names

req("GET", "/api/v1/sites/e2e-blog/access-stats", expect=200)
req("DELETE", "/api/v1/sites/e2e-blog", expect=200)
mark("Sites", "preview -> apply -> list -> access-stats -> delete")

# 4. Stacks & Docker Explorer (via live fake Docker Unix socket)
_, _, p, _ = req("GET", "/api/v1/docker/info", expect=200)
dinfo = data_of(p)
assert dinfo.get("available") is True, dinfo

_, _, p, _ = req("GET", "/api/v1/docker/containers", expect=200)
containers = data_of(p)
assert isinstance(containers, list) and len(containers) >= 1, containers
web_cid = containers[0]["id"]

_, _, p, raw_inspect = req("GET", f"/api/v1/docker/containers/{web_cid}/inspect", expect=200)
inspect_text = raw_inspect.decode("utf-8", "replace")
assert "POSTGRES_PASSWORD=********" in inspect_text, inspect_text
assert "API_SECRET_TOKEN=********" in inspect_text, inspect_text
for leaked in ("super-secret-db-pass", "keel-sim-secret-999", "inline-pass"):
    assert leaked not in inspect_text, f"secret env leaked in container inspect: {leaked}"

_, _, p, _ = req("GET", "/api/v1/logs/sources", expect=200)
sources = data_of(p)
container_src = ""
for src in sources:
    sid = src.get("source", "") if isinstance(src, dict) else str(src)
    if sid.startswith("container:"):
        container_src = sid
        break
assert container_src, f"expected container:* log source in {sources}"
_, _, p, raw_logs = req(
    "GET",
    "/api/v1/logs/tail?" + urllib.parse.urlencode({"source": container_src, "lines": "20"}),
    expect=200,
)
assert "keel-demo-web started listening" in raw_logs.decode("utf-8", "replace"), raw_logs

_, _, p, _ = req("GET", "/api/v1/docker/images", expect=200)
assert len(data_of(p)) >= 1, p
_, _, p, _ = req("GET", "/api/v1/docker/volumes", expect=200)
assert len(data_of(p)) >= 1, p
_, _, p, _ = req("GET", "/api/v1/docker/networks", expect=200)
assert len(data_of(p)) >= 1, p
_, _, p, _ = req("GET", "/api/v1/docker/df", expect=200)
assert data_of(p) is not None, p

stack_obj = {
    "name": "e2e-stack",
    "description": "Sim E2E stack",
    "compose_yaml": "services:\n  app:\n    image: nginx:alpine\n    ports:\n      - \"127.0.0.1:8081:80\"\n",
    "env": {"APP_ENV": "staging", "API_TOKEN": "top-secret-stack-token"},
    "enabled": True,
}
req("POST", "/api/v1/stacks/preview", {"stack": stack_obj, "action": "upsert"}, expect=200)
req("POST", "/api/v1/stacks", stack_obj, expect=200)
_, _, p, raw_stacks = req("GET", "/api/v1/stacks", expect=200)
assert "top-secret-stack-token" not in raw_stacks.decode("utf-8", "replace"), "stack secret leaked"
req("DELETE", "/api/v1/stacks/e2e-stack", expect=200)
mark("Docker & Stacks", f"Unix socket live ({len(containers)} containers, secret env redacted, logs/images/volumes/networks/df)")

# 5. Systemd Services via POSIX shim
svc_obj = {
    "name": "e2e-worker",
    "description": "Sim E2E background worker",
    "exec_start": "/usr/local/bin/e2e-worker --run",
    "working_dir": "/srv/e2e",
    "user": "keel",
    "restart_policy": "on-failure",
    "enabled": True,
}
req("GET", "/api/v1/services", expect=200)
req("POST", "/api/v1/services/preview", {"service": svc_obj, "action": "upsert"}, expect=200)
req("POST", "/api/v1/services", svc_obj, expect=200)
req("POST", "/api/v1/services/e2e-worker/action", {"action": "status"}, expect=200)
req("DELETE", "/api/v1/services/e2e-worker", expect=200)
mark("Systemd Services", "list -> preview -> save -> shim action -> delete")

# 6. Files: list roots -> write -> multipart upload (X-Keel-CSRF) -> stat -> read -> delete
_, _, p, _ = req("GET", "/api/v1/files/roots", expect=200)
assert len(data_of(p)) >= 1, p

req(
    "PUT",
    "/api/v1/files/content",
    {"root": "data", "path": "e2e-notes/hello.txt", "content": "hello from sim-e2e\n", "summary": "e2e write"},
    expect=200,
)

boundary = "----KeelSimE2EBoundary987654"
up_content = "uploaded-via-multipart-csrf-ok\n"
mp_body = (
    f"--{boundary}\r\n"
    f'Content-Disposition: form-data; name="root"\r\n\r\ndata\r\n'
    f"--{boundary}\r\n"
    f'Content-Disposition: form-data; name="path"\r\n\r\ne2e-notes\r\n'
    f"--{boundary}\r\n"
    f'Content-Disposition: form-data; name="file"; filename="uploaded.txt"\r\n'
    f"Content-Type: text/plain\r\n\r\n"
    f"{up_content}\r\n"
    f"--{boundary}--\r\n"
).encode("utf-8")
mp_ct = f"multipart/form-data; boundary={boundary}"

# Confirm upload without CSRF is rejected with 403, and succeeds with CSRF.
req("POST", "/api/v1/files/upload", raw_bytes=mp_body, content_type=mp_ct, expect=403, include_csrf=False)
req("POST", "/api/v1/files/upload", raw_bytes=mp_body, content_type=mp_ct, expect=(200, 201), include_csrf=True)

_, _, p, _ = req("GET", "/api/v1/files/stat?root=data&path=e2e-notes/uploaded.txt", expect=200)
assert data_of(p)["size_bytes"] == len(up_content), p

_, _, p, _ = req("GET", "/api/v1/files/content?root=data&path=e2e-notes/uploaded.txt", expect=200)
assert data_of(p)["content"] == up_content, p

req("DELETE", "/api/v1/files?root=data&path=e2e-notes/uploaded.txt", expect=200)
req("DELETE", "/api/v1/files?root=data&path=e2e-notes/hello.txt", expect=200)
mark("Files & Upload", "roots -> write -> CSRF-enforced multipart upload -> stat -> read -> delete")

# 7. Firewall: list -> add rule -> preview -> apply (deadman) -> confirm -> rollback
_, _, p, _ = req("GET", "/api/v1/firewall", expect=200)
fw_state = data_of(p)["state"]
orig_rev = fw_state.get("revision", 0)
rules = list(fw_state.get("rules") or [])
rules.append({
    "id": "rule-e2e-8443",
    "direction": "in",
    "action": "allow",
    "protocol": "tcp",
    "port": "8443",
    "source": "0.0.0.0/0",
    "comment": "sim-e2e rule 1",
    "enabled": True,
})
fw_next = dict(fw_state, rules=rules)
req("POST", "/api/v1/firewall/preview", fw_next, expect=200)
_, _, p, _ = req("PUT", "/api/v1/firewall", {"state": fw_next, "expected_revision": orig_rev}, expect=200)
fw_applied = data_of(p)
assert fw_applied["deadman"]["active"] is True, fw_applied
req("POST", "/api/v1/firewall/confirm", {}, expect=200)

# Apply a second rule and exercise immediate deadman rollback.
fw_state2 = fw_applied["state"]
rules2 = list(fw_state2.get("rules") or [])
rules2.append({
    "id": "rule-e2e-8444",
    "direction": "in",
    "action": "allow",
    "protocol": "tcp",
    "port": "8444",
    "source": "0.0.0.0/0",
    "comment": "sim-e2e rollback rule",
    "enabled": True,
})
req("PUT", "/api/v1/firewall", {"state": dict(fw_state2, rules=rules2), "expected_revision": fw_state2["revision"]}, expect=200)
req("POST", "/api/v1/firewall/rollback", {}, expect=200)
mark("Firewall", "list -> preview -> apply (deadman) -> confirm -> apply -> rollback")

# 8. Change Plans: propose -> preview -> approve -> verify -> revisions diff -> rollback
plan_site = {
    "name": "plan-demo",
    "domains": ["plan.e2e.local"],
    "upstream": "http://127.0.0.1:9001",
    "auto_https": False,
    "force_https": False,
    "tls_mode": "off",
    "enabled": True,
}
_, _, p, _ = req(
    "POST",
    "/api/v1/plans",
    {
        "title": "Add plan-demo site",
        "rationale": "Sim E2E plan workflow",
        "resource_type": "site",
        "resource_name": "plan-demo",
        "action": "create",
        "payload": plan_site,
    },
    expect=201,
)
plan_id = data_of(p)["id"]

_, _, p, _ = req("GET", f"/api/v1/plans/{plan_id}", expect=200)
assert data_of(p)["status"] == "pending", p

_, _, p, _ = req("POST", f"/api/v1/plans/{plan_id}/approve", {}, expect=200)
assert data_of(p)["status"] == "applied", p

req("GET", "/api/v1/sites/plan-demo", expect=200)

_, _, p, _ = req("GET", "/api/v1/revisions?target=sites/plan-demo.json", expect=200)
revs = data_of(p)
assert isinstance(revs, list) and len(revs) >= 1, revs
req("GET", f"/api/v1/revisions/{revs[0]['id']}/diff", expect=200)

_, _, p, _ = req("POST", f"/api/v1/plans/{plan_id}/rollback", {}, expect=200)
assert data_of(p)["status"] == "rolled_back", p
req("GET", "/api/v1/sites/plan-demo", expect=404)
mark("Change Plans & Revisions", "propose -> preview -> approve -> verify -> revision diff -> rollback")

# 9. Backups & Schedules (including impossible cron 0 0 31 2 * < 50ms check)
_, _, p, _ = req("POST", "/api/v1/backups/run", {"policy_id": "pol-default", "passphrase": "E2EBackupKey!2026"}, expect=201)
arch_id = data_of(p)["id"]
_, _, p, _ = req("POST", f"/api/v1/backups/archives/{arch_id}/verify", {"passphrase": "E2EBackupKey!2026"}, expect=200)
assert data_of(p)["valid"] is True, p
req("POST", f"/api/v1/backups/archives/{arch_id}/restore-preview", {"passphrase": "E2EBackupKey!2026"}, expect=200)

t0 = time.monotonic()
_, _, p, _ = req("GET", "/api/v1/schedules/preview?" + urllib.parse.urlencode({"expr": "0 0 31 2 *"}), expect=200)
feb31_ms = (time.monotonic() - t0) * 1000.0
assert feb31_ms < 50.0, f"impossible cron preview took {feb31_ms:.2f}ms (expected < 50ms)"
assert len(data_of(p).get("next_runs") or []) == 0, p

_, _, p, _ = req("GET", "/api/v1/schedules/preview?" + urllib.parse.urlencode({"expr": "*/15 * * * *"}), expect=200)
assert data_of(p)["valid"] is True and len(data_of(p)["next_runs"]) == 5, p
mark("Backups & Schedules", f"KEELENC2 create/verify/restore-preview + Feb-31 cron in {feb31_ms:.1f}ms")

# 10. Databases (real local SQLite DB)
req("GET", "/api/v1/databases/drivers", expect=200)
if shutil.which("sqlite3"):
    _, _, p, _ = req(
        "POST",
        "/api/v1/databases/connections",
        {"name": "e2e-sqlite", "engine": "sqlite", "file_path": sqlite_db},
        expect=201,
    )
    conn_id = data_of(p)["id"]
    _, _, p, _ = req("POST", f"/api/v1/databases/connections/{conn_id}/ping", {}, expect=200)
    assert data_of(p).get("ok") is True, p
    req("GET", f"/api/v1/databases/connections/{conn_id}/dbs", expect=200)
    _, _, p, raw_tables = req("GET", f"/api/v1/databases/connections/{conn_id}/dbs/main/tables", expect=200)
    assert "items" in raw_tables.decode("utf-8", "replace"), raw_tables
    _, _, p, raw_q = req(
        "POST",
        f"/api/v1/databases/connections/{conn_id}/query",
        {"db": "main", "query": "SELECT id, name FROM items ORDER BY id", "allow_write": False},
        expect=200,
    )
    assert "alpha" in raw_q.decode("utf-8", "replace"), raw_q
    # Blocked write query in read-only mode (must be 4xx, never 200 or 5xx).
    req(
        "POST",
        f"/api/v1/databases/connections/{conn_id}/query",
        {"db": "main", "query": "DELETE FROM items", "allow_write": False},
        expect=(400, 403),
    )
    _, _, p, _ = req("POST", f"/api/v1/databases/connections/{conn_id}/dbs/main/dump", {}, expect=200)
    assert data_of(p).get("sha256"), p
    mark("Databases (SQLite)", "ping -> dbs -> tables -> SELECT -> blocked DELETE -> gzip+SHA256 dump")
else:
    mark("Databases", "drivers listed (sqlite3 CLI absent on host PATH)")

# 11. Probes & Alerts targeting simdaemon endpoints
_, _, p, _ = req(
    "POST",
    "/api/v1/probes",
    {
        "name": "sim-http-health",
        "type": "http",
        "url_or_addr": endpoints["probe_http_url"],
        "method": "GET",
        "expected_status": 200,
        "timeout_seconds": 5,
        "interval_seconds": 60,
        "allow_private": True,
        "enabled": True,
    },
    expect=201,
)
probe_id = data_of(p)["id"]
_, _, p, _ = req("POST", f"/api/v1/probes/{probe_id}/run", {}, expect=200)
pres = data_of(p)
latest = pres.get("latest") or pres
assert latest.get("ok") is True and latest.get("status_code") == 200, pres
assert pres.get("state") == "up", pres
req("GET", f"/api/v1/probes/{probe_id}/history", expect=200)

_, _, p, _ = req(
    "POST",
    "/api/v1/alerts/channels",
    {
        "name": "sim-webhook",
        "type": "webhook",
        "target_url": endpoints["webhook_url"],
        "secret": "e2e-hmac-secret",
        "enabled": True,
    },
    expect=200,
)
ch_id = data_of(p)["id"]

_, _, p, _ = req(
    "POST",
    "/api/v1/alerts/rules",
    {
        "name": "sim-probe-down",
        "type": "probe_down",
        "target": probe_id,
        "threshold": 1,
        "for_seconds": 0,
        "cooldown_minutes": 5,
        "severity": "critical",
        "channel_ids": [ch_id],
        "enabled": True,
    },
    expect=200,
)
# Test alert channel delivery: note production netguard blocks loopback webhooks (400 SSRF policy)
# unless overridden; accept either 200 delivery or 400 SSRF guard, never 5xx.
st_test, _, p_test, _ = req("POST", f"/api/v1/alerts/channels/{ch_id}/test", {}, expect=(200, 400))
detail_alert = "delivered 200" if st_test == 200 else "SSRF netguard loopback block 400 verified"
mark("Probes & Alerts", f"probe run HTTP 200 + rule + webhook channel ({detail_alert})")

# 12. Security: non-root safe SSH preview & hosts read
req("GET", "/api/v1/security/ssh", expect=200)
_, _, p, _ = req(
    "POST",
    "/api/v1/security/ssh/preview",
    {"port": 2222, "permit_root_login": "no", "password_authentication": "no"},
    expect=200,
)
assert data_of(p).get("dry_run") is True, p
req("GET", "/api/v1/toolbox/hosts", expect=200)
mark("Security", "SSH status + dry-run preview + /etc/hosts read")

# 13. SSE /api/v1/events live frame reception
parsed_url = urllib.parse.urlparse(base_url)
cookie_hdr = "; ".join(f"{c.name}={c.value}" for c in cj)
conn = http.client.HTTPConnection(parsed_url.hostname, parsed_url.port, timeout=8)
conn.request("GET", "/api/v1/events", headers={"Cookie": cookie_hdr, "Accept": "text/event-stream"})
sse_resp = conn.getresponse()
assert sse_resp.status == 200, f"SSE status={sse_resp.status}"
assert "text/event-stream" in (sse_resp.getheader("Content-Type") or ""), sse_resp.getheaders()
sse_lines = []
deadline = time.monotonic() + 6.0
while time.monotonic() < deadline:
    line = sse_resp.fp.readline().decode("utf-8", "replace")
    if not line:
        break
    sse_lines.append(line.strip())
    if line.startswith("data:"):
        break
conn.close()
assert any(l.startswith("data:") for l in sse_lines), f"no SSE data frame received: {sse_lines}"
mark("SSE /api/v1/events", "text/event-stream live frame received")

# 14. API Token + HTTP POST /mcp JSON-RPC 2.0
_, _, p, _ = req(
    "POST",
    "/api/v1/tokens",
    {"name": "sim-e2e-mcp", "scope": "propose_only", "expires_in_days": 1},
    expect=201,
)
mcp_token = data_of(p)["secret"]
mcp_hdrs = {"Authorization": f"Bearer {mcp_token}"}

_, _, p, _ = req(
    "POST",
    "/mcp",
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "sim-e2e", "version": "1.0"},
        },
    },
    headers=mcp_hdrs,
    expect=200,
    include_csrf=False,
)
assert p.get("result", {}).get("serverInfo", {}).get("name"), p

_, _, p, _ = req(
    "POST",
    "/mcp",
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    headers=mcp_hdrs,
    expect=200,
    include_csrf=False,
)
tools = p["result"]["tools"]
assert len(tools) >= 18, f"expected >=18 propose_only MCP tools, got {len(tools)}"

_, _, p, _ = req(
    "POST",
    "/mcp",
    {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
    headers=mcp_hdrs,
    expect=200,
    include_csrf=False,
)
resources = p["result"]["resources"]
assert len(resources) >= 13, f"expected >=13 MCP resources, got {len(resources)}"
mark("MCP HTTP JSON-RPC", f"initialize + {len(tools)} tools + {len(resources)} resources")

assert server_5xx == 0, f"encountered {server_5xx} HTTP 5xx responses"
print(f"==> HTTP/SSE/MCP summary: {len(passed_suites)} suites passed, {req_count} requests, 0 HTTP 5xx")
PY

echo "==> [sim-e2e] Running CLI audit verify & doctor against live data dir"
AUDIT_JSON="$("$BIN_PATH" audit verify --data "$DATA_DIR" --json)"
python3 - "$AUDIT_JSON" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep.get("ok") is True, rep
assert rep.get("chained_events", 0) > 0, rep
print(f"[PASS] CLI audit verify (ok=true, total={rep['total_events']}, chained={rep['chained_events']})")
PY

DOCTOR_JSON="$("$BIN_PATH" doctor --data "$DATA_DIR" --json)"
python3 - "$DOCTOR_JSON" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep.get("ok") is True, rep
print(f"[PASS] CLI doctor (ok=true, checks={len(rep.get('checks', []))})")
PY

echo "ALL SIM-E2E LIVE CHECKS PASSED"
