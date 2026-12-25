#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

RUN_SIM=0
RUN_FULL=0

usage() {
  cat <<'EOF'
Usage: scripts/regression.sh [options]

Options:
  --sim     Run default fast regression checks plus live simulated E2E (scripts/sim-e2e.sh)
  --full    Run --sim plus browser E2E (tests/e2e/browser_e2e.py) if present
  --help    Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --sim) RUN_SIM=1 ;;
    --full)
      RUN_SIM=1
      RUN_FULL=1
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
  shift
done

TMP_BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keel-regression.XXXXXX")"
trap 'rm -rf "$TMP_BUILD_DIR"' EXIT

echo "[1/8] Zero third-party Go dependency audit"
MODULES="$(go list -m all)"
if [ "$MODULES" != "github.com/Bistutu/keel" ]; then
  echo "FAIL: unexpected Go modules:"
  echo "$MODULES"
  exit 1
fi
echo "OK: only github.com/Bistutu/keel"

echo "[2/8] Strict CSP, zero-CDN, docs sync, and site asset audit"
python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
errors = []

for p in sorted((root / "web/dist").rglob("*")):
    if not p.is_file() or p.suffix not in {".html", ".js", ".css"}:
        continue
    text = p.read_text(encoding="utf-8")
    if re.search(r'\bstyle\s*=\s*["\']', text):
        errors.append(f"{p}: contains inline style attribute")
    if p.suffix == ".js" and "style.cssText" in text:
        errors.append(f"{p}: contains style.cssText assignment")
    if re.search(r'\bon[a-z]+\s*=\s*["\']', text, re.I):
        errors.append(f"{p}: contains inline event handler attribute")
    if p.suffix == ".html":
        for m in re.finditer(r"<script\b([^>]*)>", text, re.I):
            if "src=" not in m.group(1):
                errors.append(f"{p}: contains inline <script> tag")
        if re.search(r"https?://", text):
            errors.append(f"{p}: contains external URL in web/dist HTML")

site_dir = root / "site"
if site_dir.is_dir():
    for page in ("index.html", "docs.html", "404.html"):
        html_file = site_dir / page
        if not html_file.is_file():
            errors.append(f"site/{page}: missing expected site HTML page")
            continue
        html = html_file.read_text(encoding="utf-8")
        for ref in re.findall(r'(?:src|href)=["\'](\./[^"\'#?]+)["\']', html):
            target = site_dir / ref[2:]
            if not target.exists():
                errors.append(f"site/{page}: missing local asset {ref}")
        if re.search(r'\bstyle\s*=\s*["\']', html):
            errors.append(f"site/{page}: contains inline style attribute")

for readme in ("README.md", "README_ZH.md"):
    p = root / readme
    if p.is_file():
        text = p.read_text(encoding="utf-8")
        for ref in re.findall(r'(?:src=["\']|\]\()(\./[^"\')#]+)', text):
            if not (root / ref[2:]).exists():
                errors.append(f"{readme}: broken local link {ref}")

if errors:
    for e in errors:
        print("FAIL:", e)
    sys.exit(1)
print("OK: zero inline styles/handlers/scripts and all local assets valid")
PY

for js in site/*.js; do
  node --check "$js"
done
echo "OK: all site/*.js passed node --check"

python3 scripts/sync-site-docs.py --check --strict
diff -rq docs/assets site/assets
echo "OK: site docs bundle and assets in sync"

echo "[3/8] gofmt check"
UNFMT="$(gofmt -l .)"
if [ -n "$UNFMT" ]; then
  echo "FAIL: unformatted Go files:"
  echo "$UNFMT"
  exit 1
fi
echo "OK: all Go files formatted"

echo "[4/8] go vet ./..."
go vet ./...

echo "[5/8] Go unit, HTTP functional, and CLI E2E tests (-race)"
go test -race -count=1 ./...

echo "[6/8] Web unit tests"
node --test --test-concurrency=1 web/tests/*.test.mjs

echo "[7/8] Install script syntax & dry-run check"
sh -n scripts/install.sh
sh scripts/install.sh --dry-run >/dev/null
sh scripts/install.sh --dry-run --uninstall >/dev/null
sh scripts/install.sh --dry-run --service systemd --profile safe >/dev/null
sh scripts/install.sh --dry-run --upgrade --service systemd --profile safe >/dev/null
sh scripts/install.sh --dry-run --rollback >/dev/null
echo "OK: install.sh syntax and dry-run verified"

echo "[8/8] Cross-platform static build & CLI smoke check"
RAW_VER="${KEEL_BUILD_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo 1.3.0)}"
VER="${RAW_VER#v}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo dev)"
LDFLAGS="-s -w -X main.version=${VER} -X main.commit=${COMMIT}"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$LDFLAGS" -o "$TMP_BUILD_DIR/keel-linux-amd64" ./cmd/keel
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="$LDFLAGS" -o "$TMP_BUILD_DIR/keel-darwin-arm64" ./cmd/keel
HOST_OS="$(go env GOOS)"
HOST_ARCH="$(go env GOARCH)"
HOST_BIN="$TMP_BUILD_DIR/keel-${HOST_OS}-${HOST_ARCH}"
if [ -x "$HOST_BIN" ]; then
  "$HOST_BIN" version --json >/dev/null
  "$HOST_BIN" doctor --data "$TMP_BUILD_DIR/doctor-data" --json >/dev/null
fi
ls -lh "$TMP_BUILD_DIR"

if [ "$RUN_SIM" -eq 1 ]; then
  echo "[sim] Running live local simulation E2E suite (scripts/sim-e2e.sh)"
  if [ -x "$HOST_BIN" ]; then
    KEEL_BIN="$HOST_BIN" ./scripts/sim-e2e.sh
  else
    ./scripts/sim-e2e.sh
  fi
fi

if [ "$RUN_FULL" -eq 1 ]; then
  if [ -f "tests/e2e/browser_e2e.py" ]; then
    echo "[full] Running browser E2E suite (tests/e2e/browser_e2e.py)"
    python3 tests/e2e/browser_e2e.py
  else
    echo "[full] tests/e2e/browser_e2e.py not present; skipping browser E2E"
  fi
fi

echo "ALL REGRESSION CHECKS PASSED"
