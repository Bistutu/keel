#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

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

echo "[2/8] Strict CSP, zero-CDN, and site asset audit"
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
    html = (site_dir / "index.html").read_text(encoding="utf-8")
    for ref in re.findall(r'(?:src|href)=["\'](\./[^"\']+)["\']', html):
        target = site_dir / ref[2:]
        if not target.exists():
            errors.append(f"site/index.html: missing local asset {ref}")
    if re.search(r'\bstyle\s*=\s*["\']', html):
        errors.append("site/index.html: contains inline style attribute")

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
echo "OK: install.sh syntax and dry-run verified"

echo "[8/8] Cross-platform static build & CLI smoke check"
VER="${KEEL_BUILD_VERSION:-1.0.1}"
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

echo "ALL REGRESSION CHECKS PASSED"
