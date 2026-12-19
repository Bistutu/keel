#!/bin/sh
set -eu

# Keel installer (POSIX sh) — supports --dry-run and --uninstall.
# Never forces cloud login; leaves all managed configs intact on uninstall.

INSTALL_DIR="/usr/local/bin"
DATA_DIR="/etc/keel"
DRY_RUN=0
UNINSTALL=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --uninstall) UNINSTALL=1 ;;
    *) echo "Usage: $0 [--dry-run] [--uninstall]" >&2; exit 1 ;;
  esac
done

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

if [ "$UNINSTALL" -eq 1 ]; then
  echo "Removing Keel binary only. Managed configs in ${DATA_DIR} are preserved."
  run rm -f "${INSTALL_DIR}/keel"
  echo "Done. Services managed by Caddy/Nginx/Docker/systemd continue running."
  exit 0
fi

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "$ARCH" in
  x86_64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
esac

echo "Preparing Keel for ${OS}/${ARCH}"
echo "Default listen address: 127.0.0.1:8090 (access via SSH tunnel or Tailscale)"
echo "Data root (Config-as-Source): ${DATA_DIR}"
run mkdir -p "${DATA_DIR}"
if [ -f "./dist/keel" ]; then
  run install -m 0755 ./dist/keel "${INSTALL_DIR}/keel"
  echo "Installed ./dist/keel -> ${INSTALL_DIR}/keel"
else
  echo "Build first with 'make build' (or supply release binary) and re-run."
fi
