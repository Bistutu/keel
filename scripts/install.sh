#!/bin/sh
set -eu

# Keel installer (POSIX sh) — supports GitHub Release download with strict
# SHA-256 verification, --from-file, --upgrade, hardened systemd unit setup,
# --dry-run, and non-destructive --uninstall (preserves all managed configs).
# Never forces cloud login or sends telemetry.

REPO="Bistutu/keel"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/etc/keel"
VERSION="latest"
FROM_FILE=""
SERVICE_MODE="auto"
PROFILE="safe"
NO_START=0
DRY_RUN=0
UNINSTALL=0
UPGRADE=0
REMOVE_UNIT=0

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  --version <tag|latest>       Release version to install (default: latest)
  --from-file <path>           Install from a local binary (skips download)
  --install-dir <dir>          Binary destination (default: /usr/local/bin)
  --data-dir <dir>             Config-as-Source data dir (default: /etc/keel)
  --service <auto|systemd|launchd|none>
                               Init service integration (default: auto)
  --profile <safe|operator>    systemd privilege profile (default: safe)
  --no-start                   Install unit file without starting service
  --upgrade                    Upgrade existing binary, keeping .prev backup
  --uninstall                  Stop/disable Keel service & remove binary only
  --remove-unit                With --uninstall, also remove systemd unit file
  --dry-run                    Print actions without modifying the system
  --help                       Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --upgrade) UPGRADE=1 ;;
    --no-start) NO_START=1 ;;
    --remove-unit) REMOVE_UNIT=1 ;;
    --version)
      shift
      [ $# -gt 0 ] || { echo "Error: --version requires a value" >&2; exit 1; }
      VERSION="$1"
      ;;
    --from-file)
      shift
      [ $# -gt 0 ] || { echo "Error: --from-file requires a path" >&2; exit 1; }
      FROM_FILE="$1"
      ;;
    --install-dir)
      shift
      [ $# -gt 0 ] || { echo "Error: --install-dir requires a directory" >&2; exit 1; }
      INSTALL_DIR="$1"
      ;;
    --data-dir)
      shift
      [ $# -gt 0 ] || { echo "Error: --data-dir requires a directory" >&2; exit 1; }
      DATA_DIR="$1"
      ;;
    --service)
      shift
      [ $# -gt 0 ] || { echo "Error: --service requires auto|systemd|launchd|none" >&2; exit 1; }
      SERVICE_MODE="$1"
      ;;
    --profile)
      shift
      [ $# -gt 0 ] || { echo "Error: --profile requires safe|operator" >&2; exit 1; }
      PROFILE="$1"
      ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
  shift
done

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

detect_platform() {
  OS=$(uname -s | tr '[:upper:]' '[:lower:]')
  case "$OS" in
    linux|darwin) ;;
    *) echo "Unsupported OS: ${OS} (supported: linux, darwin)" >&2; exit 1 ;;
  esac

  RAW_ARCH=$(uname -m)
  case "$RAW_ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    armv7l|armv7|armhf) ARCH="armv7" ;;
    *) echo "Unsupported architecture: ${RAW_ARCH} (supported: amd64, arm64, armv7)" >&2; exit 1 ;;
  esac

  if [ "$OS" = "darwin" ] && [ "$ARCH" = "armv7" ]; then
    echo "Unsupported platform: darwin/armv7" >&2
    exit 1
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "Error: neither sha256sum nor shasum found; refusing unverified install." >&2
    exit 1
  fi
}

download_file() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    echo "Error: neither curl nor wget is installed." >&2
    exit 1
  fi
}

write_systemd_unit() {
  if [ "$PROFILE" = "operator" ]; then
    cat <<EOF
[Unit]
Description=Keel Server Control Plane (Operator Profile)
Documentation=https://github.com/${REPO}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=${INSTALL_DIR}/keel serve --data ${DATA_DIR} --addr 127.0.0.1:8090
WorkingDirectory=${DATA_DIR}
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
UMask=0027
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=${DATA_DIR} /etc/systemd/system /etc/caddy /etc/nginx
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_KILL
LockPersonality=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  else
    cat <<EOF
[Unit]
Description=Keel Server Control Plane (Config-as-Source)
Documentation=https://github.com/${REPO}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=keel
Group=keel
ExecStart=${INSTALL_DIR}/keel serve --data ${DATA_DIR} --addr 127.0.0.1:8090
WorkingDirectory=${DATA_DIR}
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
UMask=0027

# Hardening (least privilege)
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${DATA_DIR}
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
SystemCallArchitectures=native
MemoryMax=256M
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  fi
}

print_openrc_hint() {
  cat <<EOF
Alpine / OpenRC detected (no systemd). To run Keel as a service, save /etc/init.d/keel:
  #!/sbin/openrc-run
  name="keel"
  command="${INSTALL_DIR}/keel"
  command_args="serve --data ${DATA_DIR} --addr 127.0.0.1:8090"
  command_user="keel:keel"
  supervisor="supervise-daemon"
  depend() { need net; }
Then run: chmod +x /etc/init.d/keel && rc-update add keel default && rc-service keel start
EOF
}

print_launchd_hint() {
  cat <<EOF
macOS launchd hint: save ~/Library/LaunchAgents/com.keel.panel.plist with:
  ProgramArguments: [${INSTALL_DIR}/keel, serve, --data, ${DATA_DIR}, --addr, 127.0.0.1:8090]
  RunAtLoad: true, KeepAlive: { SuccessfulExit: false }
Then run: launchctl load ~/Library/LaunchAgents/com.keel.panel.plist
EOF
}

# ---- Uninstall (non-destructive) ----
if [ "$UNINSTALL" -eq 1 ]; then
  echo "Uninstalling Keel binary only. Managed configs in ${DATA_DIR} are preserved."
  if command -v systemctl >/dev/null 2>&1; then
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[dry-run] systemctl stop keel.service || true"
      echo "[dry-run] systemctl disable keel.service || true"
    else
      systemctl stop keel.service >/dev/null 2>&1 || true
      systemctl disable keel.service >/dev/null 2>&1 || true
    fi
    if [ "$REMOVE_UNIT" -eq 1 ] && [ -f /etc/systemd/system/keel.service ]; then
      run rm -f /etc/systemd/system/keel.service
      run systemctl daemon-reload
    fi
  elif [ -f /etc/init.d/keel ] && command -v rc-service >/dev/null 2>&1; then
    echo "OpenRC service detected: run 'rc-service keel stop && rc-update del keel default'"
  fi
  run rm -f "${INSTALL_DIR}/keel" "${INSTALL_DIR}/keel.prev"
  echo "Done. All Caddy/Nginx/Docker/systemd workloads and ${DATA_DIR} remain untouched."
  exit 0
fi

case "$PROFILE" in
  safe|operator) ;;
  *) echo "Error: --profile must be safe or operator" >&2; exit 1 ;;
esac

detect_platform
BIN_NAME="keel-${OS}-${ARCH}"
echo "Preparing Keel (${VERSION}) for ${OS}/${ARCH}"
echo "Default listen address: 127.0.0.1:8090 (access via SSH tunnel, Tailscale, or WireGuard)"
echo "Data root (Config-as-Source): ${DATA_DIR}"
echo "Install target: ${INSTALL_DIR}/keel"

TMP_DIR=""
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

SRC_BIN=""
if [ -n "$FROM_FILE" ]; then
  if [ ! -f "$FROM_FILE" ]; then
    echo "Error: --from-file not found: ${FROM_FILE}" >&2
    exit 1
  fi
  SRC_BIN="$FROM_FILE"
  echo "Using local binary: ${SRC_BIN}"
elif [ "$DRY_RUN" -eq 1 ]; then
  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  echo "[dry-run] download ${BASE_URL}/${BIN_NAME}"
  echo "[dry-run] download ${BASE_URL}/SHA256SUMS.txt"
  echo "[dry-run] verify SHA-256 checksum of ${BIN_NAME}"
  SRC_BIN="./${BIN_NAME}"
else
  TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/keel-install.XXXXXX")
  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  echo "Downloading ${BASE_URL}/${BIN_NAME} ..."
  download_file "${BASE_URL}/${BIN_NAME}" "${TMP_DIR}/${BIN_NAME}"
  echo "Downloading ${BASE_URL}/SHA256SUMS.txt ..."
  download_file "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

  EXPECTED=$(awk -v f="${BIN_NAME}" '$2 == f || $2 == "*"f {print $1; exit}' "${TMP_DIR}/SHA256SUMS.txt")
  if [ -z "$EXPECTED" ]; then
    echo "Error: checksum entry for ${BIN_NAME} not found in SHA256SUMS.txt" >&2
    exit 1
  fi
  ACTUAL=$(sha256_file "${TMP_DIR}/${BIN_NAME}")
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "Error: SHA-256 mismatch for ${BIN_NAME}! expected=${EXPECTED} actual=${ACTUAL}" >&2
    exit 1
  fi
  echo "Verified SHA-256: ${ACTUAL}"
  SRC_BIN="${TMP_DIR}/${BIN_NAME}"
fi

run mkdir -p "${INSTALL_DIR}" "${DATA_DIR}"
if [ "$UPGRADE" -eq 1 ] && [ -f "${INSTALL_DIR}/keel" ]; then
  run cp -f "${INSTALL_DIR}/keel" "${INSTALL_DIR}/keel.prev"
  echo "Backed up previous binary to ${INSTALL_DIR}/keel.prev"
fi
run install -m 0755 "${SRC_BIN}" "${INSTALL_DIR}/keel"

if [ "$DRY_RUN" -eq 0 ] && [ "$PROFILE" = "safe" ] && [ "$OS" = "linux" ]; then
  if ! id keel >/dev/null 2>&1 && command -v useradd >/dev/null 2>&1; then
    run useradd --system --no-create-home --shell /usr/sbin/nologin keel
  elif ! id keel >/dev/null 2>&1 && command -v adduser >/dev/null 2>&1; then
    run adduser -D -H -s /sbin/nologin keel
  fi
  if id keel >/dev/null 2>&1; then
    run chown -R keel:keel "${DATA_DIR}"
  fi
fi

# Resolve service integration mode.
EFFECTIVE_SERVICE="$SERVICE_MODE"
if [ "$EFFECTIVE_SERVICE" = "auto" ]; then
  if [ "$OS" = "linux" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    EFFECTIVE_SERVICE="systemd"
  elif [ "$OS" = "darwin" ]; then
    EFFECTIVE_SERVICE="launchd"
  else
    EFFECTIVE_SERVICE="none"
  fi
fi

case "$EFFECTIVE_SERVICE" in
  systemd)
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[dry-run] write /etc/systemd/system/keel.service (profile=${PROFILE})"
      if [ "$NO_START" -eq 0 ]; then
        echo "[dry-run] systemctl daemon-reload && systemctl enable --now keel.service"
      fi
    else
      write_systemd_unit > /etc/systemd/system/keel.service
      systemctl daemon-reload
      if [ "$NO_START" -eq 0 ]; then
        systemctl enable --now keel.service
      fi
    fi
    ;;
  launchd)
    print_launchd_hint
    ;;
  none)
    if [ "$OS" = "linux" ] && [ -d /etc/init.d ]; then
      print_openrc_hint
    fi
    ;;
  *)
    echo "Unknown --service mode: ${EFFECTIVE_SERVICE}" >&2
    exit 1
    ;;
esac

echo "Keel installation complete. Next steps:"
echo "  ${INSTALL_DIR}/keel doctor --data ${DATA_DIR}"
echo "  ssh -L 8090:127.0.0.1:8090 user@your-server  # open http://127.0.0.1:8090"
