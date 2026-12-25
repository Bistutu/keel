#!/bin/sh
set -eu

# Keel installer (POSIX sh) — supports GitHub Release download with strict
# SHA-256 verification, atomic binary installation, --from-file, --upgrade
# (with service restart, healthcheck & automatic rollback), --rollback,
# hardened systemd unit setup, --dry-run, and non-destructive --uninstall
# (preserves all managed configs). Never forces cloud login or sends telemetry.

REPO="Bistutu/keel"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/etc/keel"
ADDR="127.0.0.1:8090"
VERSION="latest"
FROM_FILE=""
SERVICE_MODE="auto"
PROFILE="safe"
NO_START=0
DRY_RUN=0
UNINSTALL=0
UPGRADE=0
ROLLBACK=0
REMOVE_UNIT=0

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  --version <tag|latest>       Release version to install (default: latest; accepts 1.3.0 or v1.3.0)
  --from-file <path>           Install from a local binary (skips download)
  --install-dir <dir>          Binary destination (default: /usr/local/bin)
  --data-dir <dir>             Config-as-Source data dir (default: /etc/keel)
  --addr <host:port>           Listen address for service unit & healthcheck (default: 127.0.0.1:8090)
  --service <auto|systemd|openrc|launchd|none>
                               Init service integration (default: auto)
  --profile <safe|operator>    systemd privilege profile (default: safe)
  --no-start                   Install unit file without starting/restarting service
  --upgrade                    Upgrade existing binary (saves .prev, restarts service & auto-rollbacks if unhealthy)
  --rollback                   Restore previous binary from keel.prev and restart service if active
  --uninstall                  Stop/disable Keel service & remove binary only
  --remove-unit                With --uninstall, also remove systemd unit / launchd plist
  --dry-run                    Print actions without modifying the system
  --help                       Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --upgrade) UPGRADE=1 ;;
    --rollback) ROLLBACK=1 ;;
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
    --addr)
      shift
      [ $# -gt 0 ] || { echo "Error: --addr requires host:port" >&2; exit 1; }
      ADDR="$1"
      ;;
    --service)
      shift
      [ $# -gt 0 ] || { echo "Error: --service requires auto|systemd|openrc|launchd|none" >&2; exit 1; }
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

# Reject embedded newlines in unit-interpolated parameters.
case "${INSTALL_DIR}${DATA_DIR}${ADDR}" in
  *'
'*)
    echo "Error: --install-dir, --data-dir, and --addr must not contain newlines" >&2
    exit 1
    ;;
esac

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

has_systemd() {
  command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

is_openrc() {
  [ -x /sbin/openrc-run ] || command -v rc-service >/dev/null 2>&1
}

normalize_version() {
  case "$1" in
    ""|latest) printf '%s\n' "latest" ;;
    v*) printf '%s\n' "$1" ;;
    *) printf 'v%s\n' "$1" ;;
  esac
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
    armv7l|armv7|armhf|armv8l) ARCH="armv7" ;;
    *) echo "Unsupported architecture: ${RAW_ARCH} (supported: amd64, arm64, armv7)" >&2; exit 1 ;;
  esac

  if [ "$OS" = "darwin" ] && [ "$ARCH" = "armv7" ]; then
    echo "Unsupported platform: darwin/armv7" >&2
    exit 1
  fi
}

detect_nologin() {
  if [ -x /usr/sbin/nologin ]; then
    printf '%s\n' "/usr/sbin/nologin"
  elif [ -x /sbin/nologin ]; then
    printf '%s\n' "/sbin/nologin"
  elif [ -x /bin/false ]; then
    printf '%s\n' "/bin/false"
  else
    printf '%s\n' "/sbin/nologin"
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
  case "$url" in
    https://*) ;;
    *) echo "Error: refusing non-HTTPS download URL: ${url}" >&2; exit 1 ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 --connect-timeout 10 --max-time 120 "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    if wget --help 2>&1 | grep -q -- '--tries'; then
      wget -q --https-only --secure-protocol=TLSv1_2 --tries=3 --timeout=15 -O "$out" "$url"
    else
      wget -q -T 15 -O "$out" "$url"
    fi
  else
    echo "Error: neither curl nor wget is installed." >&2
    exit 1
  fi
}

resolve_latest_tag() {
  latest_url="https://github.com/${REPO}/releases/latest"
  resolved=""
  if command -v curl >/dev/null 2>&1; then
    effective=$(curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 --connect-timeout 10 --max-time 30 -o /dev/null -w '%{url_effective}' "$latest_url" 2>/dev/null || true)
    case "$effective" in
      */releases/tag/*)
        resolved=$(printf '%s\n' "$effective" | sed 's#.*/releases/tag/##; s#[?#].*##')
        ;;
    esac
  elif command -v wget >/dev/null 2>&1; then
    resolved=$(wget --spider -S "$latest_url" 2>&1 | awk '/[Ll]ocation:.*\/releases\/tag\//{sub(/.*\/releases\/tag\//,"",$2); sub(/[?#].*/,"",$2); gsub(/\r/,"",$2); print $2; exit}' || true)
  else
    echo "Error: neither curl nor wget is installed." >&2
    exit 1
  fi

  case "$resolved" in
    ""|*/*|*" "*)
      echo "Error: could not resolve latest release tag from ${latest_url}" >&2
      exit 1
      ;;
  esac
  printf '%s\n' "$resolved"
}

wait_healthcheck() {
  bin_path="$1"
  probe_addr="$2"
  attempts="$3"
  i=0
  while [ "$i" -lt "$attempts" ]; do
    if "$bin_path" healthcheck --addr "$probe_addr" --timeout 2s >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  return 1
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
EnvironmentFile=-/etc/keel.env
ExecStart=${INSTALL_DIR}/keel serve --data ${DATA_DIR} --addr ${ADDR}
WorkingDirectory=${DATA_DIR}
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
UMask=0027
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=${DATA_DIR} /etc/systemd/system -/etc/caddy -/etc/nginx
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
EnvironmentFile=-/etc/keel.env
ExecStart=${INSTALL_DIR}/keel serve --data ${DATA_DIR} --addr ${ADDR}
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
  command_args="serve --data ${DATA_DIR} --addr ${ADDR}"
  command_user="keel:keel"
  supervisor="supervise-daemon"
  depend() { need net; }
Then run: chmod +x /etc/init.d/keel && rc-update add keel default && rc-service keel start
EOF
}

print_launchd_hint() {
  UID_NUM=$(id -u)
  cat <<EOF
macOS launchd hint: save ~/Library/LaunchAgents/com.keel.panel.plist with:
  Label: com.keel.panel
  ProgramArguments: [${INSTALL_DIR}/keel, serve, --data, ${DATA_DIR}, --addr, ${ADDR}]
  RunAtLoad: true, KeepAlive: { SuccessfulExit: false }
Then start with:
  launchctl bootstrap "gui/${UID_NUM}" ~/Library/LaunchAgents/com.keel.panel.plist
To stop/remove later:
  launchctl bootout "gui/${UID_NUM}/com.keel.panel"
EOF
}

# ---- Rollback to previous binary ----
if [ "$ROLLBACK" -eq 1 ]; then
  PREV_BIN="${INSTALL_DIR}/keel.prev"
  TARGET_BIN="${INSTALL_DIR}/keel"
  if [ "$DRY_RUN" -eq 0 ] && [ ! -f "$PREV_BIN" ]; then
    echo "Error: previous binary not found at ${PREV_BIN}" >&2
    exit 1
  fi
  echo "Rolling back ${TARGET_BIN} from ${PREV_BIN} ..."
  RB_TMP="${INSTALL_DIR}/keel.rollback.$$"
  run install -m 0755 "$PREV_BIN" "$RB_TMP"
  run mv -f "$RB_TMP" "$TARGET_BIN"
  if has_systemd; then
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[dry-run] systemctl restart keel.service (if active)"
      echo "[dry-run] ${TARGET_BIN} healthcheck --addr ${ADDR}"
    elif systemctl is-active --quiet keel.service || systemctl is-enabled --quiet keel.service 2>/dev/null; then
      systemctl restart keel.service
      if wait_healthcheck "$TARGET_BIN" "$ADDR" 10; then
        echo "Rollback verified: keel.service is healthy on ${ADDR}"
      else
        echo "Warning: keel.service restarted after rollback, but healthcheck on ${ADDR} did not pass within 10s" >&2
        exit 1
      fi
    fi
  fi
  echo "Rollback complete."
  exit 0
fi

# ---- Uninstall (non-destructive) ----
if [ "$UNINSTALL" -eq 1 ]; then
  OS=$(uname -s | tr '[:upper:]' '[:lower:]')
  echo "Uninstalling Keel binary only. Managed configs in ${DATA_DIR} are preserved."
  if has_systemd; then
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
  elif [ "$REMOVE_UNIT" -eq 1 ] && [ -f /etc/systemd/system/keel.service ]; then
    run rm -f /etc/systemd/system/keel.service
  elif is_openrc && [ -f /etc/init.d/keel ]; then
    echo "OpenRC service detected: run 'rc-service keel stop && rc-update del keel default'"
  elif [ "$OS" = "darwin" ] && [ -f "${HOME}/Library/LaunchAgents/com.keel.panel.plist" ]; then
    UID_NUM=$(id -u)
    echo "launchd agent detected: run 'launchctl bootout \"gui/${UID_NUM}/com.keel.panel\"'"
    if [ "$REMOVE_UNIT" -eq 1 ]; then
      run rm -f "${HOME}/Library/LaunchAgents/com.keel.panel.plist"
    fi
  fi
  run rm -f "${INSTALL_DIR}/keel" "${INSTALL_DIR}/keel.prev"
  echo "Done. All Caddy/Nginx/Docker/systemd workloads and ${DATA_DIR} remain untouched."
  exit 0
fi

case "$PROFILE" in
  safe|operator) ;;
  *) echo "Error: --profile must be safe or operator" >&2; exit 1 ;;
esac

case "$SERVICE_MODE" in
  auto|systemd|openrc|launchd|none) ;;
  *) echo "Error: --service must be auto|systemd|openrc|launchd|none" >&2; exit 1 ;;
esac

VERSION=$(normalize_version "$VERSION")
detect_platform

# Resolve service integration mode upfront so privilege & user setup checks are accurate.
EFFECTIVE_SERVICE="$SERVICE_MODE"
if [ "$EFFECTIVE_SERVICE" = "auto" ]; then
  if [ "$OS" = "linux" ] && has_systemd; then
    EFFECTIVE_SERVICE="systemd"
  elif [ "$OS" = "linux" ] && is_openrc; then
    EFFECTIVE_SERVICE="openrc"
  elif [ "$OS" = "darwin" ]; then
    EFFECTIVE_SERVICE="launchd"
  else
    EFFECTIVE_SERVICE="none"
  fi
fi

if [ "$EFFECTIVE_SERVICE" = "systemd" ] && [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  echo "Error: --service systemd requires root privileges (re-run with sudo, or use --service none --install-dir ~/.local/bin --data-dir ~/.keel)." >&2
  exit 1
fi

BIN_NAME="keel-${OS}-${ARCH}"
echo "Preparing Keel (${VERSION}) for ${OS}/${ARCH}"
echo "Listen address: ${ADDR} (default loopback; access remotely via SSH tunnel, Tailscale, or WireGuard)"
echo "Data root (Config-as-Source): ${DATA_DIR}"
echo "Install target: ${INSTALL_DIR}/keel"

TMP_DIR=""
TMP_TARGET=""
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
  if [ "$DRY_RUN" -eq 0 ] && [ -n "$TMP_TARGET" ] && [ -f "$TMP_TARGET" ]; then
    rm -f "$TMP_TARGET"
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
    echo "[dry-run] resolve latest release tag via https://github.com/${REPO}/releases/latest"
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
  RESOLVED_VER="$VERSION"
  if [ "$RESOLVED_VER" = "latest" ]; then
    RESOLVED_VER=$(resolve_latest_tag)
    echo "Resolved latest release: ${RESOLVED_VER}"
  fi
  BASE_URL="https://github.com/${REPO}/releases/download/${RESOLVED_VER}"
  echo "Downloading ${BASE_URL}/${BIN_NAME} ..."
  download_file "${BASE_URL}/${BIN_NAME}" "${TMP_DIR}/${BIN_NAME}"
  echo "Downloading ${BASE_URL}/SHA256SUMS.txt ..."
  download_file "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

  EXPECTED=$(awk -v f="${BIN_NAME}" '$2 == f || $2 == "*"f {print tolower($1); exit}' "${TMP_DIR}/SHA256SUMS.txt")
  if [ -z "$EXPECTED" ]; then
    echo "Error: checksum entry for ${BIN_NAME} not found in SHA256SUMS.txt" >&2
    exit 1
  fi
  ACTUAL=$(sha256_file "${TMP_DIR}/${BIN_NAME}" | tr '[:upper:]' '[:lower:]')
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "Error: SHA-256 mismatch for ${BIN_NAME}! expected=${EXPECTED} actual=${ACTUAL}" >&2
    exit 1
  fi
  echo "Verified SHA-256: ${ACTUAL}"
  SRC_BIN="${TMP_DIR}/${BIN_NAME}"
fi

run mkdir -p "${INSTALL_DIR}" "${DATA_DIR}"

WAS_INSTALLED=0
if [ -f "${INSTALL_DIR}/keel" ]; then
  WAS_INSTALLED=1
fi
if [ "$UPGRADE" -eq 1 ] && [ "$WAS_INSTALLED" -eq 1 ]; then
  run cp -f "${INSTALL_DIR}/keel" "${INSTALL_DIR}/keel.prev"
  echo "Backed up previous binary to ${INSTALL_DIR}/keel.prev"
elif [ "$UPGRADE" -eq 1 ] && [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] cp -f ${INSTALL_DIR}/keel ${INSTALL_DIR}/keel.prev (if existing)"
fi

# Atomic binary replacement avoids ETXTBSY when keel.service is running.
TMP_TARGET="${INSTALL_DIR}/keel.new.$$"
run install -m 0755 "${SRC_BIN}" "${TMP_TARGET}"
run mv -f "${TMP_TARGET}" "${INSTALL_DIR}/keel"
TMP_TARGET=""

# System user & ownership setup applies ONLY to Linux systemd safe profile (never non-root --service none).
if [ "$PROFILE" = "safe" ] && [ "$OS" = "linux" ] && [ "$EFFECTIVE_SERVICE" = "systemd" ]; then
  NOLOGIN_SHELL=$(detect_nologin)
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] ensure system user/group keel (shell=${NOLOGIN_SHELL}) and chown -R keel:keel ${DATA_DIR}"
  else
    if ! id keel >/dev/null 2>&1; then
      if command -v useradd >/dev/null 2>&1; then
        useradd -r -U -M -s "${NOLOGIN_SHELL}" keel
      elif command -v adduser >/dev/null 2>&1; then
        if command -v addgroup >/dev/null 2>&1; then
          addgroup -S keel >/dev/null 2>&1 || true
        fi
        adduser -D -H -G keel -s "${NOLOGIN_SHELL}" keel
      fi
    fi
    if id keel >/dev/null 2>&1; then
      chown -R keel:keel "${DATA_DIR}"
    fi
  fi
fi

case "$EFFECTIVE_SERVICE" in
  systemd)
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[dry-run] write /etc/systemd/system/keel.service (profile=${PROFILE}, addr=${ADDR})"
      echo "[dry-run] systemctl daemon-reload"
      if [ "$NO_START" -eq 0 ]; then
        if [ "$UPGRADE" -eq 1 ]; then
          echo "[dry-run] systemctl enable keel.service && systemctl restart keel.service"
          echo "[dry-run] ${INSTALL_DIR}/keel healthcheck --addr ${ADDR} (auto-rollback to keel.prev on failure)"
        else
          echo "[dry-run] systemctl enable --now keel.service (or restart if already active)"
        fi
      fi
    else
      SERVICE_WAS_ACTIVE=0
      if systemctl is-active --quiet keel.service; then
        SERVICE_WAS_ACTIVE=1
      fi
      UNIT_TMP="/etc/systemd/system/keel.service.new.$$"
      write_systemd_unit > "$UNIT_TMP"
      mv -f "$UNIT_TMP" /etc/systemd/system/keel.service
      systemctl daemon-reload
      if [ "$NO_START" -eq 0 ]; then
        if [ "$UPGRADE" -eq 1 ] || [ "$SERVICE_WAS_ACTIVE" -eq 1 ]; then
          systemctl enable keel.service
          systemctl restart keel.service
          if wait_healthcheck "${INSTALL_DIR}/keel" "${ADDR}" 10; then
            echo "Verified keel.service is healthy on ${ADDR}"
          else
            echo "Error: keel.service failed healthcheck on ${ADDR} after upgrade!" >&2
            if [ -f "${INSTALL_DIR}/keel.prev" ]; then
              echo "Auto-rolling back to ${INSTALL_DIR}/keel.prev ..." >&2
              RB_TMP="${INSTALL_DIR}/keel.rollback.$$"
              install -m 0755 "${INSTALL_DIR}/keel.prev" "$RB_TMP"
              mv -f "$RB_TMP" "${INSTALL_DIR}/keel"
              systemctl restart keel.service || true
              echo "Rollback complete. Check logs: journalctl -u keel.service -n 50 --no-pager" >&2
            fi
            exit 1
          fi
        else
          systemctl enable --now keel.service
        fi
      fi
    fi
    ;;
  openrc)
    print_openrc_hint
    ;;
  launchd)
    print_launchd_hint
    ;;
  none)
    if [ "$OS" = "linux" ] && is_openrc; then
      print_openrc_hint
    fi
    ;;
  *)
    echo "Unknown --service mode: ${EFFECTIVE_SERVICE}" >&2
    exit 1
    ;;
esac

echo "Keel installation complete. Next steps:"
echo "  ${INSTALL_DIR}/keel doctor --data ${DATA_DIR} --addr ${ADDR}"
echo "  ssh -L 8090:${ADDR} user@your-server  # open http://127.0.0.1:8090"
