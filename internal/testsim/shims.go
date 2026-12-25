package testsim

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// ShimTraceEntry represents one line logged by a simulated POSIX shim to KEEL_SIM_TRACE.
type ShimTraceEntry struct {
	Timestamp string   `json:"ts"`
	Tool      string   `json:"tool"`
	Args      []string `json:"args"`
	Exit      int      `json:"exit"`
}

// ShimNames returns the sorted list of all 18 simulated system-tool binaries.
func ShimNames() []string {
	names := make([]string, 0, len(shimBodies))
	for k := range shimBodies {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// InstallShims creates all 18 executable POSIX shims in a fresh t.TempDir() bin directory
// and returns (binDir, traceFile). If stateDir is empty, a fresh temp state directory is created.
// Callers may prefix PATH with binDir and set KEEL_SIM_STATE_DIR / KEEL_SIM_TRACE / KEEL_SIM_FAIL,
// or call ActivateShims(t) to configure the test environment automatically.
func InstallShims(t testing.TB, stateDir string) (binDir, traceFile string) {
	t.Helper()
	binDir = filepath.Join(t.TempDir(), "sim-bin")
	if strings.TrimSpace(stateDir) == "" {
		stateDir = filepath.Join(t.TempDir(), "sim-state")
	}
	if err := InstallShimsAt(binDir, stateDir); err != nil {
		t.Fatalf("testsim.InstallShimsAt: %v", err)
	}
	traceFile = filepath.Join(stateDir, "trace.jsonl")
	return binDir, traceFile
}

// ActivateShims installs all 18 shims and configures PATH, KEEL_SIM_STATE_DIR, and KEEL_SIM_TRACE
// via t.Setenv (auto-restored when the test completes).
func ActivateShims(t testing.TB) (binDir, stateDir, traceFile string) {
	t.Helper()
	stateDir = filepath.Join(t.TempDir(), "sim-state")
	binDir, traceFile = InstallShims(t, stateDir)
	t.Setenv("KEEL_SIM_STATE_DIR", stateDir)
	t.Setenv("KEEL_SIM_TRACE", traceFile)
	origPath := os.Getenv("PATH")
	if origPath != "" {
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+origPath)
	} else {
		t.Setenv("PATH", binDir)
	}
	return binDir, stateDir, traceFile
}

// InstallShimsAt writes _common.sh and all 18 executable POSIX shims into binDir and ensures stateDir exists.
func InstallShimsAt(binDir, stateDir string) error {
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return fmt.Errorf("mkdir binDir: %w", err)
	}
	if strings.TrimSpace(stateDir) != "" {
		if err := os.MkdirAll(stateDir, 0o755); err != nil {
			return fmt.Errorf("mkdir stateDir: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(binDir, "_common.sh"), []byte(shimCommonScript), 0o755); err != nil {
		return fmt.Errorf("write _common.sh: %w", err)
	}
	for name, body := range shimBodies {
		full := "#!/bin/sh\nset -eu\nSHIM_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n. \"$SHIM_DIR/_common.sh\"\n" + body
		if !strings.HasSuffix(full, "\n") {
			full += "\n"
		}
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(full), 0o755); err != nil {
			return fmt.Errorf("write shim %s: %w", name, err)
		}
	}
	return nil
}

// ReadTrace parses the JSONL trace file produced by shims into typed entries.
func ReadTrace(traceFile string) ([]ShimTraceEntry, error) {
	f, err := os.Open(traceFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var entries []ShimTraceEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e ShimTraceEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("parse trace line %q: %w", line, err)
		}
		entries = append(entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

const shimCommonScript = `#!/bin/sh
# Shared POSIX helpers for Keel local simulation shims.
# Contract:
#   KEEL_SIM_STATE_DIR : directory for persisted shim state
#   KEEL_SIM_TRACE     : JSONL file path for invocation traces
#   KEEL_SIM_FAIL      : comma-separated fault specs (e.g. "nginx:validate,nft:apply")

SIM_STATE="${KEEL_SIM_STATE_DIR:-${TMPDIR:-/tmp}/keel-sim-state}"
mkdir -p "$SIM_STATE"

sim_json_escape() {
  # Escape backslashes, double quotes, tabs, CR, LF for valid JSON strings.
  printf '%s' "$1" | awk '
    BEGIN { ORS="" }
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "\\r")
      if (NR > 1) printf "\\n"
      printf "%s", $0
    }
  '
}

sim_trace() {
  _tool="$1"
  _code="$2"
  shift 2
  [ -n "${KEEL_SIM_TRACE:-}" ] || return 0
  mkdir -p "$(dirname -- "$KEEL_SIM_TRACE")"
  _ts="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf '1970-01-01T00:00:00Z')"
  _args=""
  _first=1
  for _a in "$@"; do
    _esc="$(sim_json_escape "$_a")"
    if [ "$_first" -eq 1 ]; then
      _args="\"$_esc\""
      _first=0
    else
      _args="$_args,\"$_esc\""
    fi
  done
  printf '{"ts":"%s","tool":"%s","args":[%s],"exit":%d}\n' \
    "$_ts" "$(sim_json_escape "$_tool")" "$_args" "$_code" >> "$KEEL_SIM_TRACE"
}

sim_should_fail() {
  _tool="$1"
  _action="${2:-}"
  _spec=",${KEEL_SIM_FAIL:-},"
  case "$_spec" in
    *",$_tool,"*) return 0 ;;
  esac
  if [ -n "$_action" ]; then
    case "$_spec" in
      *",$_tool:$_action,"*) return 0 ;;
    esac
  fi
  return 1
}

sim_fail_if() {
  _tool="$1"
  _action="$2"
  _msg="$3"
  shift 3
  if sim_should_fail "$_tool" "$_action"; then
    printf '%s\n' "$_msg" >&2
    sim_trace "$_tool" 1 "$@"
    exit 1
  fi
}

sim_done() {
  _tool="$1"
  _code="$2"
  shift 2
  sim_trace "$_tool" "$_code" "$@"
  exit "$_code"
}
`

var shimBodies = map[string]string{
	"caddy": `
TOOL="caddy"
SUB="${1:-}"
case "$SUB" in
  version)
    sim_fail_if "$TOOL" "version" "caddy: simulated version failure" "$@"
    printf 'v2.8.4 h1:testsim\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  validate)
    sim_fail_if "$TOOL" "validate" "Error: caddy validate failed (simulated)" "$@"
    CFG=""
    PREV=""
    for arg in "$@"; do
      if [ "$PREV" = "--config" ]; then CFG="$arg"; fi
      PREV="$arg"
    done
    if [ -n "$CFG" ]; then
      if [ ! -f "$CFG" ]; then
        printf 'Error: config file not found: %s\n' "$CFG" >&2
        sim_done "$TOOL" 1 "$@"
      fi
      if grep -q 'SYNTAX_ERROR' "$CFG" 2>/dev/null; then
        printf 'Error: invalid Caddyfile syntax at %s\n' "$CFG" >&2
        sim_done "$TOOL" 1 "$@"
      fi
    fi
    printf 'Valid configuration\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  reload)
    sim_fail_if "$TOOL" "reload" "Error: caddy reload failed (simulated)" "$@"
    CFG=""
    PREV=""
    for arg in "$@"; do
      if [ "$PREV" = "--config" ]; then CFG="$arg"; fi
      PREV="$arg"
    done
    if [ -n "$CFG" ] && [ -f "$CFG" ]; then
      cp "$CFG" "$SIM_STATE/caddy.last.conf"
    fi
    printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$SIM_STATE/caddy.reloads"
    printf 'caddy reloaded\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  *)
    sim_fail_if "$TOOL" "$SUB" "caddy: simulated error" "$@"
    printf 'caddy %s ok\n' "$SUB"
    sim_done "$TOOL" 0 "$@"
    ;;
esac
`,

	"nginx": `
TOOL="nginx"
ACT=""
CFG=""
SIGNAL=""
PREV=""
for arg in "$@"; do
  case "$arg" in
    -v) ACT="version" ;;
    -V) ACT="version_verbose" ;;
    -t) ACT="validate" ;;
  esac
  if [ "$PREV" = "-c" ]; then CFG="$arg"; fi
  if [ "$PREV" = "-s" ]; then SIGNAL="$arg"; ACT="$arg"; fi
  PREV="$arg"
done

case "$ACT" in
  version)
    printf 'nginx version: nginx/1.26.2 (testsim)\n' >&2
    sim_done "$TOOL" 0 "$@"
    ;;
  version_verbose)
    printf 'nginx version: nginx/1.26.2 (testsim)\nconfigure arguments: --with-http_ssl_module --with-http_v2_module\n' >&2
    sim_done "$TOOL" 0 "$@"
    ;;
  validate)
    sim_fail_if "$TOOL" "validate" "nginx: configuration file test failed (simulated)" "$@"
    if [ -n "$CFG" ]; then
      if [ ! -f "$CFG" ]; then
        printf 'nginx: [emerg] open() "%s" failed (2: No such file or directory)\n' "$CFG" >&2
        sim_done "$TOOL" 1 "$@"
      fi
      if grep -q 'SYNTAX_ERROR' "$CFG" 2>/dev/null; then
        printf 'nginx: [emerg] unexpected syntax in %s\n' "$CFG" >&2
        sim_done "$TOOL" 1 "$@"
      fi
    fi
    printf 'nginx: the configuration file %s syntax is ok\nnginx: configuration file %s test is successful\n' "${CFG:-/etc/nginx/nginx.conf}" "${CFG:-/etc/nginx/nginx.conf}" >&2
    sim_done "$TOOL" 0 "$@"
    ;;
  reload)
    sim_fail_if "$TOOL" "reload" "nginx: reload signal failed (simulated)" "$@"
    printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$SIM_STATE/nginx.reloads"
    sim_done "$TOOL" 0 "$@"
    ;;
  *)
    sim_fail_if "$TOOL" "${ACT:-run}" "nginx: simulated failure" "$@"
    sim_done "$TOOL" 0 "$@"
    ;;
esac
`,

	"docker": `
TOOL="docker"
CTR_FILE="$SIM_STATE/docker.containers"
IMG_FILE="$SIM_STATE/docker.images"
VOL_FILE="$SIM_STATE/docker.volumes"
NET_FILE="$SIM_STATE/docker.networks"

if [ ! -f "$CTR_FILE" ]; then
  cat > "$CTR_FILE" <<'EOF'
a1b2c3d4e5f6|keel-demo-web-1|nginx:alpine|keel-demo|web|running|Up 2 hours (healthy)|127.0.0.1:8080->80/tcp
f0e1d2c3b4a5|keel-demo-worker-1|alpine:3.20|keel-worker|worker|exited|Exited (0) 10 minutes ago|
EOF
fi
if [ ! -f "$IMG_FILE" ]; then
  cat > "$IMG_FILE" <<'EOF'
sha256:111122223333|nginx|alpine|42MB|2 days ago
sha256:222233334444|alpine|3.20|8MB|5 days ago
EOF
fi
if [ ! -f "$VOL_FILE" ]; then
  cat > "$VOL_FILE" <<'EOF'
keel-demo-data|local|/var/lib/docker/volumes/keel-demo-data/_data|local
EOF
fi
if [ ! -f "$NET_FILE" ]; then
  cat > "$NET_FILE" <<'EOF'
998877665544|bridge|bridge|local
887766554433|keel-demo_default|bridge|local
EOF
fi

SUB="${1:-}"
SUB2="${2:-}"

case "$SUB" in
  version)
    sim_fail_if "$TOOL" "version" "docker: daemon unavailable (simulated)" "$@"
    printf 'Docker version 27.3.1-sim, build testsim\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  info)
    sim_fail_if "$TOOL" "info" "Cannot connect to the Docker daemon (simulated)" "$@"
    if [ "${2:-}" = "--format" ] && [ "${3:-}" = "{{.ServerVersion}}" ]; then
      printf '27.3.1-sim\n'
    else
      printf '{"ID":"SIM-DOCKER-CLI","ServerVersion":"27.3.1-sim","Containers":2,"ContainersRunning":1,"Images":2,"Driver":"overlay2","NCPU":4}\n'
    fi
    sim_done "$TOOL" 0 "$@"
    ;;
  compose)
    if [ "$SUB2" = "version" ]; then
      sim_fail_if "$TOOL" "compose" "docker compose unavailable (simulated)" "$@"
      printf 'Docker Compose version v2.29.2-sim\n'
      sim_done "$TOOL" 0 "$@"
    fi
    C_ACT="run"
    for arg in "$@"; do
      case "$arg" in
        up|down|restart|pull|config|logs|ps) C_ACT="$arg" ;;
      esac
    done
    sim_fail_if "$TOOL" "compose" "docker compose failed (simulated)" "$@"
    sim_fail_if "$TOOL" "compose-$C_ACT" "docker compose $C_ACT failed (simulated)" "$@"
    case "$C_ACT" in
      logs)
        printf '2026-12-25T04:00:00Z web-1  | stack service listening on :8080\n'
        printf '2026-12-25T04:00:01Z web-1  | WARN upstream slow response\n'
        ;;
      config)
        printf 'services:\n  app:\n    image: nginx:alpine\n'
        ;;
      *)
        printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$SIM_STATE/docker.compose.log"
        printf 'compose %s ok\n' "$C_ACT"
        ;;
    esac
    sim_done "$TOOL" 0 "$@"
    ;;
  ps)
    sim_fail_if "$TOOL" "ps" "docker ps failed (simulated)" "$@"
    ALL=0
    FMT=""
    PREV=""
    for arg in "$@"; do
      [ "$arg" = "-a" ] && ALL=1
      if [ "$PREV" = "--format" ]; then FMT="$arg"; fi
      PREV="$arg"
    done
    while IFS='|' read -r cid cname cimg cproj csvc cstate cstatus cports; do
      [ -n "$cid" ] || continue
      if [ "$ALL" -eq 0 ] && [ "$cstate" != "running" ]; then continue; fi
      case "$FMT" in
        *"Label"*)
          printf '%s|%s|%s\n' "$cproj" "$cstate" "$cstatus"
          ;;
        *"json"*)
          printf '{"ID":"%s","Names":"%s","Image":"%s","State":"%s","Status":"%s","Ports":"%s","Labels":"com.docker.compose.project=%s,com.docker.compose.service=%s","CreatedAt":"2026-12-25 02:00:00 +0000 UTC"}\n' \
            "$cid" "$cname" "$cimg" "$cstate" "$cstatus" "$cports" "$cproj" "$csvc"
          ;;
        *)
          printf '%s\t%s\t%s\t%s\n' "$cid" "$cname" "$cimg" "$cstatus"
          ;;
      esac
    done < "$CTR_FILE"
    sim_done "$TOOL" 0 "$@"
    ;;
  inspect)
    sim_fail_if "$TOOL" "inspect" "docker inspect failed (simulated)" "$@"
    TARGET="${2:-}"
    printf '[{"Id":"%s","Name":"/keel-demo-web-1","State":{"Status":"running","Running":true},"Config":{"Image":"nginx:alpine","Env":["APP_ENV=production","POSTGRES_PASSWORD=super-secret-db-pass","API_SECRET_TOKEN=keel-sim-secret-999"]}}]\n' "$TARGET"
    sim_done "$TOOL" 0 "$@"
    ;;
  start|stop|restart|pause|unpause|rm)
    sim_fail_if "$TOOL" "$SUB" "docker $SUB failed (simulated)" "$@"
    TARGET=""
    for arg in "$@"; do TARGET="$arg"; done
    TMP="$CTR_FILE.tmp"
    : > "$TMP"
    FOUND=0
    while IFS='|' read -r cid cname cimg cproj csvc cstate cstatus cports; do
      [ -n "$cid" ] || continue
      if [ "$cid" = "$TARGET" ] || [ "$cname" = "$TARGET" ]; then
        FOUND=1
        case "$SUB" in
          start|restart|unpause) printf '%s|%s|%s|%s|%s|running|Up 1 second|%s\n' "$cid" "$cname" "$cimg" "$cproj" "$csvc" "$cports" >> "$TMP" ;;
          stop)                  printf '%s|%s|%s|%s|%s|exited|Exited (0) 1 second ago|%s\n' "$cid" "$cname" "$cimg" "$cproj" "$csvc" "$cports" >> "$TMP" ;;
          pause)                 printf '%s|%s|%s|%s|%s|paused|Up 2 hours (Paused)|%s\n' "$cid" "$cname" "$cimg" "$cproj" "$csvc" "$cports" >> "$TMP" ;;
          rm)                    ;; # drop row
        esac
      else
        printf '%s|%s|%s|%s|%s|%s|%s|%s\n' "$cid" "$cname" "$cimg" "$cproj" "$csvc" "$cstate" "$cstatus" "$cports" >> "$TMP"
      fi
    done < "$CTR_FILE"
    mv "$TMP" "$CTR_FILE"
    if [ "$FOUND" -eq 0 ]; then
      printf 'Error: No such container: %s\n' "$TARGET" >&2
      sim_done "$TOOL" 1 "$@"
    fi
    printf '%s\n' "$TARGET"
    sim_done "$TOOL" 0 "$@"
    ;;
  logs)
    sim_fail_if "$TOOL" "logs" "docker logs failed (simulated)" "$@"
    printf '2026-12-25T04:00:00Z container started on :80\n'
    printf '2026-12-25T04:00:02Z ERROR simulated upstream error line\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  stats)
    sim_fail_if "$TOOL" "stats" "docker stats failed (simulated)" "$@"
    printf '{"ID":"a1b2c3d4e5f6","Name":"keel-demo-web-1","CPUPerc":"12.50%%","MemUsage":"64MiB / 512MiB"}\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  images)
    sim_fail_if "$TOOL" "images" "docker images failed (simulated)" "$@"
    while IFS='|' read -r iid irepo itag isize icreated; do
      [ -n "$iid" ] || continue
      printf '{"ID":"%s","Repository":"%s","Tag":"%s","Size":"%s","CreatedSince":"%s"}\n' "$iid" "$irepo" "$itag" "$isize" "$icreated"
    done < "$IMG_FILE"
    sim_done "$TOOL" 0 "$@"
    ;;
  pull)
    sim_fail_if "$TOOL" "pull" "Error response from daemon: pull access denied (simulated)" "$@"
    REF="${2:-}"
    REPO="${REF%%:*}"
    TAG="${REF#*:}"
    [ "$TAG" = "$REF" ] && TAG="latest"
    printf 'sha256:9999aaaabbbb|%s|%s|24MB|Just now\n' "$REPO" "$TAG" >> "$IMG_FILE"
    printf 'Status: Downloaded newer image for %s:%s\n' "$REPO" "$TAG"
    sim_done "$TOOL" 0 "$@"
    ;;
  rmi)
    sim_fail_if "$TOOL" "rmi" "Error: image in use (simulated)" "$@"
    TARGET=""
    for arg in "$@"; do TARGET="$arg"; done
    TMP="$IMG_FILE.tmp"
    grep -v "^$TARGET|" "$IMG_FILE" > "$TMP" 2>/dev/null || true
    mv "$TMP" "$IMG_FILE"
    printf 'Deleted: %s\n' "$TARGET"
    sim_done "$TOOL" 0 "$@"
    ;;
  volume)
    case "$SUB2" in
      ls)
        sim_fail_if "$TOOL" "volume-ls" "docker volume ls failed (simulated)" "$@"
        while IFS='|' read -r vname vdrv vmnt vscope; do
          [ -n "$vname" ] || continue
          printf '{"Name":"%s","Driver":"%s","Mountpoint":"%s","Scope":"%s"}\n' "$vname" "$vdrv" "$vmnt" "$vscope"
        done < "$VOL_FILE"
        sim_done "$TOOL" 0 "$@"
        ;;
      create)
        sim_fail_if "$TOOL" "volume-create" "docker volume create failed (simulated)" "$@"
        VDRV="local"
        VNAME=""
        PREV=""
        for arg in "$@"; do
          if [ "$PREV" = "--driver" ]; then VDRV="$arg"; fi
          PREV="$arg"
          VNAME="$arg"
        done
        printf '%s|%s|/var/lib/docker/volumes/%s/_data|local\n' "$VNAME" "$VDRV" "$VNAME" >> "$VOL_FILE"
        printf '%s\n' "$VNAME"
        sim_done "$TOOL" 0 "$@"
        ;;
      rm)
        sim_fail_if "$TOOL" "volume-rm" "docker volume rm failed (simulated)" "$@"
        VNAME="${3:-}"
        TMP="$VOL_FILE.tmp"
        grep -v "^$VNAME|" "$VOL_FILE" > "$TMP" 2>/dev/null || true
        mv "$TMP" "$VOL_FILE"
        printf '%s\n' "$VNAME"
        sim_done "$TOOL" 0 "$@"
        ;;
      prune)
        sim_fail_if "$TOOL" "prune" "docker volume prune failed (simulated)" "$@"
        printf 'Total reclaimed space: 25MB\n'
        sim_done "$TOOL" 0 "$@"
        ;;
    esac
    ;;
  network)
    case "$SUB2" in
      ls)
        sim_fail_if "$TOOL" "network-ls" "docker network ls failed (simulated)" "$@"
        while IFS='|' read -r nid nname ndrv nscope; do
          [ -n "$nid" ] || continue
          printf '{"ID":"%s","Name":"%s","Driver":"%s","Scope":"%s"}\n' "$nid" "$nname" "$ndrv" "$nscope"
        done < "$NET_FILE"
        sim_done "$TOOL" 0 "$@"
        ;;
      create)
        sim_fail_if "$TOOL" "network-create" "docker network create failed (simulated)" "$@"
        NDRV="bridge"
        NNAME=""
        PREV=""
        for arg in "$@"; do
          if [ "$PREV" = "--driver" ]; then NDRV="$arg"; fi
          PREV="$arg"
          NNAME="$arg"
        done
        NID="net$(date +%s)"
        printf '%s|%s|%s|local\n' "$NID" "$NNAME" "$NDRV" >> "$NET_FILE"
        printf '%s\n' "$NID"
        sim_done "$TOOL" 0 "$@"
        ;;
      rm)
        sim_fail_if "$TOOL" "network-rm" "docker network rm failed (simulated)" "$@"
        NREF="${3:-}"
        TMP="$NET_FILE.tmp"
        grep -v "|$NREF|" "$NET_FILE" | grep -v "^$NREF|" > "$TMP" 2>/dev/null || true
        mv "$TMP" "$NET_FILE"
        printf '%s\n' "$NREF"
        sim_done "$TOOL" 0 "$@"
        ;;
      prune)
        sim_fail_if "$TOOL" "prune" "docker network prune failed (simulated)" "$@"
        printf 'Deleted Networks:\nkeel-demo_default\n'
        sim_done "$TOOL" 0 "$@"
        ;;
    esac
    ;;
  system)
    case "$SUB2" in
      df)
        sim_fail_if "$TOOL" "df" "docker system df failed (simulated)" "$@"
        printf '{"Type":"Images","TotalCount":"2","Size":"50MB"}\n'
        printf '{"Type":"Containers","TotalCount":"2","Size":"5MB"}\n'
        printf '{"Type":"Local Volumes","TotalCount":"1","Size":"25MB"}\n'
        printf '{"Type":"Build Cache","TotalCount":"1","Size":"12MB"}\n'
        sim_done "$TOOL" 0 "$@"
        ;;
      prune)
        sim_fail_if "$TOOL" "prune" "docker system prune failed (simulated)" "$@"
        printf 'Total reclaimed space: 42MB\n'
        sim_done "$TOOL" 0 "$@"
        ;;
    esac
    ;;
  image|container)
    if [ "$SUB2" = "prune" ]; then
      sim_fail_if "$TOOL" "prune" "docker $SUB prune failed (simulated)" "$@"
      printf 'Total reclaimed space: 12MB\n'
      sim_done "$TOOL" 0 "$@"
    fi
    ;;
esac

sim_fail_if "$TOOL" "$SUB" "docker: simulated failure" "$@"
printf 'docker %s ok\n' "$*"
sim_done "$TOOL" 0 "$@"
`,

	"systemctl": `
TOOL="systemctl"
SVC_DIR="$SIM_STATE/services"
mkdir -p "$SVC_DIR"

SUB="${1:-}"
case "$SUB" in
  daemon-reload)
    sim_fail_if "$TOOL" "daemon-reload" "Failed to reload daemon (simulated)" "$@"
    printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$SIM_STATE/systemctl.reloads"
    sim_done "$TOOL" 0 "$@"
    ;;
  show)
    sim_fail_if "$TOOL" "show" "Failed to query unit properties (simulated)" "$@"
    FIRST=1
    for arg in "$@"; do
      case "$arg" in
        show|--*) continue ;;
      esac
      UNIT="$(basename -- "$arg")"
      SFILE="$SVC_DIR/$UNIT.state"
      ACTIVE="active"
      PID="4321"
      BOOT="enabled"
      if [ -f "$SFILE" ]; then
        . "$SFILE"
      fi
      if [ "$FIRST" -eq 0 ]; then printf '\n'; fi
      FIRST=0
      printf 'Id=%s\nActiveState=%s\nMainPID=%s\nUnitFileState=%s\n' "$UNIT" "$ACTIVE" "$PID" "$BOOT"
    done
    sim_done "$TOOL" 0 "$@"
    ;;
  start|stop|restart|reload|enable|disable)
    sim_fail_if "$TOOL" "$SUB" "systemctl $SUB failed (simulated)" "$@"
    UNIT=""
    for arg in "$@"; do
      case "$arg" in
        start|stop|restart|reload|enable|disable|--*) continue ;;
        *) UNIT="$(basename -- "$arg")" ;;
      esac
    done
    [ -n "$UNIT" ] || sim_done "$TOOL" 1 "$@"
    SFILE="$SVC_DIR/$UNIT.state"
    ACTIVE="active"
    PID="4321"
    BOOT="enabled"
    if [ -f "$SFILE" ]; then
      . "$SFILE"
    fi
    case "$SUB" in
      start|restart|reload) ACTIVE="active"; PID="4322" ;;
      stop)                 ACTIVE="inactive"; PID="0" ;;
      enable)               BOOT="enabled" ;;
      disable)              BOOT="disabled" ;;
    esac
    printf 'ACTIVE=%s\nPID=%s\nBOOT=%s\n' "$ACTIVE" "$PID" "$BOOT" > "$SFILE"
    sim_done "$TOOL" 0 "$@"
    ;;
  is-active)
    UNIT="$(basename -- "${2:-}")"
    SFILE="$SVC_DIR/$UNIT.state"
    ACTIVE="active"
    [ -f "$SFILE" ] && . "$SFILE"
    printf '%s\n' "$ACTIVE"
    [ "$ACTIVE" = "active" ] && sim_done "$TOOL" 0 "$@"
    sim_done "$TOOL" 3 "$@"
    ;;
  *)
    sim_fail_if "$TOOL" "$SUB" "systemctl $SUB failed (simulated)" "$@"
    sim_done "$TOOL" 0 "$@"
    ;;
esac
`,

	"journalctl": `
TOOL="journalctl"
sim_fail_if "$TOOL" "read" "journalctl: failed to open journal (simulated)" "$@"
UNIT="keel.service"
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "-u" ]; then UNIT="$arg"; fi
  PREV="$arg"
done
printf '2026-12-25T04:00:00+0000 sim-host %s[4321]: service initialized cleanly\n' "$UNIT"
printf '2026-12-25T04:00:05+0000 sim-host %s[4321]: WARN high latency sample recorded\n' "$UNIT"
sim_done "$TOOL" 0 "$@"
`,

	"nft": `
TOOL="nft"
CHECK=0
FILE=""
PREV=""
for arg in "$@"; do
  [ "$arg" = "-c" ] && CHECK=1
  if [ "$PREV" = "-f" ]; then FILE="$arg"; fi
  PREV="$arg"
done

if [ "${1:-}" = "list" ]; then
  sim_fail_if "$TOOL" "status" "nft: table inet keel_filter not found (simulated)" "$@"
  if [ -f "$SIM_STATE/nft.rules" ]; then
    cat "$SIM_STATE/nft.rules"
  else
    printf 'table inet keel_filter {\n}\n'
  fi
  sim_done "$TOOL" 0 "$@"
fi

if [ "$CHECK" -eq 1 ]; then
  sim_fail_if "$TOOL" "validate" "Error: nft syntax check failed (simulated)" "$@"
  sim_fail_if "$TOOL" "check" "Error: nft syntax check failed (simulated)" "$@"
  if [ -n "$FILE" ] && [ ! -f "$FILE" ]; then
    printf 'Error: file not found: %s\n' "$FILE" >&2
    sim_done "$TOOL" 1 "$@"
  fi
  if [ -n "$FILE" ] && grep -q 'SYNTAX_ERROR' "$FILE" 2>/dev/null; then
    printf 'Error: syntax error in nft ruleset\n' >&2
    sim_done "$TOOL" 1 "$@"
  fi
  sim_done "$TOOL" 0 "$@"
fi

if [ -n "$FILE" ]; then
  sim_fail_if "$TOOL" "apply" "Error: nft apply failed (simulated)" "$@"
  if [ ! -f "$FILE" ]; then
    printf 'Error: file not found: %s\n' "$FILE" >&2
    sim_done "$TOOL" 1 "$@"
  fi
  cp "$FILE" "$SIM_STATE/nft.rules"
  sim_done "$TOOL" 0 "$@"
fi

sim_fail_if "$TOOL" "run" "nft: simulated failure" "$@"
sim_done "$TOOL" 0 "$@"
`,

	"ufw": `
TOOL="ufw"
STAT_FILE="$SIM_STATE/ufw.status"
RULES_FILE="$SIM_STATE/ufw.rules"
[ -f "$STAT_FILE" ] || printf 'Status: active\n' > "$STAT_FILE"

SUB="${1:-}"
[ "$SUB" = "--force" ] && SUB="${2:-}"

case "$SUB" in
  status)
    sim_fail_if "$TOOL" "status" "ERROR: ufw status failed (simulated)" "$@"
    cat "$STAT_FILE"
    [ -f "$RULES_FILE" ] && cat "$RULES_FILE"
    sim_done "$TOOL" 0 "$@"
    ;;
  enable)
    sim_fail_if "$TOOL" "apply" "ERROR: ufw enable failed (simulated)" "$@"
    printf 'Status: active\n' > "$STAT_FILE"
    printf 'Firewall is active and enabled on system startup\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  disable)
    sim_fail_if "$TOOL" "apply" "ERROR: ufw disable failed (simulated)" "$@"
    printf 'Status: inactive\n' > "$STAT_FILE"
    printf 'Firewall stopped and disabled on system startup\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  reset)
    sim_fail_if "$TOOL" "reset" "ERROR: ufw reset failed (simulated)" "$@"
    : > "$RULES_FILE"
    printf 'Status: inactive\n' > "$STAT_FILE"
    printf 'Resetting all rules to installed defaults.\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  *)
    sim_fail_if "$TOOL" "apply" "ERROR: ufw rule apply failed (simulated)" "$@"
    printf '%s\n' "$*" >> "$RULES_FILE"
    printf 'Rule updated\n'
    sim_done "$TOOL" 0 "$@"
    ;;
esac
`,

	"iptables": `
TOOL="iptables"
case "$*" in
  *"-L"*)
    sim_fail_if "$TOOL" "status" "iptables: permission denied (simulated)" "$@"
    printf 'Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  *)
    sim_fail_if "$TOOL" "apply" "iptables: apply failed (simulated)" "$@"
    printf '%s\n' "$*" >> "$SIM_STATE/iptables.log"
    sim_done "$TOOL" 0 "$@"
    ;;
esac
`,

	"iptables-restore": `
TOOL="iptables-restore"
sim_fail_if "$TOOL" "apply" "iptables-restore: apply failed (simulated)" "$@"
sim_fail_if "iptables" "apply" "iptables-restore: apply failed (simulated)" "$@"
TMP="$SIM_STATE/iptables.rules.tmp"
cat > "$TMP"
if grep -q 'SYNTAX_ERROR' "$TMP" 2>/dev/null; then
  rm -f "$TMP"
  printf 'iptables-restore: line 1 failed (SYNTAX_ERROR)\n' >&2
  sim_done "$TOOL" 1 "$@"
fi
mv "$TMP" "$SIM_STATE/iptables.rules"
sim_done "$TOOL" 0 "$@"
`,

	"fail2ban-client": `
TOOL="fail2ban-client"
BANS_SSH="$SIM_STATE/fail2ban.sshd.bans"
BANS_NGX="$SIM_STATE/fail2ban.nginx-http-auth.bans"
if [ ! -f "$BANS_SSH" ]; then
  printf '203.0.113.10\n' > "$BANS_SSH"
fi
if [ ! -f "$BANS_NGX" ]; then
  : > "$BANS_NGX"
fi

SUB="${1:-}"
case "$SUB" in
  status)
    sim_fail_if "$TOOL" "status" "ERROR  Failed to access socket path (simulated)" "$@"
    JAIL="${2:-}"
    if [ -z "$JAIL" ]; then
      printf 'Status\n|- Number of jail:\t2\n\140- Jail list:\tsshd, nginx-http-auth\n'
      sim_done "$TOOL" 0 "$@"
    fi
    JAIL="$(basename -- "$JAIL")"
    BFILE="$SIM_STATE/fail2ban.$JAIL.bans"
    [ -f "$BFILE" ] || : > "$BFILE"
    COUNT="$(awk 'NF>0{c++} END{print c+0}' "$BFILE")"
    IPS="$(awk 'NF>0{printf "%s%s", (n++ ? " " : ""), $1}' "$BFILE")"
    printf 'Status for the jail: %s\n|- Filter\n|  |- Currently failed:\t3\n|  |- Total failed:\t18\n\140- Actions\n   |- Currently banned:\t%s\n   |- Total banned:\t%s\n   \140- Banned IP list:\t%s\n' \
      "$JAIL" "$COUNT" "$((COUNT + 5))" "$IPS"
    sim_done "$TOOL" 0 "$@"
    ;;
  set)
    JAIL="$(basename -- "${2:-}")"
    ACT="${3:-}"
    IP="${4:-}"
    sim_fail_if "$TOOL" "$ACT" "ERROR  fail2ban $ACT failed (simulated)" "$@"
    BFILE="$SIM_STATE/fail2ban.$JAIL.bans"
    [ -f "$BFILE" ] || : > "$BFILE"
    case "$ACT" in
      banip)
        if ! grep -Fxq "$IP" "$BFILE" 2>/dev/null; then
          printf '%s\n' "$IP" >> "$BFILE"
        fi
        printf '1\n'
        ;;
      unbanip)
        TMP="$BFILE.tmp"
        grep -Fxv "$IP" "$BFILE" > "$TMP" 2>/dev/null || true
        mv "$TMP" "$BFILE"
        printf '1\n'
        ;;
      *)
        printf 'OK\n'
        ;;
    esac
    sim_done "$TOOL" 0 "$@"
    ;;
  *)
    sim_fail_if "$TOOL" "$SUB" "fail2ban-client: simulated error" "$@"
    sim_done "$TOOL" 0 "$@"
    ;;
esac
`,

	"sshd": `
TOOL="sshd"
TEST_MODE=0
CFG=""
PREV=""
for arg in "$@"; do
  [ "$arg" = "-t" ] && TEST_MODE=1
  if [ "$PREV" = "-f" ]; then CFG="$arg"; fi
  PREV="$arg"
done

if [ "$TEST_MODE" -eq 1 ]; then
  sim_fail_if "$TOOL" "test" "sshd: configuration syntax error (simulated)" "$@"
  sim_fail_if "$TOOL" "validate" "sshd: configuration syntax error (simulated)" "$@"
  if [ -n "$CFG" ]; then
    if [ ! -f "$CFG" ]; then
      printf '%s: No such file or directory\n' "$CFG" >&2
      sim_done "$TOOL" 1 "$@"
    fi
    if grep -Eq 'SYNTAX_ERROR|InvalidDirective' "$CFG" 2>/dev/null; then
      printf '%s line 1: Bad configuration option\n' "$CFG" >&2
      sim_done "$TOOL" 1 "$@"
    fi
  fi
  sim_done "$TOOL" 0 "$@"
fi
sim_fail_if "$TOOL" "run" "sshd: simulated failure" "$@"
sim_done "$TOOL" 0 "$@"
`,

	"who": `
TOOL="who"
sim_fail_if "$TOOL" "list" "who: utmp unavailable (simulated)" "$@"
printf 'admin    pts/0        2026-12-25 04:00 (203.0.113.5)\n'
printf 'deploy   pts/1        2026-12-25 04:15 (198.51.100.8)\n'
sim_done "$TOOL" 0 "$@"
`,

	"mysql": `
TOOL="mysql"
DB_FILE="$SIM_STATE/mysql.dbs"
if [ ! -f "$DB_FILE" ]; then
  printf 'app\t16384\t2\tutf8mb4\n' > "$DB_FILE"
fi

SQL=""
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "-e" ]; then SQL="$arg"; fi
  PREV="$arg"
done

case "$SQL" in
  *"SELECT VERSION()"*)
    sim_fail_if "$TOOL" "ping" "ERROR 2002 (HY000): Can't connect to MySQL server (simulated)" "$@"
    printf '8.0.40-testsim\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  *"information_schema.SCHEMATA"*)
    sim_fail_if "$TOOL" "list" "ERROR: failed to list schemas (simulated)" "$@"
    cat "$DB_FILE"
    sim_done "$TOOL" 0 "$@"
    ;;
  *"information_schema.TABLES"*)
    sim_fail_if "$TOOL" "tables" "ERROR: failed to list tables (simulated)" "$@"
    printf 'users\tInnoDB\t42\t16384\tBASE TABLE\n'
    printf 'sessions\tInnoDB\t12\t8192\tBASE TABLE\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  "CREATE DATABASE "*)
    sim_fail_if "$TOOL" "create" "ERROR 1007: Can't create database (simulated)" "$@"
    BT="$(printf '\140')"
    DBN="$(printf '%s' "$SQL" | sed -n "s/.*${BT}\([^${BT}]*\)${BT}.*/\1/p")"
    if [ -n "$DBN" ] && ! awk -F '\t' -v d="$DBN" '$1 == d {f=1} END {exit !f}' "$DB_FILE" 2>/dev/null; then
      printf '%s\t0\t0\tutf8mb4\n' "$DBN" >> "$DB_FILE"
    fi
    sim_done "$TOOL" 0 "$@"
    ;;
  "DROP DATABASE "*)
    sim_fail_if "$TOOL" "drop" "ERROR 1008: Can't drop database (simulated)" "$@"
    BT="$(printf '\140')"
    DBN="$(printf '%s' "$SQL" | sed -n "s/.*${BT}\([^${BT}]*\)${BT}.*/\1/p")"
    if [ -n "$DBN" ]; then
      TMP="$DB_FILE.tmp"
      awk -F '\t' -v d="$DBN" '$1 != d {print}' "$DB_FILE" > "$TMP" 2>/dev/null || true
      mv "$TMP" "$DB_FILE"
    fi
    sim_done "$TOOL" 0 "$@"
    ;;
  "CREATE USER "*)
    sim_fail_if "$TOOL" "user" "ERROR 1396: Operation CREATE USER failed (simulated)" "$@"
    printf '%s\n' "$SQL" >> "$SIM_STATE/mysql.users"
    sim_done "$TOOL" 0 "$@"
    ;;
  *)
    sim_fail_if "$TOOL" "query" "ERROR 1064: SQL syntax error (simulated)" "$@"
    printf 'id\tname\n1\talice\n2\tbob\n'
    sim_done "$TOOL" 0 "$@"
    ;;
esac
`,

	"mysqldump": `
TOOL="mysqldump"
sim_fail_if "$TOOL" "dump" "mysqldump: Got error 2002 (simulated)" "$@"
DB=""
for arg in "$@"; do DB="$arg"; done
printf -- '-- MySQL dump 10.13 (testsim) database=%s\n' "$DB"
printf 'CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(64));\n'
printf "INSERT INTO users VALUES (1,'alice'),(2,'bob');\n"
sim_done "$TOOL" 0 "$@"
`,

	"psql": `
TOOL="psql"
DB_FILE="$SIM_STATE/pg.dbs"
if [ ! -f "$DB_FILE" ]; then
  printf 'app\t16777216\npostgres\t8388608\n' > "$DB_FILE"
fi

SQL=""
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "-c" ]; then SQL="$arg"; fi
  PREV="$arg"
done

case "$SQL" in
  *"SELECT version()"*)
    sim_fail_if "$TOOL" "ping" "psql: error: connection refused (simulated)" "$@"
    printf 'PostgreSQL 16.4 (testsim) on x86_64-pc-linux-gnu\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  *"pg_database"*)
    sim_fail_if "$TOOL" "list" "psql: error: failed to list databases (simulated)" "$@"
    cat "$DB_FILE"
    sim_done "$TOOL" 0 "$@"
    ;;
  *"pg_tables"*)
    sim_fail_if "$TOOL" "tables" "psql: error: failed to list tables (simulated)" "$@"
    printf 'users\t\t0\t32768\tBASE TABLE\n'
    printf 'audit_logs\t\t0\t65536\tBASE TABLE\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  "CREATE DATABASE "*)
    sim_fail_if "$TOOL" "create" "ERROR: database already exists (simulated)" "$@"
    DBN="$(printf '%s' "$SQL" | sed -n 's/.*"\([^"]*\)".*/\1/p')"
    if [ -n "$DBN" ] && ! awk -F '\t' -v d="$DBN" '$1 == d {f=1} END {exit !f}' "$DB_FILE" 2>/dev/null; then
      printf '%s\t8388608\n' "$DBN" >> "$DB_FILE"
    fi
    printf 'CREATE DATABASE\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  "DROP DATABASE "*)
    sim_fail_if "$TOOL" "drop" "ERROR: database does not exist (simulated)" "$@"
    DBN="$(printf '%s' "$SQL" | sed -n 's/.*"\([^"]*\)".*/\1/p')"
    if [ -n "$DBN" ]; then
      TMP="$DB_FILE.tmp"
      awk -F '\t' -v d="$DBN" '$1 != d {print}' "$DB_FILE" > "$TMP" 2>/dev/null || true
      mv "$TMP" "$DB_FILE"
    fi
    printf 'DROP DATABASE\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  "CREATE USER "*)
    sim_fail_if "$TOOL" "user" "ERROR: role already exists (simulated)" "$@"
    printf '%s\n' "$SQL" >> "$SIM_STATE/pg.users"
    printf 'CREATE ROLE\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  *)
    sim_fail_if "$TOOL" "query" "ERROR: syntax error (simulated)" "$@"
    printf 'id\tname\n1\talice\n2\tbob\n'
    sim_done "$TOOL" 0 "$@"
    ;;
esac
`,

	"pg_dump": `
TOOL="pg_dump"
sim_fail_if "$TOOL" "dump" "pg_dump: error: connection failed (simulated)" "$@"
printf -- '-- PostgreSQL database dump (testsim)\n'
printf 'CREATE TABLE public.users (id integer PRIMARY KEY, name text);\n'
printf "INSERT INTO public.users VALUES (1, 'alice'), (2, 'bob');\n"
sim_done "$TOOL" 0 "$@"
`,

	"redis-cli": `
TOOL="redis-cli"
CMD=""
SUB=""
SKIP=0
for arg in "$@"; do
  if [ "$SKIP" -eq 1 ]; then SKIP=0; continue; fi
  case "$arg" in
    -h|-p|-a|-n|--user) SKIP=1; continue ;;
    --tls|--no-auth-warning|--raw) continue ;;
  esac
  if [ -z "$CMD" ]; then
    CMD="$(printf '%s' "$arg" | tr '[:lower:]' '[:upper:]')"
  elif [ -z "$SUB" ]; then
    SUB="$arg"
  fi
done

case "$CMD" in
  PING)
    sim_fail_if "$TOOL" "ping" "Could not connect to Redis (simulated)" "$@"
    printf 'PONG\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  INFO)
    sim_fail_if "$TOOL" "info" "ERR info failed (simulated)" "$@"
    printf '# Keyspace\ndb0:keys=42,expires=3,avg_ttl=3600000\ndb1:keys=5,expires=0,avg_ttl=0\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  BGSAVE)
    sim_fail_if "$TOOL" "dump" "ERR background save failed (simulated)" "$@"
    printf 'Background saving started\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  DBSIZE)
    sim_fail_if "$TOOL" "query" "ERR dbsize failed (simulated)" "$@"
    printf '42\n'
    sim_done "$TOOL" 0 "$@"
    ;;
  GET)
    sim_fail_if "$TOOL" "query" "ERR get failed (simulated)" "$@"
    printf 'sim-value-%s\n' "${SUB:-key}"
    sim_done "$TOOL" 0 "$@"
    ;;
  *)
    sim_fail_if "$TOOL" "query" "ERR command failed (simulated)" "$@"
    printf 'OK\n'
    sim_done "$TOOL" 0 "$@"
    ;;
esac
`,

	"apt-get": `
TOOL="apt-get"
sim_fail_if "$TOOL" "upgrade" "E: Unable to lock directory (simulated)" "$@"
printf 'NOTE: This is only a simulation!\n'
printf 'Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n'
printf 'Inst curl [8.5.0-2ubuntu10.1] (8.5.0-2ubuntu10.4 Ubuntu:24.04/noble-updates [amd64])\n'
printf 'Conf openssl (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n'
printf 'Conf curl (8.5.0-2ubuntu10.4 Ubuntu:24.04/noble-updates [amd64])\n'
sim_done "$TOOL" 0 "$@"
`,
}
