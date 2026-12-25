#!/bin/sh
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
