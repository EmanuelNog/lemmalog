#!/usr/bin/env bash
# Hermes-cron entry point for lemmalog reconcile (replaces lemmalog-reconcile.timer).
#
# The scheduler runs this as a no_agent script job. The gate lives in
# $HERMES_HOME/config.yaml:
#   memory:
#     lemmalog_reconcile_enabled: false
# Disabled is a silent success (empty stdout), which is what a no_agent job needs.
set -euo pipefail

: "${HOME:=/home/agentuser}"
HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The old systemd unit pinned the live store explicitly; keep that behavior because the
# sweep's own default follows HERMES_HOME and would otherwise point at .hermes/lemmalog.
if [ -z "${LEMMALOG_MCP_PATH:-}" ]; then
  case "$HERMES_HOME" in
    "$HOME/.hermes-dev") LEMMALOG_MCP_PATH="$HOME/.hermes-dev/lemmalog/memory.snap" ;;
    *)                   LEMMALOG_MCP_PATH="$HOME/data/lemmalog/memory.snap" ;;
  esac
fi
export LEMMALOG_MCP_PATH

# Keep the gate here, not only in the engine: the deployed reconcile script is shared
# with another workstream and may be older (or newer) than this wrapper. A missing or
# malformed config is OFF, never ON — this is an unattended writer.
if ! /usr/bin/python3 - "$HERMES_HOME/config.yaml" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    lines = path.read_text(encoding="utf-8").splitlines()
except OSError:
    raise SystemExit(1)
memory = {}
in_memory = False
for raw in lines:
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if not raw[0].isspace():
        in_memory = raw.split(":", 1)[0].strip() == "memory"
        continue
    if in_memory and ":" in line:
        key, _, value = line.partition(":")
        memory[key.strip()] = value.split(" #", 1)[0].strip().strip("'\"")
truthy = lambda value: str(value or "").strip().lower() in {"1", "true", "yes", "on"}
if "lemmalog_enabled" in memory and not truthy(memory["lemmalog_enabled"]):
    raise SystemExit(1)
raise SystemExit(0 if truthy(memory.get("lemmalog_reconcile_enabled", False)) else 1)
PY
then
  exit 0
fi

exec /usr/bin/python3 "$HERE/lemmalog-reconcile.py" \
  --max-sessions 3 --deadline 150 "$@"
