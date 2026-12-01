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

exec /usr/bin/python3 "$HERE/lemmalog-reconcile.py" --config-gate \
  --max-sessions 3 --deadline 150 "$@"
