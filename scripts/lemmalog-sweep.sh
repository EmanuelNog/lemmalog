#!/usr/bin/env bash
# lemmalog-sweep.sh — session-end entry point for the lemmalog fact layer (P2, br-gx5.1).
#
# Two modes, and the difference is the whole point:
#
#   lemmalog-sweep.sh --hook     < shell-hook payload JSON on stdin
#       The `on_session_finalize` command. Reads the payload, hands the sweep to a
#       DETACHED process and exits 0 in a few milliseconds — a 10 s sweep must never
#       hold a session close (T4.9). Bind it in config.yaml (not in this repo's plan):
#
#         hooks:
#           on_session_finalize:
#             - command: <HERMES_HOME>/scripts/lemmalog-sweep.sh --hook
#               timeout: 5
#
#       `on_session_finalize` is fired by hermes_cli/lifecycle.py:finalize_session at CLI
#       quit, /new, /reset and gateway shutdown, and it carries `session_id`; a shell hook
#       is re-synced on every local session open (gateway/session_policy.py
#       ::refresh_profile_hooks), so the binding registers without a gateway restart.
#       Do NOT use `on_session_end`: that fires every turn and carries no transcript.
#
#   lemmalog-sweep.sh --session <id> [--force] [--dry-run] [--budget S]
#       Run one sweep in the foreground (manual, reconcile, tests).
#
# Everything else is passed straight to lemmalog-sweep.py. The child writes its own log
# line to ~/.hermes/logs/lemmalog-sweep.log and its stdout goes there too when detached.
set -uo pipefail

HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
PY=${LEMMALOG_SWEEP_PY:-$HERE/lemmalog-sweep.py}
PYTHON=${LEMMALOG_SWEEP_PYTHON:-/usr/bin/python3}
LOG=${LEMMALOG_SWEEP_LOG:-$HOME/.hermes/logs/lemmalog-sweep.log}
SCRATCH=${TMPDIR:-$HOME/.hermes/cache/scratch}

[ -f "$PY" ] || { echo "lemmalog-sweep: no script at $PY" >&2; exit 1; }

if [ "${1:-}" = "--hook" ]; then
  shift
  # The payload arrives on stdin and the pipe dies with this shell, so buffer it first:
  # a detached child reading a closed pipe would sweep nothing, silently.
  mkdir -p "$SCRATCH" "$(dirname "$LOG")" || exit 0
  PAYLOAD=$(mktemp "$SCRATCH/lemmalog-hook.XXXXXX") || exit 0
  cat >"$PAYLOAD"
  # setsid: the sweep must outlive the session close. stdout/stderr go to the log, never
  # back down the hook's pipe — a shell hook's caller waits for EOF on it.
  # stdout is dropped (the child's JSON summary is not a log line); stderr is kept, so a
  # traceback still lands next to the sweep's own line.
  setsid nohup "$PYTHON" "$PY" --hook-file "$PAYLOAD" "$@" \
      >/dev/null 2>>"$LOG" </dev/null &
  exit 0
fi

if [ "${1:-}" = "--session" ]; then
  exec "$PYTHON" "$PY" "$@"
fi

# br-gx5: the compressor's post-summary bridge spawns this detached with a payload path;
# consume it in the foreground of that child (the bridge already detached us).
if [ "${1:-}" = "--post-summary" ]; then
  exec "$PYTHON" "$PY" "$@"
fi

# The bridge asks for the extraction instruction once when no cached copy exists.
if [ "${1:-}" = "--print-post-summary-instruction" ]; then
  exec "$PYTHON" "$PY" "$@"
fi

# Same for the second-pass reviewer instruction (LEMMALOG_REVIEW=1).
if [ "${1:-}" = "--print-review-instruction" ]; then
  exec "$PYTHON" "$PY" "$@"
fi

echo "usage: $0 --hook < payload.json | --session <session-id> [flags]" >&2
echo "       (flags are forwarded to lemmalog-sweep.py: --force --dry-run --budget S)" >&2
exit 2
