#!/usr/bin/env python3
"""lemmalog-factgen-engine — the shared factgen core; `run_sweep` is the end-session entry point.

The same module is imported as a library by the mid-session factgen (the lemmalog-factgen
plugin), which uses the instruction, parser, gates and write seam without calling `run_sweep`.
Channel C of the fact layer (growth with zero tool calls in the session). Package P2,
beads br-gx5.1 (+ br-gx5.14 prefix-preserving call, + br-gx5.9 cost cap).

WHAT IT DOES, IN ORDER
  1. resolve the session from ~/.hermes/state.db by session_id. The DB `source` column is
     the authority (tui/cli/local/telegram are swept; subagent, cron and oneshot are 73% of
     the corpus and are action logs); the hook payload's `platform` is only a fallback for a
     row with no source, since the two vocabularies differ (br-gx5.21).
  2. rebuild the session's provider-visible message list from `messages` rows and send it
     VERBATIM as the prefix of one extraction request, with the v1 instruction as the
     final user turn. Caching on this route is provider-side and automatic, keyed on a
     byte-identical prefix, so a standalone [system, user] pair (= what the summarizer
     builds) would pay full price for the whole transcript. The request therefore carries
     a fingerprint of the priced prefix (agent/usage_anchor.py) and the manifest records
     whether it matched the session's own anchor. A session longer than the window
     (default 60k tokens) is swept at its most recent turn-aligned tail instead of being
     refused whole, and the window is recorded (br-gx5.22). Internal rows (`session_meta`)
     are dropped and counted by role instead of being sent: the router refuses a request
     that carries one, which cost a 33-message telegram session its facts (br-gx5.29).
  3. parse the reply, then filter: relation must be FUNCTIONAL-prefixed or
     `exclusive()`-declared AND not MULTI-prefixed (src/agent.rs:481-511 — `tagged` fails
     both, port/path/sha/budget/timeout need a declaration); subject must be
     system-shaped and not in subjects.deny; object must not be secret-shaped; intake is
     uncapped by default (the cap is opt-in for A/B via LEMMALOG_CAP>0, default off);
     confidence 0.4 on every fact.
  4. group the survivors by MESSAGE TIMESTAMP and issue ONE `observe` per group
     (one --ts per call — two values in one call both stay open, measured). Groups are
     written oldest-first; a fact older than the newest open edge for its (subject,
     relation) is REFUSED, because an out-of-order observe closes the newer edge and
     current() flips to the older value (measured). A fact dated after the store clock
     (wall clock + 5 min tolerance, or after the message that evidences it) is REFUSED
     before the snapshot: `observe --ts` SETS the store clock, so one future-dated edge
     freezes its slot until real time catches up (br-gx5.2, measured by P3).
  5. copy the store to ~/data/lemmalog/sweeps/<session>.snap before the batch (undo is a
     file restore: `retract` cannot reopen a closed predecessor; keep the newest 10 copies,
     `LEMMALOG_SWEEP_SNAP_KEEP`, 0 disables), write a JSON manifest
     with a per-fact result row, append one log line, refresh sweeps/state.json.

HOOK SURFACE (proved, 2026-11-19)
  `on_session_finalize` fires with `session_id` at every real boundary: CLI quit
  (hermes_cli/cli_shutdown.py:191), /new and /reset (cli_session_mixin.py:507), gateway
  shutdown (gateway/run_shutdown_session_end.py:68), all through
  hermes_cli/lifecycle.py:finalize_session. A SHELL hook (`hooks:` in config.yaml) is
  the surface to bind, because it is re-synced on every local session open
  (gateway/session_policy.py:refresh_profile_hooks -> agent/shell_hooks.sync_from_config),
  so a hook added to config.yaml registers WITHOUT restarting the gateway; a plugin
  needs `plugins.enabled` + a discovery pass. Both receive the same kwargs, and a shell
  hook gets them as stdin JSON (agent/shell_hooks.py:_serialize_payload):

    {"hook_event_name": "on_session_finalize", "session_id": "...", "cwd": "...",
     "profile": "default", "extra": {"platform": "cli", "reason": "shutdown", ...}}

  Verified by registering a capture hook with the real registrar and firing the real
  dispatcher (`lifecycle.finalize_session(session_id=...)`): the payload above arrived on
  stdin. The hook command must be:

    ~/.hermes/scripts/lemmalog-end-session-factgen.sh --hook

  which reads that JSON, detaches the sweep, and exits 0 — a 10 s sweep does not hold the
  session close (T4.9). Bind it in config.yaml (NOT this package's file):

    hooks:
      on_session_finalize:
        - command: <HERMES_HOME>/scripts/lemmalog-end-session-factgen.sh --hook
          timeout: 5

  and approve it once (`hermes hooks approve` / the allowlist prompt) — a hook that is
  not allowlisted never fires. NOT `on_session_end`: that is the per-turn plugin event
  with no transcript (agent/turn_finalizer.py:912-926).

  There is no pre-compress hook to bind (no plugin `pre_compress` event exists), so
  intra-session state before automatic compaction is out of scope here (P5's job).

WRITE LOCK. The engine takes `<store>.lock` itself around every load-modify-save
(store.rs::StoreLock), so this script holds `flock` on the same file ONLY for the
pre-batch snapshot copy — holding it across the `observe` subprocess would make the child
wait out its own 20 s timeout. The reconcile pass, the high-water mark and the
future-timestamp refusal are P5 (`lemmalog-reconcile.py`, br-gx5.2).

USAGE
  lemmalog-factgen-engine.py --session <id> [--force] [--dry-run] [--budget S]
                    [--window-tokens N] [--max-input-tokens N]
  lemmalog-factgen-engine.py --hook < payload.json      (reads the shell-hook payload on stdin)
  lemmalog-factgen-engine.py --hook-file PATH           (same, file-backed, for the detached child)
  lemmalog-factgen-engine.py --pending                  (print pending/skipped counts as JSON)
  lemmalog-factgen-engine.py --apply-proposals [--limit N]   (validate and observe pending
                                               curation/proposals.jsonl rows; --proposals-dry-run
                                               validates without writing)
  lemmalog-factgen-engine.py --explain <id|latest> [--explain-limit N] [--drops-json <id|latest>]
                                               (reason histogram from an existing manifest;
                                                never calls the model)

EVERY run that billed a provider call writes a manifest, including no_facts_parsed,
no_facts_kept and future_ts_refused: the per-fact rows and the reason each candidate was
dropped survive the run (br-gx5.23). A provider failure that was never charged writes none,
so it is retried rather than cached as done.

EXIT: 0 swept or deliberately skipped, 1 sweep failed (nothing written), 2 usage.
"""
from __future__ import annotations

import argparse
import ast
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import unicodedata
import time
import urllib.error
import urllib.request
from pathlib import Path

HOME = Path.home()
CONFIDENCE = 0.4

#: The model may annotate a fact with its own confidence (`S --rel[0.9]--> O`). Absent or
#: unparsable keeps CONFIDENCE, so a reply that omits the annotation behaves exactly as before
#: (br-gx5.116). Clamped to [0, 1]: a model that writes [1.7] or [-2] is not evidence of anything.
def _fact_confidence(raw) -> float:
    if raw is None or raw == "":
        return CONFIDENCE
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return CONFIDENCE
    if value != value:  # NaN
        return CONFIDENCE
    return min(1.0, max(0.0, value))
# The intake cap is GONE (user decision 2026-11-25). It kept only 20 candidates per run and
# dropped 30-90 real facts per session as `cap_exceeded`; with LEMMALOG_CAP=60 one real session
# went from 7 to 18 facts written for +4% cost, so the quota was discarding paid-for facts, not
# protecting the store. Every row that passes validation now lands, in the model's own order.
# br-gx5.42: measured 2026-11-21 — 16 of 31 recent manifests reported completion_tokens
# exactly 1200, and two of them parsed ZERO facts because the reply was cut before the
# first line. Each fact line is ~30-40 tokens plus the preamble, so 1200 was a truncation.
EXTRACT_MAX_TOKENS = 2400
#: The ONE retry a `finish_reason == "length"` reply earns: more room, same prompt. A
#: second truncation is reported (`truncated_retry`), never chased a third time.
EXTRACT_RETRY_MAX_TOKENS = 3600


def effective_max_tokens(retry: bool = False, env: dict | None = None) -> int:
    """The ceiling ONE call may use - and the value the manifest must record (br-gx5.134.26).

    Two ceilings, two knobs: LEMMALOG_MAX_TOKENS governs the first request and
    LEMMALOG_RETRY_MAX_TOKENS the truncation retry. Reading the request knob on every call
    silently cut a 3600 retry to 2400, so the manifest reported a ceiling that was never sent.
    """
    env = os.environ if env is None else env
    key, default = (("LEMMALOG_RETRY_MAX_TOKENS", EXTRACT_RETRY_MAX_TOKENS) if retry
                    else ("LEMMALOG_MAX_TOKENS", EXTRACT_MAX_TOKENS))
    try:
        value = int(env.get(key) or default)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default
DEFAULT_BUDGET_S = 120.0
LOCK_WAIT_S = 5.0
# What one extraction actually sends (br-gx5.22). A session longer than this is swept at
# its most recent turn-aligned tail, never refused: the value lives in the newest turns,
# and with a warm prefix the bill is the uncached tail rather than the whole transcript.
DEFAULT_WINDOW_TOKENS = 60_000
# Hard ceiling: no window may exceed this, so the estimate can never turn a corrupted
# `api_content` into a runaway request. It is far above the window on purpose — a merely
# long session is windowed, never refused (br-gx5.22). A single message over the ceiling is
# truncated head+tail to fit rather than refusing the whole session (br-gx5.31).
MAX_INPUT_TOKENS = 400_000

# The per-session undo copy is a full store (~20 MB). Keep the newest N and prune the rest at
# the next write; 0 disables. Before this existed: 112 copies / 1.9 GB in 11 days.
SNAP_KEEP_DEFAULT = 10


def _snap_keep() -> int:
    """LEMMALOG_SWEEP_SNAP_KEEP, read per call so an operator can tune it live."""
    try:
        raw = os.environ.get("LEMMALOG_SWEEP_SNAP_KEEP", str(SNAP_KEEP_DEFAULT)) or SNAP_KEEP_DEFAULT
        return max(0, int(raw))
    except (TypeError, ValueError):
        return SNAP_KEEP_DEFAULT


def _prune_files(files: list[Path], keep: int) -> list[str]:
    """Delete all but the newest ``keep`` files; returns the removed names."""
    if keep == 0:
        return []
    if keep < 0:
        keep = SNAP_KEEP_DEFAULT

    def mtime(p: Path) -> float:
        try:
            return p.stat().st_mtime
        except OSError:
            return 0.0

    files.sort(key=lambda p: (mtime(p), p.name), reverse=True)
    removed: list[str] = []
    for p in files[keep:]:
        try:
            p.unlink()
            removed.append(p.name)
        except OSError:
            continue
    return removed


def prune_snapshots(sweep_dir: Path, keep: int | None = None) -> list[str]:
    """Delete all but the newest ``keep`` ``*.snap`` undo copies in ``sweep_dir``.

    A snapshot is the pre-batch store image, restored by hand (`cp snap store`); nothing
    reads older copies. state.json, confirmations.json, high-water.json and manifests/ are
    not matched. Returns the removed names so the caller can log the count.
    """
    keep = _snap_keep() if keep is None else keep
    try:
        snaps = [p for p in sweep_dir.glob("*.snap") if p.is_file()]
    except OSError:
        return []
    return _prune_files(snaps, keep)


def prune_pre_batch(store: Path, keep: int | None = None) -> list[str]:
    """Same retention for the mid-session writer's ``<store>.pre-batch-<epoch>`` copies.

    ``lemmalog_factgen_lib._observe_groups`` writes one before every batch; without this it
    accumulated 9 copies / 176 MB on the dev home in a day.
    """
    keep = _snap_keep() if keep is None else keep
    try:
        files = [p for p in store.parent.glob(f"{store.name}.pre-batch-*") if p.is_file()]
    except OSError:
        return []
    return _prune_files(files, keep)


# br-gx5.31: the cheapest representation a message may be cut to. The hard refusal is kept
# only when even this floor cannot bring the window under the ceiling.
TRUNCATE_FLOOR_CHARS = 500
# Head-heavy on purpose: a big tool result's first lines carry the command/path, its last
# lines carry the outcome; the middle is the least informative part.
TRUNCATE_HEAD_RATIO = 0.6
TRUNCATE_MARKER = "…[+{n} chars truncated]"
# br-gx5.31 (second defect): turn alignment must not collapse a window to one message. If
# opening on the first `user` row after the fitting suffix keeps less than this share of
# the budget (or a handful of messages and less than half of it), open on the last `user`
# row BEFORE the suffix instead — the docstring already allows overshooting by one turn.
ALIGN_MIN_WINDOW_FRACTION = 0.10
ALIGN_MIN_MESSAGES = 4
# br-gx5.39: a char count only becomes tokens through a divisor, and the divisor depends
# on the message class. English prose runs ~4 chars/token; tool output, JSON, digests and
# absolute paths run ~2.5 (measured: the sweep estimated 28,019 where the provider billed
# 53,695 prompt tokens — ratio 1.9 on a tool-heavy window). The manifest carries
# est_error = prompt_tokens / estimate after every call, so the class model is checkable
# against the provider rather than trusted.
PROSE_CHARS_PER_TOKEN = 4.0
TOOL_CHARS_PER_TOKEN = 2.5
#: Characters that mark a message as JSON/path/tool-shaped rather than prose.
DENSE_CHARS = frozenset('{}[]"\\|/=:<>')
# br-gx5.38: the route is per-session for cache affinity, so a session whose model the
# plan no longer serves fails with the same 400 on every run. One fallback attempt to the
# configured extraction model, then this long a wait: never an infinite silent retry.
MODEL_UNAVAILABLE_RETRY_S = 7 * 24 * 3600.0
DEFAULT_FALLBACK_MODEL = "deepseek-v4.1-flash"
#: Chars of a reply kept when it produced no fact line or was cut off (br-gx5.46).
REPLY_HEAD_CHARS = 400
#: Evidence rows a manifest keeps for punctuation-sanitised facts (br-gx5.37).
SANITIZED_EVIDENCE_MAX = 50
#: br-gx5.134.25: how many collapsed duplicate rows the manifest carries verbatim.
DUPLICATE_ROWS_KEPT = 20
#: Roles a chat-completions request may carry. Everything else in the `messages` table is
#: Hermes-internal bookkeeping (`session_meta`) and must never reach the provider: the
#: router refuses the whole request with HTTP 400 "chat message role session_meta is not
#: supported by the router gRPC frontend", which cost a 33-message telegram session its
#: facts (br-gx5.29). `developer`/`function` are accepted chat roles, kept for forward
#: compatibility; there were 19 `session_meta` rows and no other non-chat role in the live
#: 174k-row state.db when this was measured.
CHAT_ROLES = ("system", "user", "assistant", "tool", "developer", "function")
#: br-gx5.105: the compaction summary Hermes injects after a window collapse. It is a SUMMARY
#: of turns that are gone, so extracting from it yields second-hand facts; match it as a
#: SUBSTRING (measured: none of the stored blocks start with it — 4 user + 1 assistant rows in
#: the dev store carry it, 0 start with it).
COMPACTION_MARKER = "CONTEXT COMPACTION"
I64MAX = 2**63 - 1
# Clock skew this large is ordinary (NTP step, a laptop waking from suspend). Anything
# beyond it is a date the store must not be dragged to — see future_ts_problem().
FUTURE_TOLERANCE_S = 300.0

# The DB `source` column is the authority; the hook payload's `platform` is the same
# surface under a different vocabulary (it says `tui` for an interactive session whose row
# says `cli`), so it is only a fallback for a row with no source (br-gx5.21). Exclusions are
# by NAME and are not overridable by a payload: an action log stays an action log.
ALLOWED_SOURCES = ("tui", "cli", "local", "telegram")
EXCLUDED_SOURCES = ("subagent", "cron", "oneshot")

# src/agent.rs:481-511 — the MULTI list is consulted FIRST, so a name matching any of
# these prefixes never supersedes (which is why `tagged` is not a usable relation here).
MULTI_PREFIXES = (
    "evidence", "mentions", "located", "describes", "tag", "related_to", "depends_on",
    "owns", "calls", "part_of", "source", "cites", "symptom_of", "aka", "alias_of",
)
# The engine's FUNCTIONAL prefix list. `phone`/`address`/`email` are functional but
# person-shaped, so they are not in the sweep's vocabulary (privacy, not semantics).
FUNCTIONAL_PREFIXES = ("status", "phone", "address", "email", "version", "value_of",
                       "current_value")
#: Measurement relations that describe one current reading of one subject. They are not
#: generic prefixes (a `rendered_*` relation may be a historical note), but these exact
#: slots are functional: two values in one batch are an old and a new reading, not two
#: independent properties. Measured 2026-12-03: `1920x1080 image --rendered_cells-->`
#: held both 57x16 and 160x45 as current because the slot was undeclared.
FUNCTIONAL_RELATIONS = frozenset({
    "rendered_cells", "rendered_as", "renders_as", "rendered_before", "rendered_after",
})

#: Values that describe the act of producing facts, not knowledge. They are true for one
#: run and false after the next restart/render; storing them makes the block inject a
#: timestamp or a log counter as current state. Measured on the live store 2026-12-03.
TRANSIENT_RELATIONS = frozenset({
    "started_at", "rebuilt_at", "pid", "snapshot_mtime", "runs_today_facts",
    "log_field", "edge_sample", "catalog_line_example",
})

# br-gx5.52: a FUNCTIONAL slot holds one current value per (subject, relation). When the subject
# is a stand-in rather than a component, unrelated facts share the slot and evict each other.
# MEASURED 2026-11-22 on the live store: `agentuser --path` had held 136 distinct values,
# `--status` 112, `--current_value` 110, `--value_of` 52 — the current value of those slots means
# nothing, and the block's 15 rows are drawn from a store the noise inflates.
# The prompt already forbids it (SUBJECT_SPECIFICITY_RULE: 68% -> 3% generic subjects on the
# measured sessions); this is the net for a model that ignores the prompt. Notes are NOT affected:
# a generic subject is only refused for relations that supersede.
# ONLY the relations that describe a COMPONENT. `status`/`current_value`/`value_of` are
# deliberately absent: `agentuser` is the store's canonical OWNER subject (br-gx5.24), and
# `agentuser --status--> awake` is a legitimate fact about the owner, not a collision. The
# component relations are the ones that cannot be about a person, and they are where the
# measured churn lives (path 136 distinct values, sha 30, port 21, timeout 18, version 15).
COMPONENT_RELATIONS = frozenset({
    "version", "port", "path", "sha", "timeout", "url", "pid", "mode", "command", "config",
})
# Deliberately NOT `pc1`/`pc2`/hostnames: `pc2 --status--> up` is a real fact about a real host.
# These are stand-ins and extraction machinery, not things.
GENERIC_SUBJECTS = frozenset({
    "agentuser", "root", "user", "the user", "system", "the system", "host", "localhost",
    "server", "machine", "current_value", "value", "fact", "facts",
})
SWEEP_RELATIONS = ("version", "status", "current_value", "value_of")
# br-gx5.32: `status`/`current_value` are FUNCTIONAL in the engine, so the extractor's
# habit of using them as note buckets silently closes the previous narrative. A narrative
# object (>=4 words) cannot answer a value question anyway, so it is re-homed to `note`,
# which the engine treats as multi-valued (not functional, not declared). Value-shaped
# objects (<=3 words) keep the relation they were written under. Future-only: existing
# edges are never rewritten.
REHOME_RELATIONS = ("status", "current_value")

# br-gx5.59(2): a status/current_value object that OPENS in the past tense is a historical
# statement wearing a functional slot. "scripts suite --status--> was 8 failed" then reads as
# current truth forever, and the only reader who can decode "was" is one who already knows.
# The store is bitemporal — it already records WHEN a value was true — so the tense belongs in
# the edge's window, not in the value. Rehome to a note, which keeps the wording without lying
# about currency. Measured 2026-11-22: exactly two such facts in the live store.
PAST_TENSE_RE = re.compile(r"^(was|were|had|used to|previously|no longer|stopped being|became)\b",
                           re.I)

# br-zb8 follow-up: a COUNT is a run artifact, not a state. "105 tests passing" was true when the
# suite had 105 tests and became false one commit later — the block injected it as current truth,
# and the same row had already been wrong twice in one session. Narrow on purpose: a digit alone
# is an identifier (deepseek-v4.1-flash, 1.0.4, 100.103.247.116) and 153 rows prove a broader rule
# would eat real facts. These 22 count-shaped rows are the whole class, and the manifest already
# records each one with its timestamp, so nothing is lost by refusing the slot.
# br-gx5.69: what a cap must never throw away. Identifiers are the one class the store cannot
# re-derive from the transcript later — a sha, a version, an absolute path, a config file name.
IDENTIFIER_RE = re.compile(
    r"^[0-9a-f]{7,40}$|^v?\d+(\.\d+)+$|^/.+"
    r"|^[a-z0-9_.\-]+\.(sh|py|md|json|yaml|yml|toml|service|conf)$", re.I)
SALVAGE_MAX = 5

#: A bead subject with a status. `br` owns bead state and answers it in one command; a copy in
#: the store goes stale the moment the bead closes somewhere else, and NOTHING updates it — the
#: block rendered nine closed beads as `open` on 2026-11-23 because the only writer is a sweep of
#: the conversation that closed them, and that sweep had not run. Measured: the nine were closed
#: (and refiled) before the block was rendered, so every rendered row was false.
BEAD_SUBJECT_RE = re.compile(r"^br-[a-z0-9]+(\.[0-9]+)*$", re.I)
BEAD_STATUS_RELATIONS = {"status"}

MEASUREMENT_RE = re.compile(
    r"^\d+\s+(tests?|passed|passing|failed|failures?|open|beads?|facts?|slots?|commits?|rows?"
    r"|files?|lines?|chars?|characters?|statuses|states?|counts?|messages?|tokens?|calls?"
    r"|sessions?|records?|edges?|pages?|runs?|tools?|ms|s|%)\b", re.I)
REHOME_MIN_WORDS = 4
NOTE_RELATION = "note"
#: A re-homed PROSE object is always a prefix of what the model wrote (the store refuses any
#: entity over 8 words, `src/agent.rs:100-134`), and a prefix that ends on a function word reads
#: like a complete statement — "asked whether Qwen Sparse Attention was tested on" is not a fact
#: a reader can trust as written. The relation is the only channel the validator leaves open for
#: a marker (spaces plus punctuation is refused), so the fragment says so in its name.
NOTE_CUT_RELATION = "note_cut"
#: br-gx5.48: the relations that carry narrative rather than a value. The intake cap ranks
#: every other relation ahead of these, because a value can answer a question and a note
#: cannot (measured: 78% of capped sessions landed notes because the model writes narrative
#: first). Membership is the LANDED relation, i.e. after the br-gx5.32/br-gx5.40 re-homes.
NOTE_CLASS_RELATIONS = frozenset((NOTE_RELATION, NOTE_CUT_RELATION))
# br-gx5.40: measured 2026-11-21 across 24 manifests — 243 `invalid_entity:prose` drops,
# 231 of them carrying content; 142 were 9-10 words and 44 were 11-12. A 9-12-word object is
# a name that ran long, not a paragraph, so it is re-homed to `note` too. The STORE refuses
# any entity over 8 words (src/agent.rs:100-134), even as a multi-valued object, so the note
# is the longest storable prefix of the prose (<=8 words, <=60 chars); the full text stays
# in `rehomed_prose_rows`, which makes the trim auditable instead of silent. >12 words is
# still a drop, and <=8-word objects never reach this branch.
REHOME_PROSE_MIN_WORDS = 9
REHOME_PROSE_MAX_WORDS = 12
NOTE_MAX_WORDS = 8
NOTE_MAX_CHARS = 60
# Functional only once the store declares `exclusive("...")` (P3 installs the batch;
# until then the sweep refuses them rather than writing facts that never supersede).
DECLARABLE_RELATIONS = ("port", "path", "sha", "budget", "timeout")

DEFAULT_LINE = "(no per-relation vocabulary installed; prefer version, status, current_value, value_of)"

PROVIDER_BASE_URLS = {
    "opencode-go": "https://opencode.ai/zen/go/v1",
    "opencode-go-2": "https://opencode.ai/zen/go/v1",
    "opencode-go-3": "https://opencode.ai/zen/go/v1",
    "opencode": "https://opencode.ai/zen/v1",
    "nous": "https://inference-api.nousresearch.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
}
PROVIDER_KEY_ENVS = {
    "opencode-go": "OPENCODE_GO_API_KEY",
    "opencode-go-2": "OPENCODE_GO_API_KEY_2",
    "opencode-go-3": "OPENCODE_GO_API_KEY_3",
    "opencode": "OPENCODE_ZEN_API_KEY",
    "nous": "NOUS_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}
PROXY_URL = "http://127.0.0.1:8099/v1/chat/completions"


class SweepError(RuntimeError):
    """A sweep that must write nothing."""


def paths() -> dict:
    # SANDBOX COPY (dev): see lemmalog-block.py — never fall back to the live store.
    store = Path(os.environ.get("LEMMALOG_MCP_PATH") or ((Path(os.environ.get("HERMES_HOME") or HOME) / "lemmalog" / "memory.snap")))
    sweep_dir = Path(os.environ.get("LEMMALOG_SWEEP_DIR") or (HOME / "data/lemmalog/sweeps"))
    return {
        "store": store,
        "db": Path(os.environ.get("LEMMALOG_SWEEP_DB") or (HOME / ".hermes/state.db")),
        "dir": sweep_dir,
        "log": Path(os.environ.get("LEMMALOG_SWEEP_LOG") or (HOME / ".hermes/logs/lemmalog-end-session-factgen.log")),
        "envfile": Path(os.environ.get("LEMMALOG_ENV_FILE") or (HOME / ".hermes/.env")),
        "protocol": Path(os.environ.get("LEMMALOG_PROTOCOL")
                         or (HOME / "Projects/lemmalog-eval/longmemeval/run.py")),
        "cli": Path(os.environ.get("LEMMALOG_CLI")
                    or (HOME / "Projects/lemmalog/target/release/lemmalog-cli")),
        "deny": Path(os.environ.get("LEMMALOG_SUBJECTS_DENY")
                     or (HOME / ".hermes/data/lemmalog/subjects.deny")),
        "allow": Path(os.environ.get("LEMMALOG_SUBJECTS_ALLOW")
                      or (HOME / ".hermes/data/lemmalog/subjects.allow")),
    }


# ------------------------------------------------------------------- the v1 prompt (only)
def load_ext_preamble(path: Path) -> str:
    """EXT_PREAMBLE, read out of the v1 harness instead of copied here.

    Copied prompts drift; a fourth variant is exactly what the plan forbids. Parsed with
    `ast` so importing run.py (which builds directories and has module-level state) never
    happens.
    """
    src = Path(path).read_text(encoding="utf-8")
    for node in ast.parse(src).body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == "EXT_PREAMBLE"):
            return ast.literal_eval(node.value)
    raise SweepError(f"EXT_PREAMBLE not found in {path} — refusing to invent a prompt")


# --------------------------------------------------- the owner subject (br-gx5.24)
# v1's EXT_PREAMBLE tells the extractor to write the human speaker as ALEX and never as
# "the user", while BUILTIN_DENY denied alex AND user AND "the user" — a contract
# collision of our own making, so no spelling of the person who owns this store could ever
# be stored. Measured on two real sessions (manifests under scratch/p6c): 72/73 and 52/52
# parsed candidates dropped as subject_not_allowed, two sweeps that wrote zero facts.
# DECISION (orchestrator): the owner is a legitimate subject — this is his own memory on
# his own machines — while third parties are not. The overlay below is that decision as
# literal text, not a new prompt.
PROMPT_SUBJECT = "user"

# The store, not the sweep, decides what an entity token may be: its validator refuses
# `user` as a pronoun/role word (src/agent.rs:97; measured — `lemmalog-cli observe` answers
# `dropped: user --port--> 8080 ('user' is a pronoun or role word)`), so the token the
# prompt asks for cannot be stored verbatim. It is canonicalised to the one spelling of the
# same person the engine accepts: the OS account these sessions actually run as. One
# person, one subject, and it is a real name — which is what the engine's own message asks
# for. Both tokens are recorded in the manifest so the delta is auditable.
STORE_SUBJECT = "agentuser"

# The owner's personal name and its obvious spellings. These are canonicalised, NOT denied:
# the requirement is that `Nog` normalises to the owner subject instead of slipping through
# as a system-shaped name (it passes the lowercase-shape test), and a deny-list hit would
# drop the fact instead.
OWNER_ALIASES = frozenset({
    "nog", "nogs", "nog-s", "nog_s", "nog's", "nog’s", "nog.", "agentuser",
})

# The two ALEX rules, rewritten to the owner token. Literal, whole-sentence pairs so the
# rest of v1 stays byte-identical; the second pair is v2's restatement of the same rule and
# is a no-op on today's v1 prompt (it is here so the two prompts cannot drift apart).
SUBJECT_OVERLAY: tuple[tuple[str, str], ...] = (
    ('- The speaker is the user: write that subject as ALEX. Never write "I", "me", "the user", "they".',
     '- The speaker is the user: write that subject as user (the literal token "user"). '
     'Never write "I", "me", "the user", "they", "ALEX", or the owner\'s own name.'),
    ('  The person is ALEX. Anyone else keeps its own short name',
     '  The person is user. Anyone else keeps its own short name'),
)


def apply_subject_overlay(preamble: str) -> tuple[str, dict]:
    """Rewrite v1's ALEX rules to the owner token: literal, recorded, nothing else touched.

    Returns (prompt, meta). Every pair is applied only where its source text is present and
    the pairs that fired travel into the manifest, so an audit can diff what was sent
    against run.py without trusting a hash alone. A preamble that matches nothing is an
    error: silently sending v1 unchanged is exactly the collision this closes.
    """
    text = preamble
    fired = []
    for old, new in SUBJECT_OVERLAY:
        if old in text:
            text = text.replace(old, new)
            fired.append({"from": old, "to": new})
    if not fired:
        raise SweepError("subject overlay matched nothing — v1's ALEX phrasing changed")
    return text, {"prompt_subject": PROMPT_SUBJECT, "store_subject": STORE_SUBJECT,
                  "rewrites": fired}


def canonical_subject(subject: str) -> str:
    """The owner, under one subject: `user`/`User`/`agentuser`/nog-variants collapse.

    `the user` is deliberately NOT here: it is the role phrase the store refuses, and
    keeping it denied is what makes a model that ignores the token visible in the drop
    histogram instead of quietly stored. Third-party names are untouched.
    """
    s = (subject or "").strip()
    low = s.lower()
    if low in OWNER_ALIASES or low == PROMPT_SUBJECT or low == STORE_SUBJECT:
        return STORE_SUBJECT
    return s


#: Appended to the v1 instruction (default ON since the A/B of 2026-11-22). v1 attributes
#: the speaker's statements to one owner subject and the OS username is an alias of it, so
#: component facts collapsed onto `agentuser`: measured on three sessions, v1 put 25 of 37
#: facts (68%) on a generic subject and produced 2 distinct subjects; with this rule it was
#: 1 of 37 (3%) and 33 distinct subjects, at the same fact count. Disable for a control run
#: with LEMMALOG_SUBJECT_RULE=off.
SUBJECT_SPECIFICITY_RULE = (
    "- SUBJECT SPECIFICITY. The subject must name the concrete thing the fact is about: "
    "a service, file, repository, host, port owner, process or component. Never use the "
    "speaker's name or the OS username (agentuser, user) as the subject for a fact about a "
    "component — write the component's own name instead, and if the transcript never names "
    "it, use the narrowest handle it does give (e.g. the command, the unit, the repo)."
)

PROCESS_META_RULE = (
    "- NOT ABOUT THIS PROCESS. Never record a statement about the extraction itself: which "
    "subject an example happened to be, how a rule behaved, what a test or a run reported. "
    "Facts describe the system the transcript is about — its components, their values and the "
    "decisions taken — not the act of extracting facts from it. Concretely: 'component subject' "
    "is not a component's status; a status is running, stopped, ok, failed, live, kept. If a "
    "sentence only makes sense to someone reading this extraction, it is not a fact."
)

#: br-gx5.134.10 (X1): the extractor's own provenance. The suffix is what makes the judge's
#: fail-closed support check meaningful: a quote is a VERBATIM span the extractor read, and
#: msg_index names the turn it read it from (0-based, counting the messages above in order).
#: The sweep parses both into fact.quote / fact.msg_index; a line that omits the suffix is
#: still kept (the store does not drop evidence it can otherwise validate) and flagged no_quote.
QUOTE_RULE = (
    "- PROVENANCE. Every fact line MUST end with ` :: <verbatim quote> @ <msg_index>`: "
    "<verbatim quote> is ONE contiguous span copied character-for-character from a single "
    "line of the turn that states the fact (same characters, spacing and backslashes; no "
    "ellipsis, no paraphrase, never two lines or table cells joined), and <msg_index> is the "
    "0-based position of that message in the conversation above (the first message above is "
    "0). Example: `gateway --port--> 8099 :: the gateway listens on port 8099 @ 4`. "
    "If no single line states the fact verbatim, omit that fact rather than paraphrase or "
    "join text; never invent or reconstruct a quote."
)

#: br-gx5.134.10 (X1): one config fact per key, value included. The old shape emitted the
#: key name as its own object (17 META rows on the audited corpus) beside or instead of a
#: value fact, which the store cannot supersede and a reader cannot use.
CONFIG_SCHEMA_RULE = (
    "- CONFIG FACTS. A config setting is ONE fact per key: emit "
    "`config --key--> key=value` (or `subject --config--> key=value`) with the value copied "
    "verbatim, never a key-name-only twin and never a separate line whose object is just the "
    "key name."
)

#: br-gx5.134.10 / br-gx5.134.6 (J6.6): structured values are one object, not tokens to trim.
OBJECT_GRAMMAR_RULE = (
    "- OBJECT GRAMMAR. Copy a cron expression (`*/6 * * * *`), a range (`34-51d`), a "
    "key=value pair (`journal_mode=WAL`) and an IPv4/CIDR (`192.168.121.199/24`) WHOLE as "
    "the object; never trim a cron to a single token or split a key from its value."
)

#: br-gx5.134.24: the extractor does not know where a value ends, so it cuts prose at
#: arbitrary points. Record the delimiter per source format and copy the value up to it
#: (or refuse a value that reaches the delimiter and still continues into the next field).
VALUE_BOUNDARY_RULE = (
    "- VALUE BOUNDARIES. Copy a value only up to the delimiter of its source format and "
    "never cut it short before that delimiter: a bead dump title ends at end-of-line (take "
    "the whole title to EOL); a git log subject ends at the blank line or next commit "
    "header; a table row value ends at the column separator (`|`); a systemctl output "
    "value ends at end-of-line. Never join the next column, row or line into one object; "
    "if a value reaches its delimiter and the source still continues, stop at the "
    "delimiter or omit the fact."
)


def _rule_enabled(env_name: str) -> bool:
    return os.environ.get(env_name, "on").strip().lower() not in ("off", "0", "false", "no")

#: Measured: what a session reuses after a compaction is dominated by exact hard values — paths
#: (73% of them), ports, versions, env names, hosts. A fact per value makes them storable; the
#: prose a summariser would otherwise carry does not survive as a fact at all.
HARD_STATE_RULE = (
    "HARD STATE: whenever a turn names a file path, a port, an exact version, an env var or a "
    "hostname that the work depends on, emit ONE fact for it whose OBJECT is that value verbatim "
    "(`hermes --config--> ~/.hermes/config.yaml`, `gateway --port--> 8099`). Keep the value "
    "exactly as written, never shortened or paraphrased."
)


# The v1 prompt was calibrated on LongMemEval personal memories; for a system-state store four of
# its lines pull the wrong way and were removed (user decision 2026-11-25). The v1 text stays the
# source of truth: this is an explicit, switchable delta (`LEMMALOG_PROMPT_PRUNE=off` restores it
# byte-for-byte), so the A/B stays honest.
_PRUNE_EXACT = (
    "- Keep preferences, dislikes, counts and negatives (\"never\", \"not anymore\", \"I stopped\").",
    "- If the assistant gave a TABLE or a SCHEDULE, emit ONE FACT PER ROW with the row's own entity "
    "as subject: `Admon --sunday_shift--> 8 am - 4 pm (day shift)`. Never fold a table into a count.",
    "- relation is a short lowercase snake_case verb phrase, and the SAME relation word must be reused "
    "for the same kind of fact across all turns: owns, bought, car_issue, attended, attended_first, "
    "graduated_with, commute_time, personal_best, prefers, dislikes, plans_to, works_at, has_pet, paid, ...",
    "- If the turn says WHEN something happened, put that date inside the OBJECT: "
    "`Alex --attended--> Effective Time Management workshop on 2023-03-11`.",
)
_PRUNE_SUBS = (
    ('- Anyone or anything else keeps its own short name (Mom, Sony A7R IV, Miss Bee Providore, Admon).',
     '- Anyone or anything else keeps its own short name.'),
    # this clause shares a line with the OBJECT rule, so it is a substring, not a line
    (' If the turn says WHEN something happened, put that date inside the OBJECT: '
     '`Alex --attended--> Effective Time Management workshop on 2023-03-11`.', ''),
)


OPEN_RELATION_RULE = """- relation is a short lowercase snake_case verb phrase you choose: listens_on, runs_as, points_at,
  configured_with, declared_in, deployed_with, served_from, reports_to, depends_on, owned_by, exposes,
  requires, replaced_by, failed_with. Reuse the SAME relation word for the same kind of fact across all
  turns — one spelling per kind, never a synonym.
- status and current_value are single-valued slots: a one-word state or one concrete value only
  (running, failed, disabled, 0.4, /srv/backups). Never put a sentence there; give a prose fact its
  own relation instead (error, reason, decision, symptom)."""


def closed_vocab_enabled() -> bool:
    return os.environ.get("LEMMALOG_CLOSED_VOCAB", "").strip().lower() in ("1", "on", "yes", "true")


def prune_prompt(text: str) -> str:
    """Remove the personal-memory lines that fought the system-facts contract."""
    if os.environ.get("LEMMALOG_PROMPT_PRUNE", "on").strip().lower() in ("off", "0", "false", "no"):
        return text
    for line in _PRUNE_EXACT:
        text = text.replace(line + "\n", "")
    for old, new in _PRUNE_SUBS:
        text = text.replace(old, new)
    return text


def instruction_for(preamble: str, relations, date: str) -> str:
    """Render the v1 instruction as the final user turn.

    `{turns}` is filled with a pointer to the transcript instead of a second copy of it:
    the turns are already the prefix of this request verbatim (that is the whole point of
    br-gx5.14), and re-embedding them would double the input and destroy the cache hit.
    `{rels}` closes the vocabulary to relations the store can actually supersede.
    """
    rels = ", ".join(relations) if relations else ""
    # The closed vocabulary is NOT the default any more (user decision 2026-11-25). The eval
    # harness measured it at 48.2% vs 69.6% (commit 3918724) and the store-side refusals were
    # the shape gate, not undeclared names: an undeclared relation is written as a multi-valued
    # edge, which the engine accepts. Guidance + worked examples replace the closed list;
    # `LEMMALOG_CLOSED_VOCAB=on` restores the old line for an A/B.
    if closed_vocab_enabled() and rels:
        rels_line = (f"- relation MUST be one of these exactly (a closed vocabulary of "
                     f"{len(relations)}): {rels}.")
    else:
        rels_line = OPEN_RELATION_RULE
    text = prune_prompt(preamble).replace("{rels}", rels_line).replace(
        "{date}", date).replace("{turns}", "(the conversation above, verbatim)")
    # br-gx5.120: measured on 20 compaction boundaries, 73% of the hard state a session REUSES is
    # a file path. Appended FIRST of the optional rules, so every later rule still reads as an
    # append: each rule's own test asserts "with MY rule off, the text is a PREFIX of the text
    # with it on", and placing this between two other rules broke that for the subject rule
    # (the suite caught it). `LEMMALOG_HARD_STATE_RULE=off` restores v1 byte-for-byte.
    if os.environ.get("LEMMALOG_HARD_STATE_RULE", "on").strip().lower() not in ("off", "0", "false", "no"):
        text = text + "\n" + HARD_STATE_RULE
    # br-gx5.134.10 (X1): extractor provenance and the config/grammar schemas. Each is an
    # append with its own switch so a control arm restores the previous prompt byte-for-byte.
    # Kept before the subject/meta rules so turning those two off still leaves a strict
    # prefix (the append-only invariant their test pins).
    if _rule_enabled("LEMMALOG_QUOTE_RULE"):
        text = text + "\n" + QUOTE_RULE
    if _rule_enabled("LEMMALOG_CONFIG_RULE"):
        text = text + "\n" + CONFIG_SCHEMA_RULE
    if _rule_enabled("LEMMALOG_OBJECT_RULE"):
        text = text + "\n" + OBJECT_GRAMMAR_RULE
    if _rule_enabled("LEMMALOG_VALUE_BOUNDARY_RULE"):
        text = text + "\n" + VALUE_BOUNDARY_RULE
    # A/B knob (br-gx5.52 mode B): append EXTRA subject rules without touching the pinned
    # v1 text, so a run with the knob set and a run without it differ in exactly this line
    # and the comparison stays honest. Empty/unset -> byte-identical v1.
    knob = os.environ.get("LEMMALOG_SUBJECT_RULE", "").strip().lower()
    if knob not in ("off", "0", "no"):
        text = text + "\n\n" + (knob if knob else SUBJECT_SPECIFICITY_RULE)
    if os.environ.get("LEMMALOG_META_RULE", "on").strip().lower() not in ("off", "0", "false", "no"):
        text = text + "\n" + PROCESS_META_RULE
    return text


# --------------------------------------------------------------- provider-visible messages
def message_fingerprint(msg) -> str | None:
    """Byte-identical twin of agent/usage_anchor.py:message_fingerprint."""
    import hashlib

    if not isinstance(msg, dict):
        return None
    payload = {k: msg.get(k) for k in ("role", "content", "api_content", "tool_call_id", "tool_calls")
               if msg.get(k) is not None}
    raw = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def prefix_fingerprint(messages) -> str | None:
    """Twin of agent/usage_anchor.py:_priced_prefix_fingerprint over the whole list."""
    import hashlib

    if not messages:
        return None
    fps = []
    for msg in messages:
        fp = message_fingerprint(msg)
        if not fp:
            return None
        fps.append((msg.get("role") if isinstance(msg, dict) else None, fp))
    raw = json.dumps(fps, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


# ------------------------------------------------------------------------------ read state
def read_session(db: Path, session_id: str) -> dict | None:
    """Session row + its active messages. Read-only: the live DB is 2.5 GB and in use."""
    if not Path(db).exists():
        raise SweepError(f"no state.db at {db}")
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        row = con.execute(
            "select id, source, model, model_config, system_prompt, started_at, ended_at,"
            " end_reason, message_count, billing_provider, billing_base_url"
            " from sessions where id = ?", (session_id,)).fetchone()
        if row is None:
            return None
        msgs = con.execute(
            "select id, role, content, api_content, tool_call_id, tool_calls, timestamp"
            " from messages where session_id = ? and active = 1 order by id", (session_id,)).fetchall()
    finally:
        con.close()
    session = dict(row)
    session["model_config"] = _json_or_empty(session.get("model_config"))
    session["messages"] = [dict(m) for m in msgs]
    return session


def _json_or_empty(raw):
    if not raw:
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {}
    except (TypeError, ValueError):
        return {}


def _message_dense(msg: dict) -> bool:
    """Does this row carry tool/JSON/path text rather than prose? (br-gx5.39)

    Role is the first signal: a `tool` result, or any assistant row that made a tool call.
    Beyond that, the character mix decides — JSON/path punctuation above 8% of the sample,
    or a majority of very long unbroken tokens (base64, digests, absolute paths), tokenizes
    near 2.5 chars/token. The threshold is high on purpose: a prose turn that mentions one
    path stays prose, and only a genuinely tool-shaped body is charged the denser divisor.
    """
    if msg.get("role") in ("tool", "function") or msg.get("tool_calls"):
        return True
    content = msg.get("content")
    if not isinstance(content, str) or len(content) < 80:
        return False
    sample = content[:4000]
    structural = sum(1 for c in sample if c in DENSE_CHARS)
    if structural / len(sample) > 0.08:
        return True
    words = sample.split()
    if words and sum(1 for w in words if len(w) > 24) / len(words) > 0.5:
        return True
    return False


def _chars_per_token(msg: dict) -> float:
    return TOOL_CHARS_PER_TOKEN if _message_dense(msg) else PROSE_CHARS_PER_TOKEN


def _msg_tokens(msg: dict) -> int:
    """Serialized chars / a class-aware divisor: prose ~4, tool/JSON ~2.5 (br-gx5.39)."""
    return int(len(json.dumps(msg, default=str)) / _chars_per_token(msg))


def _text_tokens(text: str) -> int:
    """Token estimate for one plain string (the instruction), under the same class model."""
    return int(len(text or "") / _chars_per_token({"role": "user", "content": text or ""}))


def _window_start(msgs: list[dict], counts: list[int],
                  window_tokens: int) -> tuple[int, str]:
    """First index of the newest window that fits, aligned to a turn boundary.

    Walk backwards while the suffix fits, then align to a `user` message. A window that
    opens on an assistant turn or a tool result sends half an exchange, and the extractor
    then reasons about a call it cannot see (br-gx5.22). When the fitting suffix holds no
    user message at all (a long run of tool results after the last turn), reach BACK to the
    enclosing turn: the window may then exceed its budget by at most that one turn, which
    is the honest price of sending a coherent window — the hard ceiling still bounds it.

    The preferred alignment is the FIRST `user` row at/after the fitting suffix. That rule
    alone collapsed a real 32-row session to a single message (br-gx5.31): the only user
    rows were at index 0 and index 31, so the alignment jumped over 22 messages that fit
    and sent 180 tokens. Alignment must never shrink the window to a sliver: when the
    aligned window keeps less than ALIGN_MIN_WINDOW_FRACTION of the budget (or fewer than
    ALIGN_MIN_MESSAGES messages and less than half of it), open on the LAST user row before
    the suffix instead. Returns (index, alignment) so the manifest can name the path.
    """
    n = len(msgs)
    acc, start = 0, n
    for i in range(n - 1, -1, -1):
        if acc and acc + counts[i] > window_tokens:
            break
        acc += counts[i]
        start = i
    first_after = None
    for j in range(start, n):
        if msgs[j].get("role") == "user":
            first_after = j
            break
    last_before = None
    for j in range(start - 1, -1, -1):
        if msgs[j].get("role") == "user":
            last_before = j
            break
    if first_after is None:
        if last_before is not None:
            return last_before, "reached_back"
        return start, "no_user_turn"
    aligned = sum(counts[first_after:])
    floor_tokens = max(1, int(window_tokens * ALIGN_MIN_WINDOW_FRACTION))
    collapsed = aligned < floor_tokens or (
        n - first_after < ALIGN_MIN_MESSAGES and aligned < window_tokens * 0.5)
    if collapsed and last_before is not None:
        return last_before, "reached_back"
    return first_after, "first_user_after_start"


def _cut_text(text: str, keep_chars: int) -> tuple[str, int, int]:
    """Head+tail slice of `text` within `keep_chars`, with an explicit truncation marker.

    Returns (replacement, kept_chars, dropped_chars) where the two counts are characters of
    the ORIGINAL text that survived / were dropped (the marker is request overhead, not
    content). The marker carries the dropped count, so a reader of the sent request can see
    what is missing without the transcript.
    """
    if len(text) <= keep_chars:
        return text, len(text), 0
    keep_chars = max(0, int(keep_chars))
    marker = TRUNCATE_MARKER.format(n=len(text))
    if keep_chars <= len(marker) + 2:
        # Too small to carry both a marker and content: keep the head, no marker.
        return text[:keep_chars], keep_chars, len(text) - keep_chars
    room = keep_chars - len(marker)
    head = int(room * TRUNCATE_HEAD_RATIO)
    tail = room - head
    kept = head + tail
    marker = TRUNCATE_MARKER.format(n=len(text) - kept)
    body = text[:head] + marker + (text[len(text) - tail:] if tail else "")
    return body, kept, len(text) - kept


def _truncate_to_ceiling(window: list[dict], counts: list[int], max_input_tokens: int,
                         floor_chars: int = TRUNCATE_FLOOR_CHARS):
    """Cut the largest messages head+tail until the window fits the hard ceiling.

    br-gx5.31: a single 47k-token tool result made a whole session unsweepable, and the
    session with the most tool output — the one worth mining — was the one lost. Only the
    offending message is cut, and only as far as the ceiling requires (the floor is a lower
    bound, not a target), so a session that fits is byte-identical.

    Returns (window, counts, reports). `window` is the caller's list untouched when nothing
    changed; otherwise a shallow copy with truncated `content`. Each report names one
    message: position in the sent window, role, original/kept/dropped chars and the token
    estimate before and after — the audit trail the manifest records.
    """
    used = sum(counts)
    if used <= max_input_tokens:
        return window, counts, []
    out = [dict(m) for m in window]
    sizes = list(counts)
    order = sorted(range(len(out)), key=lambda i: (-sizes[i], i))
    reports: dict[int, dict] = {}
    cursor, guard = 0, 0
    while used > max_input_tokens and cursor < len(order) and guard < 512:
        guard += 1
        i = order[cursor]
        msg = out[i]
        text = msg.get("content")
        if not isinstance(text, str) or len(text) <= floor_chars:
            cursor += 1
            continue
        # `_msg_tokens` is serialized chars / a class-aware divisor. Remove that many chars
        # plus slack for the marker and quoting; `used` is re-measured below, so an
        # underestimate only costs another pass instead of an oversized request.
        need = int((used - max_input_tokens) * _chars_per_token(msg)) + 96
        keep = max(floor_chars, len(text) - need)
        if keep >= len(text):
            keep = len(text) - 1
        body, kept, dropped = _cut_text(text, keep)
        before = sizes[i]
        if len(body) >= len(text):
            cursor += 1
            continue
        msg["content"] = body
        sizes[i] = _msg_tokens(msg)
        used = sum(sizes)
        rec = reports.get(i)
        if rec is None:
            rec = reports[i] = {"index": i, "role": msg.get("role"),
                                "original_chars": len(text), "est_tokens_before": before}
        rec.update({"kept_chars": kept, "dropped_chars": dropped,
                    "chars_in_request": len(body), "est_tokens_after": sizes[i]})
        if sizes[i] >= before or kept <= floor_chars:
            cursor += 1  # at the floor (or no progress): try the next largest message
    return out, sizes, [reports[i] for i in sorted(reports)]


def session_messages(session: dict, max_input_tokens: int = MAX_INPUT_TOKENS,
                     window_tokens: int = DEFAULT_WINDOW_TOKENS):
    """Rebuild the provider-visible message list from the transcript rows.

    Verified against the agent's own priced-prefix fingerprint: the rows ARE the list
    (a session with an anchor reproduces `model_config._usage_anchor.base_prefix_fp`
    exactly from `role/content/api_content/tool_call_id/tool_calls`). A stored
    `system_prompt` is prepended only when the rows carry no system message, which is the
    shape Hermes sends; those sessions have no anchor to compare against.

    A session longer than `window_tokens` is NOT refused (br-gx5.22 measured 173446 and
    80412 tokens refused whole, facts=0): the most recent turn-aligned window is used and
    the meta says which one, so the manifest and state.json can name it. `max_input_tokens`
    is a hard ceiling for pathological input only, and is far above the window. A window
    over the ceiling because ONE message is oversized is cut head+tail to fit (br-gx5.31,
    `truncated_messages`/`truncated` in the meta); only input that not even the 500-char
    floor can carry is refused, and that message names the floor.

    Internal bookkeeping rows (`session_meta`, and anything else outside `CHAT_ROLES`) are
    dropped before the request and counted in `dropped_roles`: they are not chat, the
    router answers a request that carries one with HTTP 400 and the whole session is lost
    (br-gx5.29). `row_indices` keeps the mapping from each sent message back to its
    transcript row, so timestamps and provenance survive the gap. A transcript of nothing
    but internal rows is reported as `empty` instead of paying for an empty prompt.
    """
    msgs = []
    row_indices: list[int | None] = []  # the transcript row behind each message
    dropped_roles: dict[str, int] = {}
    dropped_compaction = 0
    for i, row in enumerate(session.get("messages") or []):
        role = row.get("role") or ""
        if role not in CHAT_ROLES:
            # br-gx5.29: internal rows live in the same table as chat turns. They are not
            # chat, the router refuses the request outright, and the session then yields
            # nothing — so drop them and count them by role (never silently).
            dropped_roles[role] = dropped_roles.get(role, 0) + 1
            continue
        if COMPACTION_MARKER in str(row.get("content") or "") or \
                COMPACTION_MARKER in str(row.get("api_content") or ""):
            # br-gx5.105: a compaction block is a SUMMARY of turns that are gone, not a turn.
            # Extracting from it writes second-hand facts (the block once served 'lemmalog-block.py
            # --value_of--> mean recall 0 019' — a fact about the eval, read off a summary), and
            # matching the substring matters: none of the stored blocks START with the marker.
            dropped_compaction += 1
            continue
        content = row.get("api_content") if row.get("api_content") else row.get("content")
        msg = {"role": role, "content": content if content is not None else ""}
        if row.get("tool_call_id"):
            msg["tool_call_id"] = row["tool_call_id"]
        if row.get("tool_calls"):
            try:
                msg["tool_calls"] = json.loads(row["tool_calls"])
            except (TypeError, ValueError):
                msg["tool_calls"] = row["tool_calls"]
        msgs.append(msg)
        row_indices.append(i)
    has_system = any(m.get("role") == "system" for m in msgs)
    # A prompt with no turn behind it has nothing to extract; a prepended system message
    # must not make an internal-only transcript look extractable (br-gx5.29).
    has_turns = any(m.get("role") in ("user", "assistant", "tool") for m in msgs)
    system_prompt = (session.get("system_prompt") or "").strip()
    prepended = False
    if system_prompt and not has_system:
        msgs.insert(0, {"role": "system", "content": system_prompt})
        row_indices.insert(0, None)
        has_system = prepended = True

    if window_tokens <= 0:
        window_tokens = DEFAULT_WINDOW_TOKENS
    # A ceiling below the window is a caller's cap, not a reason to refuse every session:
    # clamp to it and record what was actually sent (reconcile's --max-input-tokens is a
    # ceiling). Only input that cannot fit the ceiling at all is refused.
    window_tokens = min(int(window_tokens), int(max_input_tokens))
    counts = [_msg_tokens(m) for m in msgs]
    total = sum(counts)

    if total <= window_tokens:
        start, alignment = 0, "whole_session"
    else:
        start, alignment = _window_start(msgs, counts, window_tokens)
    idx = list(range(start, len(msgs)))
    if start > 0 and msgs and msgs[0].get("role") == "system":
        idx = [0] + idx  # the system prompt is not context we can drop
    window = [msgs[i] for i in idx]
    window_rows = [row_indices[i] for i in idx]
    window_counts = [counts[i] for i in idx]
    used = sum(window_counts)
    truncations: list[dict] = []
    if used > max_input_tokens:
        # br-gx5.31: one oversized turn (a big tool result, a pasted file) used to make the
        # whole session unsweepable. Cut that message head+tail instead of refusing: the
        # rest of the transcript is still worth mining. Only input that not even the floor
        # can carry is refused.
        window, window_counts, truncations = _truncate_to_ceiling(
            window, window_counts, max_input_tokens)
        used = sum(window_counts)
    if used > max_input_tokens:
        # Every message is already at the floor and the window still does not fit. Refusing
        # the session loses the newest turns with it (br-gx5.51: one 87k-token turn made a
        # whole 1,043-message session un-ingestable). Drop the oldest non-system messages
        # until it fits: the newest turn is what carries the current state, the oldest
        # context is what a window is allowed to forget.
        while used > max_input_tokens and len(window) > 1:
            drop_at = 1 if window and window[0].get("role") == "system" else 0
            if drop_at >= len(window) - 1:
                break
            used -= window_counts.pop(drop_at)
            window_rows.pop(drop_at)
            window.pop(drop_at)
            truncations.append({"dropped_oldest_row": True})
    if used > max_input_tokens:
        raise SweepError(
            f"session too large: the newest turn is ~{used} tokens > {max_input_tokens}"
            f" (hard ceiling) even after dropping every older message and truncating the"
            f" newest to the {TRUNCATE_FLOOR_CHARS}-char floor")
    answer = session.get("model_config", {}).get("_usage_anchor") or {}
    meta = {
        "has_system": has_system, "system_prepended": prepended, "anchor": answer,
        "est_tokens": used, "total_tokens": total,
        # How much of the session this pass actually SAW (br-gx5.81): the window is the newest
        # suffix, so a 1.5M-token session is swept at 4% and the other 96% is never extracted.
        # Recording the fraction makes that a visible property of every record instead of an
        # inference someone has to make from two token counts.
        "coverage_pct": round(100.0 * used / total, 1) if total else 100.0,
        "window_start": start, "windowed": start > 0,
        # br-gx5.31: which turn alignment produced the window (first_user_after_start |
        # reached_back | whole_session | no_user_turn), and what was cut to fit the
        # ceiling. Both travel to the manifest, so a request that is not the transcript
        # says exactly how it differs.
        "alignment": alignment,
        "truncated_messages": len(truncations),
        "truncated": truncations,
        # exactly which reconstructed messages were sent, so the caller can line the
        # message list up with the transcript rows without re-deriving the arithmetic
        "window_indices": idx,
        # br-gx5.29: the transcript row behind each message in `window` (None = the
        # system prompt that was prepended, which has no row). `window_indices` no longer
        # equals the row arithmetic once internal rows are dropped.
        "row_indices": window_rows,
        # internal rows dropped before the request, counted by role (observable, never silent)
        "dropped_roles": dropped_roles,
        # br-gx5.105: compaction blocks dropped — they summarise turns that are already gone,
        # so a fact read from one is second-hand and cannot be traced to a turn.
        "dropped_compaction": dropped_compaction,
        # a transcript of nothing but internal rows has no chat to extract from
        "empty": not has_turns,
    }
    return window, meta


def priced_prefix_match(messages, meta) -> tuple[bool | None, str | None]:
    """Compare our prefix to the fingerprint the agent stamped on its last request.

    A tail window (br-gx5.22) is not the session's prefix at all, and a truncated message
    (br-gx5.31) is not the text the agent sent: the answer is "unknown" — never a claimed
    hit, and never a claimed mismatch the anchor cannot prove.
    """
    if meta.get("windowed") or meta.get("truncated_messages"):
        return None, None
    anchor = meta.get("anchor") or {}
    base_count = anchor.get("base_count")
    want = anchor.get("base_prefix_fp")
    if not base_count or not want:
        return None, None
    try:
        base_count = int(base_count)
    except (TypeError, ValueError):
        return None, None
    if base_count <= 0 or len(messages) < base_count:
        return None, None
    got = prefix_fingerprint(messages[:base_count])
    if got == want:
        # A match is proof the two lists agree, prepended system message or not.
        return True, got
    if meta.get("has_system"):
        # Our reconstruction may legitimately differ (the anchor indexes a list we cannot
        # see); report "unknown" rather than claiming a mismatch we have not proven.
        return None, got
    return False, got


# ------------------------------------------------------------------------ relation rules
def relation_verdict(relation: str, declared) -> tuple[bool, str]:
    """Can this relation supersede? Mirrors the engine's order: MULTI first, then functional."""
    rel = (relation or "").strip()
    if not rel:
        return False, "relation_empty"
    if not re.fullmatch(r"[a-z0-9_]+", rel):
        return False, "relation_syntax"
    for prefix in MULTI_PREFIXES:
        if rel.startswith(prefix):
            return False, f"relation_matches_MULTI:{prefix}"
    for prefix in FUNCTIONAL_PREFIXES:
        if rel.startswith(prefix):
            return True, "functional"
    if rel in FUNCTIONAL_RELATIONS:
        return True, "functional_measurement"
    if rel in set(declared or ()):
        return True, "declared_exclusive"
    return False, "relation_not_functional_and_not_exclusive"


def allowed_relations(declared) -> tuple[str, ...]:
    """The sweep's vocabulary: functional names it trusts + whatever the store declares."""
    cands = list(SWEEP_RELATIONS) + sorted(set(declared or ()))
    out = []
    for rel in cands:
        if rel in out:
            continue
        if relation_verdict(rel, declared)[0]:
            out.append(rel)
    return tuple(out)


def declared_relations(store: Path, env: dict | None = None) -> set[str]:
    """`exclusive("x")` declarations actually installed in this store."""
    env = {**paths(), **(env or {})}
    proc = _cli(env, ["batches"])
    if proc.returncode != 0:
        return set()
    return {m.group(1) for m in re.finditer(r'exclusive\(\s*"([^"]+)"\s*\)', proc.stdout)}



# -------------------------------------------------------------------------------- write gates
# br-gx5.5 follow-up. The full-corpus audit (414 facts, 30 real sessions) measured 69% wrong
# facts in three MECHANICAL classes: the value is absent from the transcript (176), the value
# is real but its relation is wrong (20), and values a status/version/current_value slot
# cannot hold (clock times, commit subjects, aggregates). Two gates below reject exactly
# those at write time, before the store sees them. No model, no prompt change; `apply_gates`
# returns (kept, rejects) so a manifest records WHY each line was dropped.
GATES_ENV = "LEMMALOG_GATES"

# Mirrors lemmalog-eval/recompact/measure/audit.py OBJECT_SHAPES (the audit's check 3). Kept as
# a copy on purpose: the sweep must not import the eval harness at runtime. The two adjudications
# that matter are pinned by tests here — a clock time is prose, a path is not.
_OBJECT_SHAPES = (
    ("sha", r"[0-9a-f]{7,64}"),
    ("version", r"v?\d+\.\d+(?:\.\d+)*"),
    ("path", r"(?:~|\.{1,2})?/(?:[\w.@+-]+/)*[\w.@+-]+"),
    ("url", r"https?://\S+"),
    ("date", r"\d{4}-\d{2}-\d{2}"),
    ("duration", r"\d+(?:ms|s|m|h|d)\b"),
    ("port", r"\d{2,5}"),
    ("count", r"\d{3,}"),
    ("status", r"(?:ok|green|red|failed|passing|degraded|up|down|open|closed|ready|blocked)"),
    ("budget", r"\$?\d+(?:\.\d+)?(?:USD|usd)?"),
)
_SHAPE_RE = tuple((name, re.compile(rf"^(?:{pat})$")) for name, pat in _OBJECT_SHAPES)

# A status is a word, not a sentence and never a timestamp. "never ran" is a status; "13:44:07"
# is a restart time the extractor filed under the wrong relation (measured, 51 such rows).
#: br-gx5.134.27 item 2: a status VALUE is a state, not a probe reading. These words are
#: liveness measurements ("is it up right now?"), so they are refused; declarative states
#: (deleted, fixed, configured, unset, local, not_found) persist until something changes them
#: and are kept. The closed 28-word list used to do the opposite on both counts.
LIVENESS_WORDS = frozenset({
    "ok", "up", "down", "running", "healthy", "degraded", "passing", "green", "red", "ready",
    "live", "listening", "responding", "reachable", "unreachable", "alive", "dead",
})

#: br-gx5.134.27 item 2: a sentence in the status slot is an event, not a state.
STATUS_SENTENCE_WORDS = frozenset({
    "kill", "kills", "killed", "sigkill", "sigterm", "restart", "restarts", "restarted",
    "start", "starts", "started", "stop", "stops", "stoppedby", "crash", "crashed",
})

STATUS_WORDS = frozenset({
    "running", "stopped", "ok", "failed", "live", "kept", "up", "down", "active", "inactive",
    "enabled", "disabled", "installed", "absent", "healthy", "degraded", "present", "removed",
    "ready", "blocked", "open", "closed", "passing", "green", "red", "never", "ran", "restarted",
})

#: br-gx5.134.27 item 2, audited 2026-11-29 (br-gx5.143.24): the accepted half of the status
#: rule is a CLOSED set of declarative states. The open "any other <=3-word state" version
#: measured 237 keeps of 281 live status facts - 130 more than the old rule, and the sample was
#: paths, identifiers and check results ("/srv/token-manager", "all checks passed", "committed and
#: pushed", "provider/model"), not states. The closed set keeps 124/281, all declarative.
STATUS_STATE_WORDS = frozenset(
    (STATUS_WORDS - LIVENESS_WORDS - STATUS_SENTENCE_WORDS)
    | {
        "deleted", "fixed", "configured", "unset", "local", "not_found", "deferred",
        "in_progress", "merged", "pending", "done", "complete", "available", "missing",
        "unknown", "deprecated", "superseded", "archived", "paused", "migrated", "revoked",
        "staged",
    }
)


SHAPED = frozenset(name for name, _ in _OBJECT_SHAPES)


def _collapse(text: str) -> str:
    """Whitespace-collapsed, lowercased text: a value broken across a newline is one value."""
    return " ".join((text or "").split()).lower()


def object_shape(obj: str) -> str:
    t = (obj or "").strip()
    if not t:
        return "empty"
    for name, rx in _SHAPE_RE:
        if rx.match(t):
            return name
    if len(t.split()) > 1 or len(t) > 60 or any(c in t for c in "\n\r"):
        return "prose"
    return "unshaped"


def _dedupe_key(fact: dict) -> tuple:
    """(subject, relation, object) with the whitespace normalized, nothing else.

    Case is NOT folded and punctuation is NOT stripped: the store treats those as different
    entities, and a dedupe broader than the store's identity would silently drop a fact it
    would have kept as its own row (br-gx5.134.25/.32).
    """
    return tuple(re.sub(r"\s+", " ", str(fact.get(k) or "")).strip()
                 for k in ("subject", "relation", "object"))


def dedupe_kept(kept: list[dict]) -> tuple[list[dict], list[dict]]:
    """One row per (session, subject, relation, object); duplicates are their own bucket.

    Runs at INGEST, after _filter_facts and before timestamp attribution. The measurement-side
    judge_v2.dedupe_facts keys on (session, line) and cannot see two different source lines
    asserting one fact; this runs on the triple itself. Returns (kept, duplicates).
    """
    seen: set = set()
    out, dups = [], []
    for fact in kept:
        key = _dedupe_key(fact)
        if key in seen:
            dups.append(fact)
            continue
        seen.add(key)
        out.append(fact)
    return out, dups


def _object_norm():
    """The sibling normalizer, loaded by path so a test import cannot miss it."""
    global _OBJ_NORM
    if _OBJ_NORM is None:
        import importlib.util
        path = Path(__file__).with_name("object_norm.py")
        spec = importlib.util.spec_from_file_location("_object_norm", path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load the shared object normalizer from {path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _OBJ_NORM = mod
    return _OBJ_NORM


def _source_formats():
    """The sibling source-format boundary module (br-gx5.134.24), loaded by path."""
    global _SOURCE_FORMATS
    if _SOURCE_FORMATS is None:
        import importlib.util
        path = Path(__file__).with_name("source_formats.py")
        spec = importlib.util.spec_from_file_location("_source_formats", path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load the source-format boundary module from {path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _SOURCE_FORMATS = mod
    return _SOURCE_FORMATS


def object_in_transcript(obj: str, messages: list[dict]) -> bool:
    """Is this object present in the session text, under the SHARED normalization?

    br-gx5.134.27: literal comparison refused faithful paraphrases - `~/x` against
    `/home/agentuser/x`, `f.py:892` against `f.py`, a punctuation-stripped value, a
    repo-relative path inside a composed one. object_norm.line_has_object is the same
    predicate the gold gate and the judge use, so the three cannot disagree again.
    """
    if not obj or not messages:
        return False
    norm = _object_norm()
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str) and norm.line_has_object(obj, content):
            return True
    return False


def object_grammar(obj: str) -> str:
    """Structured values preserved whole (J6.6), read from the shared object_norm module."""
    return _object_norm().object_grammar(obj)


#: J6.6's preserve-whole grammars. Paths/IPs are not in the set: the status/version shape
#: gates already judge those slots and a path is not automatically a status value.
PRESERVED_GRAMMARS = frozenset(("cron", "range", "key_value", "cidr"))


def parse_loss_reason(relation: str, obj: str) -> str:
    """A cron cut to a bare integer is a parse loss, not a storable object (J6.6)."""
    return _object_norm().parse_loss_reason(relation, obj)


def relation_shape_problem(relation: str, obj: str) -> str:
    """Why this object cannot live in that slot, or "" when it can."""
    # br-gx5.134.6/10: a structured grammar (cron, range, key=value, CIDR) is already
    # preserved by the extractor; the shape gate must not refuse it as "prose".
    if object_grammar(obj) in PRESERVED_GRAMMARS:
        return ""
    shape = object_shape(obj)
    if relation == "version":
        # A version slot holds a semver, a commit, or a date. Never a model description.
        return "" if shape in ("sha", "version", "date") else "shape"
    if relation == "status":
        words = [w.strip(".,;:") for w in (obj or "").split()]
        low = {w.lower() for w in words}
        if low & LIVENESS_WORDS or low & STATUS_SENTENCE_WORDS:
            return "shape"          # a probe reading or a sentence, not a state
        if re.fullmatch(r"\d{1,2}[:.]\d{2}(?::\d{2})?", (obj or "").strip()):
            return "shape"          # a clock reading
        if any(re.fullmatch(r"0?\d{3,4}", w) for w in low):
            return "shape"          # a file mode / device line
        if len(words) > 3:
            return "shape"          # a sentence, not a state
        # Audited 2026-11-29 (br-gx5.143.24): accepting ANY other <=3-word value admitted paths,
        # identifiers and check results on real data (130 of 281 live status facts, sample in the
        # bead). A status must NAME a state, so the accepted half stays a closed set.
        return "" if low & STATUS_STATE_WORDS else "shape"
    if relation == "current_value":
        # A current value is one concrete token (path, url, port, date, number, budget) OR a
        # one-token state/bool/enum such as the config defaults `true`/`false`/`assert`/`off`/
        # `post` (br-gx5.134.27: the shape gate dropped the literal answer to a config-table
        # session, 6/6 sampled rows). An aggregate phrase is a summary of output, not a value
        # the store can supersede, so only `prose`/`empty` are refused here.
        return "" if shape in SHAPED or shape == "unshaped" else "shape"
    return ""


def gates_enabled() -> bool:
    return os.environ.get(GATES_ENV, "on").strip().lower() not in ("off", "0", "no")


#: br-gx5.134.18 (store contract, per the store-interface review): the three judge axes did
#: not exist at write time. Every fact that enters the store now carries them, computed
#: MECHANICALLY from the fact and the transcript (never a model's self-report):
#:   support   stated | absent     the gate's object normalizer finds the object in the transcript
#:   binding   ok | generic        the fact's subject occurs in evidence that also carries the object
#:   durability durable | transient  the relation/slot is not a passing observation
#: The values travel in-band on every kept fact row (manifest `facts[]`, hook `kept_facts`,
#: proposal rows) AND out-of-band in a JSONL ledger beside the store (axes_ledger_path), because
#: the Rust store's 6-field edge row cannot carry them without a schema migration.
AXES_LEDGER_ENV = "LEMMALOG_AXES_LEDGER"
AXES_LEDGER_NAME = "verdicts.jsonl"
SUPPORT_VALUES = ("stated", "absent")
BINDING_VALUES = ("ok", "generic")
DURABILITY_VALUES = ("durable", "transient")


def _axes_binding_ok(subject: str, gate_obj: str, quote: str, messages: list[dict]) -> bool:
    """Mechanical binding: is the subject named in evidence that carries the object?

    A subject token must occur in the extractor's quote alongside the object, or in a
    transcript message that also carries the object. This is the same prose-co-occurrence
    limit as the judge's binding axis, so the axis is RECORDED at write time and only
    becomes a hard reject once ownership verifiers land (sibling beads)."""
    subj = (subject or "").strip().lower()
    if not subj:
        return False
    if quote:
        q = quote.lower()
        if subj in q and (not gate_obj or object_in_transcript(gate_obj, [{"content": quote}])):
            return True
    if not gate_obj:
        return False
    for msg in messages or []:
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, str):
            continue
        if subj in content.lower() and object_in_transcript(gate_obj, [{"content": content}]):
            return True
    return False


def fact_axes(fact: dict, messages: list[dict]) -> dict:
    """Mechanical support/binding/durability for one candidate (br-gx5.134.18)."""
    gate_obj = fact.get("_gate_object") or fact.get("object") or ""
    support = "stated" if object_in_transcript(gate_obj, messages) else "absent"
    binding = "ok" if _axes_binding_ok(str(fact.get("subject") or ""), str(gate_obj or ""),
                                        str(fact.get("quote") or ""), messages) else "generic"
    relation = str(fact.get("relation") or "").strip()
    obj = str(fact.get("object") or "").strip()
    subject = str(fact.get("subject") or "")
    transient = (relation in TRANSIENT_RELATIONS
                 or bool(staleness_reason({"subject": subject, "relation": relation,
                                           "object": obj}))
                 or is_volatile_counter(obj))
    durability = "transient" if transient else "durable"
    return {"support": support, "binding": binding, "durability": durability}


def axes_histogram(facts: list[dict]) -> dict:
    """Counts per axis value for kept/submitted facts (manifest `axes`)."""
    out: dict[str, dict[str, int]] = {a: {} for a in ("support", "binding", "durability")}
    for fact in facts or []:
        for axis in out:
            val = str(fact.get(axis) or "")
            if val:
                out[axis][val] = out[axis].get(val, 0) + 1
    return out


def axes_ledger_path(env: dict | None = None) -> Path:
    """Out-of-band contract ledger: beside the store unless LEMMALOG_AXES_LEDGER overrides."""
    override = os.environ.get(AXES_LEDGER_ENV) or (env or {}).get("axes_ledger")
    if override:
        return Path(override).expanduser()
    store = Path((env or {}).get("store") or paths()["store"]).expanduser()
    return store.parent / AXES_LEDGER_NAME


def record_axes(env: dict | None, session_id: str, channel: str, rows: list[dict],
                *, result: str = "admitted") -> int:
    """Append one JSONL verdict row per admitted fact; returns the number of rows written.

    Join key to the store's open edge: (subject, relation, object, ts == valid_from). The
    session/channel fields say which write channel admitted it; `key` is a stable digest of
    the same tuple for diffing. O_APPEND keeps concurrent sweep/hook writers line-safe."""
    path = axes_ledger_path(env)
    records: list[str] = []
    for fact in rows or []:
        subject = str(fact.get("subject") or "")
        relation = str(fact.get("relation") or "")
        obj = str(fact.get("object") or "")
        ts = fact.get("ts")
        try:
            ts_i = int(ts) if ts is not None else None
        except (TypeError, ValueError):
            ts_i = None
        key = hashlib.sha256(
            f"{subject}\0{relation}\0{obj}\0{ts_i if ts_i is not None else ''}".encode("utf-8")
        ).hexdigest()[:16]
        rec = {
            "v": 1, "at": int(time.time()), "key": key, "event": "verdict",
            "session": session_id, "channel": channel, "result": result,
            "ts": ts_i, "subject": subject, "relation": relation, "object": obj,
            "support": fact.get("support"), "binding": fact.get("binding"),
            "durability": fact.get("durability"),
        }
        records.append(json.dumps(rec, sort_keys=True))
    if not records:
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, ("\n".join(records) + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    return len(records)


def read_axes_ledger(env: dict | None) -> list[dict]:
    """All readable verdict rows; a malformed/absent ledger tells the caller nothing."""
    path = axes_ledger_path(env)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out: list[dict] = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get("event") == "verdict":
            out.append(row)
    return out


def gate_fact(fact: dict, messages: list[dict], axes: dict | None = None) -> str:
    """Reason string when this fact must not be written, "" when it may.

    br-gx5.134.18: the write contract lives here, the single insertion point both the
    end-session sweep and the mid-session hook call. It is fail-closed: an absent object
    (support != stated) or a passing observation (durability != durable) is refused."""
    if not gates_enabled():
        return ""
    # br-gx5.134.31: the gate must see the PRE-REWRITE text when the filter sanitised or
    # re-homed the object; requiring the stripped/cut note to appear verbatim refused
    # the very text the re-homer just produced. Keep the original for presence only.
    if axes is None:
        axes = fact_axes(fact, messages)
    if axes.get("support") != "stated":
        return "gate:object_not_in_transcript"
    relation = fact.get("relation") or ""
    lost = parse_loss_reason(relation, fact.get("object") or "")
    if lost:
        return f"gate:{lost}"
    if relation_shape_problem(relation, fact.get("object") or ""):
        return f"gate:shape:{relation}"
    if axes.get("durability") != "durable":
        return f"gate:durability:{axes.get('durability') or 'unknown'}"
    if axes.get("support") not in SUPPORT_VALUES or axes.get("durability") not in DURABILITY_VALUES:
        return "gate:axes:unknown"
    return ""


def _strip_gate_meta(fact: dict) -> dict:
    """Never leak the private pre-rewrite gate field into kept facts or manifests."""
    if "_gate_object" not in fact:
        return fact
    out = dict(fact)
    out.pop("_gate_object", None)
    return out


def apply_gates(facts: list[dict], messages: list[dict]) -> tuple[list[dict], dict, list[dict]]:
    """Filter facts through both gates AND attach the mechanical write-time axes.

    Returns (kept, {reason: count}, rejected rows). The rows carry their reason so the manifest
    can show which line was refused and why. Off switch: `LEMMALOG_GATES=off` restores the
    ungated filter path, but the axes are still computed and recorded (fail-closed verdict
    schema; the gate itself is the switchable part)."""
    kept: list[dict] = []
    rejects: dict[str, int] = {}
    rows: list[dict] = []
    gating = gates_enabled()
    for fact in facts:
        axes = fact_axes(fact, messages)
        enriched = dict(fact, **axes)
        if gating:
            reason = gate_fact(enriched, messages, axes=axes)
            if reason:
                rejects[reason] = rejects.get(reason, 0) + 1
                rows.append(dict(_strip_gate_meta(enriched), reason=reason))
                continue
        kept.append(_strip_gate_meta(enriched))
    return kept, rejects, rows


# -------------------------------------------------------------------------------- the CLI
def _cli(env: dict, args: list[str], payload: str | None = None) -> subprocess.CompletedProcess:
    cli = str(env["cli"])
    if not Path(cli).exists():
        raise SweepError(f"no lemmalog-cli at {cli}")
    runenv = dict(os.environ, LEMMALOG_MCP_PATH=str(env["store"]))
    return subprocess.run([cli, *args], env=runenv, capture_output=True, text=True,
                          input=payload if payload is not None else None,
                          stdin=subprocess.DEVNULL if payload is None else None, timeout=120)


_EDGE_RE = re.compile(r"^edge\((.*), (.*), (.*), (-?\d+), (-?\d+), (-?\d+)\)$")


def open_edges(store: Path, env: dict) -> dict[tuple[str, str], list[tuple[str, int]]]:
    """{(subject, relation): [(object, valid_from), ...]} over OPEN edges only.

    Open = valid_to == i64::MAX. This is the floor an out-of-order fact is refused against.
    """
    proc = _cli(env, ["dump", "--pred", "edge"])
    if proc.returncode != 0:
        raise SweepError(f"dump failed: {proc.stderr.strip()[:200]}")
    out: dict[tuple[str, str], list[tuple[str, int]]] = {}
    for line in proc.stdout.splitlines():
        m = _EDGE_RE.match(line.strip())
        if not m:
            continue
        subj, rel, obj, vf, vt, _at = m.groups()
        if int(vt) != I64MAX:
            continue
        out.setdefault((subj, rel), []).append((obj, int(vf)))
    return out


# ---------------------------------------------------------- br-gx5.134.18 retraction pass
# The review measured 4049 open edges with 1878 non-serving (written before the contract
# existed, so they carry no axes). A retraction pass must be able to join a store edge to a
# verdict: the ledger rows key on (subject, relation, object, ts == valid_from), and an edge
# with no ledger row falls back to the mechanical non-serving predicate below. Nothing here
# mutates the store unless the caller passes dry_run=False.
def contract_retraction_reason(subject: str, relation: str, obj: str) -> str:
    """Mechanical non-serving predicate for an open edge ("" when it may serve)."""
    rel = str(relation or "").strip()
    if rel in TRANSIENT_RELATIONS:
        return "transient_relation"
    stale = staleness_reason({"subject": str(subject or ""), "relation": rel,
                              "object": str(obj or "")})
    if stale:
        return stale
    if is_volatile_counter(str(obj or "")):
        return "volatile_counter"
    return ""


def retraction_plan(env: dict | None = None) -> dict:
    """Read-only plan of open edges the store contract says are non-serving.

    Returns {store, open_edges, candidates:[...], candidate_count, by_reason}. An edge is a
    candidate when the mechanical predicate fires OR its most recent ledger verdict (same
    subject/relation/object and ts == valid_from) recorded support=absent or durability=transient.
    A binding=generic verdict is reported as `axes:binding:generic` only as a soft note field
    (`binding`) and is NOT a retraction reason on its own."""
    env = {**paths(), **(env or {})}
    store = Path(env["store"])
    open_map = open_edges(store, env)
    ledger = {}
    for row in read_axes_ledger(env):
        ts = row.get("ts")
        try:
            ts_i = int(ts) if ts is not None else None
        except (TypeError, ValueError):
            ts_i = None
        ledger[(row.get("subject"), row.get("relation"), row.get("object"), ts_i)] = row
    total_open = sum(len(vals) for vals in open_map.values())
    candidates: list[dict] = []
    by_reason: dict[str, int] = {}
    for (subject, relation), values in sorted(open_map.items()):
        for obj, valid_from in sorted(values, key=lambda pair: pair[1]):
            reason = contract_retraction_reason(subject, relation, obj)
            verdict = ledger.get((subject, relation, obj, int(valid_from))) or \
                ledger.get((subject, relation, obj, None))
            if not reason and verdict:
                if verdict.get("support") not in (None, "stated"):
                    reason = f"axes:support:{verdict.get('support')}"
                elif verdict.get("durability") not in (None, "durable"):
                    reason = f"axes:durability:{verdict.get('durability')}"
            if not reason:
                continue
            by_reason[reason] = by_reason.get(reason, 0) + 1
            row = {"subject": subject, "relation": relation, "object": obj,
                   "valid_from": int(valid_from), "reason": reason}
            if verdict:
                for axis in ("support", "binding", "durability"):
                    if verdict.get(axis) is not None:
                        row[axis] = verdict.get(axis)
            candidates.append(row)
    return {
        "store": str(store), "open_edges": total_open,
        "candidate_count": len(candidates),
        "by_reason": dict(sorted(by_reason.items())),
        "candidates": candidates,
        "axes_ledger": str(axes_ledger_path(env)),
        "axes_ledger_rows": len(ledger),
    }


def apply_retraction(env: dict | None = None, *, plan: dict | None = None,
                     dry_run: bool = True) -> dict:
    """Retract `plan` candidates through `lemmalog-cli retract`, after a pre-retract copy.

    Default dry_run=True returns the plan only. Applying copies the store to
    `<store>.pre-retract-<epoch>` first (retract cannot reopen a closed predecessor)."""
    env = {**paths(), **(env or {})}
    plan = retraction_plan(env) if plan is None else plan
    candidates = list(plan.get("candidates") or [])
    result = {"dry_run": bool(dry_run), "store": str(env["store"]),
              "candidate_count": len(candidates), "retracted": 0, "missing": 0,
              "snapshot": "", "reasons": plan.get("by_reason") or {}}
    if dry_run or not candidates:
        return result
    store = Path(env["store"])
    if store.exists():
        snapshot = store.with_name(f"{store.name}.pre-retract-{int(time.time())}")
        _copy_0600(store, snapshot)
        result["snapshot"] = str(snapshot)
    payload = "\n".join(f"{c['subject']} --{c['relation']}--> {c['object']}"
                        for c in candidates)
    proc = _cli(env, ["retract", "--facts", payload])
    if proc.returncode != 0:
        result["error"] = (proc.stderr or "").strip()[:200]
        return result
    m = re.search(r"retracted\s+(\d+)\s+fact", proc.stdout or "")
    result["retracted"] = int(m.group(1)) if m else 0
    result["missing"] = (proc.stdout or "").count("not found:")
    return result


def tree_drift(repo_scripts: Path, deployed_scripts: Path,
               names: tuple[str, ...] = ("lemmalog-factgen-engine.py",)) -> dict:
    """Compare two script trees by sha256; returns per-file rows and `match` bool.

    The store-interface review found two sweep trees one generation apart. Any deploy or
    contract claim must first show this check green for the files it relies on."""
    rows = []
    match = True
    for name in names:
        a = Path(repo_scripts) / name
        b = Path(deployed_scripts) / name
        row = {"name": name, "repo": str(a), "deployed": str(b)}
        for key, path in (("repo_sha", a), ("deployed_sha", b)):
            try:
                row[key] = hashlib.sha256(path.read_bytes()).hexdigest()[:16]
                row[key + "_size"] = path.stat().st_size
            except OSError:
                row[key] = ""
                row[key + "_size"] = 0
        row["match"] = bool(row["repo_sha"] and row["repo_sha"] == row["deployed_sha"])
        match = match and row["match"]
        rows.append(row)
    return {"match": match, "files": rows}


# ------------------------------------------------------------------------ parse and filter
#: ONE policy file for secret shapes (br-gx5.93). The sweep carried a private copy that caught 2
#: of 15 credential classes and refused every full sha; facts-lib is imported instead (the same
#: importlib idiom the block uses), so there is exactly one Python definition of the rule.
_FACTS_LIB = None
_OBJ_NORM = None
_SOURCE_FORMATS = None


def _facts_lib():
    global _FACTS_LIB
    if _FACTS_LIB is None:
        import importlib.util
        path = Path(__file__).with_name("lemmalog-facts-lib.py")
        spec = importlib.util.spec_from_file_location("_lemmalog_facts_lib", path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load the shared secret policy from {path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _FACTS_LIB = mod
    return _FACTS_LIB
_LINE_RE = re.compile(r"^(?P<subj>.+?)\s*--\s*(?P<rel>[^\-\[\]]+)(?:\[(?P<conf>[0-9.]+)\])?\s*-->\s*(?P<obj>.+)$")

#: br-gx5.134.10 (X1): `SUBJECT --rel--> OBJECT :: <verbatim quote> @ <msg_index>`.
#: Greedy body + suffix anchored at the END so a quote containing `::` or `@` still parses;
#: the trailing integer is what makes the split unambiguous. No suffix = no_quote, line kept.
_QUOTE_SUFFIX_RE = re.compile(
    r"^(?P<body>.*)\s+::\s+(?P<quote>.+?)\s+@\s+(?P<msg_index>-?\d+)\s*$")


def _split_quote_suffix(line: str) -> tuple[str, str, "int | None"]:
    """Return (fact body, verbatim quote, msg_index); suffix absent -> (line, '', None)."""
    m = _QUOTE_SUFFIX_RE.match(line or "")
    if not m:
        return line, "", None
    try:
        msg_index = int(m.group("msg_index"))
    except (TypeError, ValueError):
        msg_index = None
    return m.group("body").strip(), (m.group("quote") or "").strip(), msg_index


def parse_facts(text: str) -> list[dict]:
    """`S --rel[0.9]--> O [:: quote @ msg_index]` lines out of the model reply."""
    facts = []
    for raw in (text or "").splitlines():
        line = raw.strip().strip("`")
        if not line or line.startswith("#"):
            continue
        body, quote, msg_index = _split_quote_suffix(line)
        # Two facts on one line merge silently (the object absorbs the second): drop as
        # malformed rather than store one fact whose value contains a fake `-->`.
        if body.count("-->") > 1:
            facts.append({"line": line, "malformed": True})
            continue
        m = _LINE_RE.match(body)
        if not m:
            facts.append({"line": line, "malformed": True})
            continue
        subj, rel, obj = m.group("subj").strip(), m.group("rel").strip(), m.group("obj").strip()
        for needle in ('"', "'"):
            if len(subj) > 1 and subj.startswith(needle) and subj.endswith(needle):
                subj = subj[1:-1].strip()
            if len(obj) > 1 and obj.startswith(needle) and obj.endswith(needle):
                obj = obj[1:-1].strip()
        fact = {"line": line, "body": body, "subject": subj, "relation": rel, "object": obj,
                "confidence": _fact_confidence(m.group("conf")),
                "quote": quote, "msg_index": msg_index}
        if not quote:
            # Kept (the value is still a fact) but flagged and counted: the extractor did
            # not supply the provenance J1's fail-closed support check needs.
            fact["no_quote"] = True
        facts.append(fact)
    return facts


_SPACED_ALLOWED = set("_-' /.:#")
# br-gx5.37: everything the store's spaced-name validator refuses is removed and re-spaced.
# The class is the validator's own complement — '/', '.', ':' and '#' survive here because a
# path or a version may legitimately carry them, and the result is re-validated anyway.
_SANITIZE_RE = re.compile(r"[^A-Za-z0-9_\-'/.:# ]+")


#: A spinner, a clock readout or a keystroke is the UI talking, not state (br-gx5.128).
#: The block printed `pc2-desktop-node2-windows --status--> 00:5x` and `session --value_of--> /new`
#: to every session, because nothing upstream refused them. A colon is the clock marker: a
#: decimal (0.0, 0.4) is a value, not a clock readout (br-gx5.134.27).
_CLOCK_FRAGMENT = re.compile(r"^\d{1,2}:\d{1,2}(?::\d{2})?x?(?:\s*[ap]m)?$", re.I)
_UI_TOKENS = {
    "/new", "/clear", "/compact", "/help", "/quit", "/exit", "esc", "escape", "enter", "tab",
    "ctrl+c", "ctrl-c", "shift+tab", "q", "quit", "y/n", "none", "...", "…",
}
#: Relations that assert a VALUE for a subject: a bare clock under one of these is a screenshot
#: of the screen, not a fact. Under `starts`/`ends`/`at` a clock IS the fact and stays.
_META_RELATIONS = {"status", "current_value", "value_of"}


def ui_fragment_problem(fact: dict) -> str:
    """Return a drop reason when the candidate is UI chrome rather than state."""
    obj = str(fact.get("object") or "").strip().lower()
    rel = str(fact.get("relation") or "").strip().lower()
    if obj in _UI_TOKENS:
        return "ui_fragment"
    if rel in _META_RELATIONS and _CLOCK_FRAGMENT.match(obj):
        return "ui_fragment"
    return ""


#: br-gx5.134.10 (X1): the config schema says one fact per key WITH its value
#: (`config --key--> key=value`). A key-name-only line is the META twin the schema forbids.
META_KEY_RELATIONS = frozenset(("config_key", "key", "config_key_name"))


def meta_key_problem(fact: dict, facts: list[dict]) -> str:
    """`meta_key` when a value twin exists, `meta_key_bare` for a key name alone."""
    rel = str(fact.get("relation") or "").strip()
    obj = str(fact.get("object") or "").strip()
    if rel not in META_KEY_RELATIONS:
        return ""
    if "=" in obj or not re.fullmatch(r"[A-Za-z_][\w.-]*", obj):
        return ""
    subject = str(fact.get("subject") or "").strip()
    for other in facts or ():
        if other is fact or other.get("malformed"):
            continue
        if str(other.get("subject") or "").strip() != subject:
            continue
        oobj = str(other.get("object") or "")
        if oobj.startswith(obj + "=") or str(other.get("relation") or "").strip() == obj:
            return "meta_key"
    return "meta_key_bare"


def sanitize_entity(text: str) -> str:
    """Remove characters a spaced name cannot carry, then collapse the gaps.

    Measured 2026-11-21: `invalid_entity:punctuation_in_spaced_name` was 294 of 1007 parsed
    candidates (29%), and 293 of those survive this rewrite (`publickey,password on vps1`,
    `completed normally (exit code 0)`, `resume command hermes chat --resume <id> -q`). The
    store drops a comma with no report, so the choice is a sanitised fact or no fact.
    """
    # Unicode alphanumerics survive: the ASCII-only class turned `café` into `caf` and `ação`
    # into `ao`, silently mangling Portuguese text before the store ever saw it (measured
    # 2026-11-22). The store accepts these characters as name characters.
    text = text or ""
    if " " in text and any(ch in text for ch in "/.:#"):
        # entity_problem refuses punctuation_in_spaced_name, so keeping these in a PHRASE
        # meant the sanitised name was rejected anyway (9 of 53 candidates, measured). A
        # single token keeps them: /usr/bin/x is a name, "docs/x.md file" is a phrase.
        # A decimal point is not punctuation: `mean recall 0.019` was stored as `0 019`, and the
        # block then printed the mangled value to every session (br-gx5.121). A dot with a digit
        # on BOTH sides stays; every other dot is punctuation like the rest of the class.
        text = re.sub(r"(?<!\d)\.(?!\d)|[/:#]+", " ", text)
    kept = "".join(
        c if (c.isalnum() or c in _SPACED_ALLOWED
              or (c == "." and 0 < i < len(text) - 1
                  and text[i - 1].isdigit() and text[i + 1].isdigit()))
        else " " for i, c in enumerate(text))
    return re.sub(r"\s+", " ", kept).strip()


_TOKEN_TAIL = re.compile(r"([^\s]+)\s*$")


def salvage_trailing_token(text: str) -> str | None:
    """A spaced name that ends in a path/identifier carries its value in that last token.

    `hermes-agent repo at ~/.hermes/hermes-agent` -> `~/.hermes/hermes-agent`. The store
    refuses punctuation plus spaces on purpose — it is the leaked-prose signature
    (src/agent.rs:100-134) — so the choice is that token or no fact at all. Only the tail is
    considered: a value buried mid-sentence is ambiguous, and guessing there would invent.
    """
    t = (text or "").strip()
    if " " not in t:
        return None
    m = _TOKEN_TAIL.search(t)
    if not m:
        return None
    tok = m.group(1).strip("()[],;\"'")
    if not tok or " " in tok or not any(c in tok for c in "/.:#"):
        return None
    return None if entity_problem(tok) is not None else tok


def note_from_prose(text: str) -> str:
    """The longest prefix of a prose object the store accepts as an entity name.

    br-gx5.40: the store refuses >8 words / >60 chars on every relation (`note` included),
    so re-homing a 9-12-word object means storing the leading words that fit. `sanitize_entity`
    removes what a spaced name cannot carry; a retained path-like word (`src/agent.rs:118`)
    is split on the single-token-only characters, because '/', '.', ':' and '#' are refused
    in a SPACED name. Returns "" when nothing storable is left — the caller then drops the
    fact exactly as before. The pre-rewrite text is the manifest evidence, never lost.
    """
    clean = sanitize_entity(text)
    words: list[str] = []
    for word in clean.split():
        words.extend(part for part in re.split(r"[/.:#]+", word) if part)
    out: list[str] = []
    for word in words:
        if len(out) >= NOTE_MAX_WORDS:
            break
        candidate = " ".join(out + [word])
        if len(candidate) > NOTE_MAX_CHARS:
            break
        out.append(word)
    note = " ".join(out)
    return note if note and entity_problem(note) is None else ""


#: Ephemeral counters, not memory: "1 unread", "12 messages", "3 pending". Measured
#: 2026-11-22: 8 of the block's 15 rows were `N unread` counters for mail identities, and
#: they outrank real facts on recency. A value that changes every poll cannot be a fact.
VOLATILE_COUNTER_RE = re.compile(r"^\s*\d+\s*(unread|read|messages?|items?|pending|queued|entries)\s*$", re.I)


#: Categories a name may not carry: control, format (zero-width, bidi), surrogates, private use,
#: unassigned, and the space separators. Everything else — accented letters, ±, °, →, ≤ — is
#: visible text and is a legitimate name character (13 real facts were lost to an ASCII-only rule).
_INVISIBLE_CATS = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zs", "Zl", "Zp"})
#: Sentence punctuation and brackets — the reliable prose signal inside a spaced name. A degree
#: sign or an arrow is a unit or an operator, so it stays allowed (13 measured losses).
# `?` and `!` are sentence punctuation: an engine test caught `products? maybe not because
# generic` passing the first version of this rule.
_SENTENCE_PUNCT = set(",;?!()[]{}\"")


def allowed_in_spaced_name(c: str) -> bool:
    return c == " " or (is_visible_char(c) and c not in _SENTENCE_PUNCT)


def is_visible_char(c: str) -> bool:
    return unicodedata.category(c) not in _INVISIBLE_CATS


#: Vocabulary the model uses to DESCRIBE the extraction, which must never become a value.
#: Measured 2026-11-22: `clew --status--> component subject` and the same for
#: llm-fallback-proxy, from a transcript where those components were cited as exemplary
#: subjects. The facts were well-formed and meaningless — no shape check could catch them.
CLASSIFIER_VALUES = frozenset({"component subject", "generic subject", "subject", "example"})


#: br-gx5.98/br-gx5.104: a MEASUREMENT as an object is a table cell, not state — the store held
#: `lemmalog --current_value--> 0.00`, which records nothing and cannot be superseded
#: meaningfully. A plain integer is deliberately NOT matched: `svc --current_value--> 8080` is a
#: port and `105` can be an identifier, and `test_br_gx532` plus `test_a_count_is_not_a_state`
#: both pin that distinction. What marks a cell is a decimal fraction or a unit with no noun.
#: br-gx5.134.28: the predicate and the quantity policy now live in the shared
#: object_norm module, so the sweep and the judge-side gates cannot disagree.


def is_bare_quantity(text: str) -> bool:
    """True for a measurement with no noun: `0.00`, `-1.5`, `100%`, `3 ms`, `1,234`."""
    return _object_norm().is_bare_quantity(text)


def is_numeric_slot(relation: str, subject: str = "") -> bool:
    """True when the relation or subject names a numeric slot/config default."""
    return _object_norm().is_numeric_slot(relation, subject)


#: Relations that assert a capability/command, never a table cell (br-gx5.134.27).
#: `lemmalog_curate --supports--> pause` and `--command--> python -m lemmalog_curate status`
#: were dropped 0/4 sampled because the token also lived in a `|`-table in the transcript.
CAPABILITY_RELATIONS = frozenset({"supports", "command"})


def table_cell_objects(messages) -> set[str]:
    """Values that occur ONLY inside `|`-delimited lines of the transcript (br-gx5.104).

    The instruction tells the model to emit one fact per table ROW, so tool-output tables become
    protocol lines that carry no `|` themselves and provenance is gone by the time the reply text
    exists. The transcript is the only honest source: a value seen only in table rows is a cell.
    A value that also appears in prose is the assistant's own answer, and stays eligible.
    """
    in_pipe: dict[str, int] = {}
    in_plain: dict[str, int] = {}
    for m in messages or []:
        content = str((m or {}).get("content") or "")
        for line in content.splitlines():
            if "|" in line:
                for part in line.split("|"):
                    part = part.strip()
                    if part and len(part) <= 60:
                        in_pipe[part] = in_pipe.get(part, 0) + 1
            else:
                for tok in re.findall(r"[\w.,:%+/-]+", line):
                    in_plain[tok] = in_plain.get(tok, 0) + 1
    return {cell for cell in in_pipe if cell not in in_plain}


def is_bare_integer(text: str) -> bool:
    """A number with no unit and no noun (`8080`, `131072`) — shared policy, object_norm."""
    return _object_norm().is_bare_integer(text)


def is_volatile_counter(text: str) -> bool:
    return bool(VOLATILE_COUNTER_RE.match(text or ""))


def entity_problem(text: str) -> str | None:
    """Mirror of the store's validator (src/agent.rs:100-134) so a doomed line never ships.

    A spaced name may only use letters, digits, '_', '-', "'", ' ', '/', '.', ':', '#' — a
    comma or parentheses is dropped by the store with no report, which would have made the
    manifest claim a fact the store never held (found live: `modifies no game file, memory
    or code`).
    """
    t = (text or "").strip()
    if not t:
        return "empty"
    if len(t) > 60 or len(t.split()) > 8:
        return "prose"
    # Unicode letters ARE name characters now (src/agent.rs): refusing all non-ASCII made `café`
    # unstorable while `café com leite` passed, so the accent depended on a space. The mirror
    # follows the store instead of being stricter than it.
    if " " not in t and not all(is_visible_char(c) for c in t):
        return "invisible_character"
    if " " in t:
        if not all(allowed_in_spaced_name(c) for c in t):
            return "punctuation_in_spaced_name"
        if any(c in t for c in "/.:#"):
            return "punctuation_in_spaced_name"
    return None


def load_word_list(path: Path) -> set[str]:
    try:
        return {ln.strip().lower() for ln in Path(path).read_text().splitlines()
                if ln.strip() and not ln.strip().startswith("#")}
    except OSError:
        return set()


# Who may be a subject (br-gx5.24): the owner is allowed, third parties are not. `user` is
# NOT denied any more — it is the token v1 is told to write (PROMPT_SUBJECT) and the store,
# not this list, then canonicalises it to STORE_SUBJECT. Denying it here only hid the
# reason a fact was lost behind "subject_not_allowed". `alex` stays: v1's stand-in for the
# human, so a fact still carrying it is the prompt leaking through unrewritten. `the user`
# stays: the role phrase the store's validator refuses, which makes a model that ignores
# the token visible in the histogram instead of stored. Pronouns and role words are the
# model failing to resolve a name; mom/mum/dad/someone name people who never agreed to be
# in a store that feeds a model prompt. The owner's own name is not here either: it is
# canonicalised (OWNER_ALIASES) because a deny hit would drop the fact.
BUILTIN_DENY = frozenset({
    "alex", "i", "me", "my", "mine", "we", "our", "us", "you", "your", "he", "she", "it",
    "they", "them", "the user", "the assistant", "assistant", "the speaker",
    "speaker", "someone", "person", "mom", "mum", "dad",
})


def subject_allowed(subject: str, allow: set[str], deny: set[str]) -> bool:
    """System-shaped subjects only: hosts, services, repos, paths, config keys, acronyms.

    A person-shaped name is caught by the deny list (built-in + subjects.deny), not by
    capitalisation — `EDVR` and `Sonarr` are systems, `Alex Smith` is not, and only one of
    those two facts is about a system. The store is a prompt surface, so every fact
    reaches a model provider: drop and count, never mask.

    The owner is the one person-shaped subject this store keeps (br-gx5.24), and every
    spelling of him is canonicalised first so no caller can bypass the rule by passing
    `Nog` straight here.
    """
    s = canonical_subject(subject)
    if not s or len(s) > 60 or len(s.split()) > 8:
        return False
    low = s.lower()
    if low in BUILTIN_DENY or low in deny:
        return False
    if allow:
        return low in allow
    if " " in s:
        # a spaced name must be all lowercase to be a system phrase ("hermes agent",
        # "s8 key relay"); "Alex Smith" and "Miss Bee" are people-shaped
        return low == s and bool(re.fullmatch(r"[a-z0-9][a-z0-9 ._:/-]*", s))
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@%+\\-]*", s))


def _drop_row(fact: dict, reason: str) -> dict:
    """One auditable drop: the raw line AND the parsed triple, so a manifest explains it."""
    row = {"line": fact.get("line", ""), "reason": reason}
    for key in ("subject", "relation", "object"):
        if fact.get(key) is not None:
            row[key] = fact[key]
    return row


# ------------------------------------------------- br-gx5.180 attribution/staleness gates
# The 2026-12-21 100-fact current-store audit (seed 20261221) found 8/100 wrong: 4 false
# (misattributed commit, invented step index, stale default wording, template placeholder)
# and 4 stale (counts/sizes/external list metadata true when asserted, contradicted now).
# These two gates are the write-time answer: drop facts whose attribution is provably wrong
# or whose value is a passing observation before they enter the store.

_STALE_EXTERNAL_RELATIONS = frozenset({
    "forks", "stars", "watchers", "subscribers", "followers", "open_issues", "open_pulls",
    "issues", "pulls", "downloads",
})
_STALE_OBSERVATION_RE = re.compile(
    r"(^|_)(count|total|tracked|index|indexed|size|bytes|chars|lines|rows|length|seq)($|_)"
    r"|^(over|under)_[a-z0-9]+$", re.I)
_STALE_NUMERIC_EXEMPT_RE = re.compile(
    r"(limit|max|min|default|threshold|budget|timeout|interval|ttl|retention|cap|"
    r"page_size|block_size)", re.I)
_STALE_QUANTITY_RE = re.compile(
    r"^[-+]?\d+(?:[\d\s.,]*\d)?\s*(?:%|ms|us|s|m|h|d|b|kb|mb|gb|tb|bytes?|chars?|"
    r"lines?|rows?|days?|weeks?|months?|years?|hours?|minutes?|seconds?)?$", re.I)
_STALE_UNIT_PREFIX_RE = re.compile(
    r"^[-+]?\d+(?:\.\d+)?\s*(?:ms|us|s|m|h|d|days?|weeks?|months?|years?|hours?|"
    r"minutes?|seconds?)\b", re.I)
_PLACEHOLDER_WHY_RE = re.compile(r"\bok\s+why\s*$", re.I)
_ATTRIBUTION_COMMIT_RE = re.compile(r"(commit|head)", re.I)
_ATTRIBUTION_STEP_RE = re.compile(r"^step_(\d+)$", re.I)
_ATTRIBUTION_STEP_LINE_RE = re.compile(r"(?m)^\s{0,3}(\d{1,2})[.)]\s+")
_LOCAL_REPO_CACHE: dict | None = None
_COMMIT_CHECK_CACHE: dict[tuple[str, str], bool] = {}
_SKILL_DOC_CACHE: dict[str, object] = {}


def _repo_roots() -> list[Path]:
    override = os.environ.get("LEMMALOG_REPO_ROOT")
    if override:
        return [Path(override).expanduser()]
    return [HOME / "Projects", HOME / ".hermes"]


def _local_repos() -> dict[str, list[Path]]:
    global _LOCAL_REPO_CACHE
    if _LOCAL_REPO_CACHE is not None:
        return _LOCAL_REPO_CACHE
    repos: dict[str, list[Path]] = {}
    for root in _repo_roots():
        try:
            if not root.is_dir():
                continue
            entries = [root, *sorted(root.iterdir())]
        except OSError:
            continue
        for path in entries:
            try:
                if (path / ".git").exists():
                    repos.setdefault(path.name.lower(), []).append(path)
            except OSError:
                continue
    _LOCAL_REPO_CACHE = repos
    return repos


def _git_has_commit(path: Path, sha: str) -> bool:
    key = (str(path), sha)
    if key in _COMMIT_CHECK_CACHE:
        return _COMMIT_CHECK_CACHE[key]
    try:
        proc = subprocess.run(["git", "-C", str(path), "cat-file", "-e", f"{sha}^{{commit}}"],
                              capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.SubprocessError):
        _COMMIT_CHECK_CACHE[key] = False
        return False
    _COMMIT_CHECK_CACHE[key] = proc.returncode == 0
    return _COMMIT_CHECK_CACHE[key]


def _commit_elsewhere(subject: str, sha: str) -> bool:
    """True only when subject resolves to a local repo and sha lives in another repo."""
    s = (subject or "").strip().lower()
    repos = _local_repos()
    if not s or "/" in s or " " in s:
        return False
    mine: list[Path] = []
    exact = [paths for name, paths in repos.items()
             if name == s or name.split(".")[0] == s]
    if not exact:
        return False  # subject is not a local repo (a host/person/service name)
    for name, paths in repos.items():
        if name == s or name.startswith(s + "-") or name.split(".")[0] == s:
            mine.extend(paths)
    if not mine:
        return False
    if any(_git_has_commit(path, sha) for path in mine):
        return False
    mine_set = set(mine)
    for _name, paths in repos.items():
        for path in paths:
            if path in mine_set:
                continue
            if _git_has_commit(path, sha):
                return True
    return False


def _skill_doc(subject: str) -> Path | None:
    name = (subject or "").strip()
    if name in _SKILL_DOC_CACHE:
        return _SKILL_DOC_CACHE[name]  # type: ignore[return-value]
    found: Path | None = None
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,60}", name):
        override = os.environ.get("LEMMALOG_SKILL_ROOT")
        roots = ([Path(override).expanduser()] if override
                 else [HOME / ".hermes" / "skills", HOME / "Projects" / "lemmalog" / "skills"])
        for root in roots:
            try:
                direct = root / name / "SKILL.md"
                if direct.is_file():
                    found = direct
                    break
                if root.is_dir():
                    match = next(iter(root.glob(f"**/{name}/SKILL.md")), None)
                    if match is not None and match.is_file():
                        found = match
                        break
            except OSError:
                continue
    _SKILL_DOC_CACHE[name] = found
    return found


def attribution_reason(fact: dict) -> str:
    """br-gx5.180: provable misattribution — commit in another repo, nonexistent step."""
    rel = str(fact.get("relation") or "").strip()
    obj = str(fact.get("object") or "").strip()
    subj = str(fact.get("subject") or "").strip()
    step = _ATTRIBUTION_STEP_RE.match(rel)
    if step:
        doc = _skill_doc(subj)
        if doc is not None:
            try:
                text = doc.read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            nums = [int(m.group(1)) for m in _ATTRIBUTION_STEP_LINE_RE.finditer(text)]
            if nums and int(step.group(1)) > max(nums):
                return "attribution_step_out_of_range"
    if _ATTRIBUTION_COMMIT_RE.search(rel):
        first = obj.split()[0].strip("`'\"") if obj.split() else ""
        if re.fullmatch(r"[0-9a-fA-F]{7,40}", first) and _commit_elsewhere(subj, first.lower()):
            return "attribution_commit_elsewhere"
    return ""


def staleness_reason(fact: dict) -> str:
    """br-gx5.180: passing observations (counts/sizes/external list state) are durability
    failures, not durable facts; a numeric slot with trailing prose is malformed."""
    rel = str(fact.get("relation") or "").strip()
    obj = str(fact.get("object") or "").strip()
    subj = str(fact.get("subject") or "")
    if rel.lower() in _STALE_EXTERNAL_RELATIONS:
        return "stale_external_state"
    if is_numeric_slot(rel, subj):
        if _STALE_UNIT_PREFIX_RE.match(obj) and not _STALE_QUANTITY_RE.match(obj):
            return "stale_slot_shape"
        return ""
    if _STALE_NUMERIC_EXEMPT_RE.search(rel) or _STALE_NUMERIC_EXEMPT_RE.search(subj):
        return ""
    if _STALE_OBSERVATION_RE.search(rel) and _STALE_QUANTITY_RE.match(obj):
        return "stale_observation"
    return ""


def placeholder_reason(fact: dict) -> str:
    """Reject a template escape-hatch placeholder (`<tool> ok why`) outside notes."""
    if str(fact.get("relation") or "").strip() in NOTE_CLASS_RELATIONS:
        return ""
    obj = str(fact.get("object") or "").strip()
    if len(obj.split()) >= 2 and _PLACEHOLDER_WHY_RE.search(obj):
        return "placeholder_object"
    return ""


def _filter_facts(parsed: list[dict], declared, allow: set[str], deny: set[str],
                  rehomed: dict[str, int] | None = None,
                  sanitized: dict | None = None,
                  prose_rehomed: dict | None = None,
                  table_cells: set[str] | None = None,
                  source_fields: list[tuple[str, str]] | None = None,
                  ) -> tuple[list[dict], list[dict]]:
    """Parse-then-filter (never filter the prompt): every rejected candidate carries a reason.

    Split out of run_sweep so the pipeline that decides what is kept has ONE implementation:
    a run that keeps zero facts must report the same reasons whether it arrived through the
    sweep or through a measurement harness (br-gx5.23).

    `rehomed` (optional) accumulates br-gx5.32 re-homes by the relation the model wrote:
    a narrative object under `status`/`current_value` becomes a `note` edge. The rewrite
    happens only AFTER the fact survived every filter, so a dropped candidate is never
    counted as re-homed and the model cannot smuggle `note` past relation_verdict.

    `sanitized` (optional) accumulates br-gx5.37 punctuation rescues: the count and the
    before/after of each field, so the manifest can show a fact was rewritten rather than
    lost. Only a fact that is KEPT is counted — a rescue that then dies at another filter
    is a drop, exactly as before.

    `prose_rehomed` (optional) accumulates br-gx5.40 prose re-homes: an object of 9-12
    words that failed only the prose rule becomes a `note` (the store's storable prefix),
    with the full pre-rewrite text kept as evidence. It is a separate counter from
    `rehomed`: a fact is counted in exactly one of the two.

    One pass: every row is validated and every survivor is returned in the model's own order.
    There is no intake cap — `sanitized`, `prose_rehomed` and `rehomed` are built from exactly
    the rows that land.
    """
    kept: list[dict] = []
    drops: list[dict] = []
    rehomed = {} if rehomed is None else rehomed
    sanitized = {} if sanitized is None else sanitized
    prose_rehomed = {} if prose_rehomed is None else prose_rehomed
    # Pass 1: parse+validate everything, cap nothing. Each survivor keeps its rescue evidence
    # so pass 2 can build the counters from the rows that actually land.
    survivors: list[dict] = []
    for fact in parsed:
        if fact.get("malformed"):
            drops.append(_drop_row(fact, "unparseable_line"))
            continue
        # The subject STORED is the canonical one (br-gx5.24): `user`, `User`, `agentuser`
        # and every nog-variant are one person, so the fact is kept under the token the
        # engine accepts rather than dying at the write boundary. A copy, never in place:
        # the parsed row is the evidence and keeps what the model actually wrote.
        fact = dict(fact, subject=canonical_subject(fact.get("subject") or ""))
        # Open vocabulary: an undeclared relation is a MULTI edge the engine stores happily
        # (each distinct object its own row), so only MALFORMED names are refused. The closed
        # list is still available behind LEMMALOG_CLOSED_VOCAB=on for an A/B.
        rel = str(fact["relation"] or "").strip()
        if not re.fullmatch(r"[a-z0-9_]+", rel):
            drops.append(_drop_row(fact, "relation_syntax"))
            continue
        if rel in TRANSIENT_RELATIONS:
            drops.append(_drop_row(fact, "transient_relation"))
            continue
        # br-gx5.134.10: a cron trimmed to a bare integer is a parse loss, not a fact.
        if parse_loss_reason(rel, fact.get("object") or ""):
            drops.append(_drop_row(fact, "parse_loss"))
            continue
        if closed_vocab_enabled():
            ok, reason = relation_verdict(fact["relation"], declared)
            if not ok:
                drops.append(_drop_row(fact, reason))
                continue
        ui = ui_fragment_problem(fact)
        if ui:
            drops.append(_drop_row(fact, ui))
            continue
        lib = _facts_lib()
        if (lib.is_secret_shaped(fact["subject"])
                or lib.is_secret_shaped_object(fact["object"], fact["relation"])):
            drops.append(_drop_row(fact, "secret_shaped"))
            continue
        # br-gx5.37: punctuation is a defect of the ENCODING, not of the fact. When the ONLY
        # problem with a field is punctuation in a spaced name, remove the characters and
        # re-validate; keep the sanitised form. Anything that is still empty, still invalid
        # (a glob keeps '/', ':' and '.', which a spaced name refuses) or prose is dropped
        # exactly as before, and every rescue is counted.
        rescues: list[tuple[str, str, str]] = []
        subject_before = fact["subject"]
        subj_problem = entity_problem(subject_before)
        if subj_problem == "punctuation_in_spaced_name":
            candidate = salvage_trailing_token(subject_before) or sanitize_entity(subject_before)
            if candidate and entity_problem(candidate) is None:
                fact = dict(fact, subject=candidate)
                rescues.append(("subject", subject_before, candidate))
                subj_problem = None
        if subj_problem:
            drops.append(_drop_row(fact, f"invalid_entity:{subj_problem}"))
            continue
        if not subject_allowed(fact["subject"], allow, deny):
            drops.append(_drop_row(fact, "subject_not_allowed"))
            continue
        attribution = attribution_reason(fact)
        if attribution:
            drops.append(_drop_row(fact, attribution))
            continue
        stale = staleness_reason(fact)
        if stale:
            drops.append(_drop_row(fact, stale))
            continue
        placeholder = placeholder_reason(fact)
        if placeholder:
            drops.append(_drop_row(fact, placeholder))
            continue
        if (fact["relation"] in COMPONENT_RELATIONS
                and fact["subject"].strip().lower() in GENERIC_SUBJECTS):
            drops.append(_drop_row(fact, "generic_subject_component_fact"))
            continue
        object_before = fact["object"]
        obj_problem = entity_problem(object_before)
        # br-gx5.134.6/10: a structured grammar object (cron, range, key=value, CIDR) is
        # preserved WHOLE. Running the punctuation sanitiser over `*/6 * * * *` collapsed it
        # to `6` (the 3 hand-verified WRONG rows); it must stay intact or be refused whole.
        grammar = object_grammar(object_before)
        prose_rehome: dict | None = None
        if obj_problem == "prose" and (
                REHOME_PROSE_MIN_WORDS <= len(object_before.split()) <= REHOME_PROSE_MAX_WORDS):
            # br-gx5.40: a 9-12-word object is a fact that ran long, not a paragraph. The
            # store refuses every entity over 8 words (src/agent.rs:100-134), so the note is
            # the longest storable prefix; the full text is the manifest's evidence. Sort
            # the sanitise first (br-gx5.37), because a comma is a defect of the encoding:
            # if it changes the text, the fact is counted in BOTH buckets, once each.
            candidate = sanitize_entity(object_before)
            if candidate and candidate != object_before.strip():
                rescues.append(("object", object_before, candidate))
            note = note_from_prose(candidate or object_before)
            if note:
                prose_rehome = {"line": fact.get("line", ""), "relation": fact["relation"],
                                "before": object_before, "after": note}
                # Always `note_cut`: a 9-12-word object cannot land whole, so what is stored is
                # a prefix by construction (br-gx5.44).
                fact = dict(fact, relation=NOTE_CUT_RELATION, object=note,
                            _gate_object=object_before)
                obj_problem = None
        elif obj_problem == "punctuation_in_spaced_name" and grammar not in PRESERVED_GRAMMARS:
            candidate = salvage_trailing_token(object_before) or sanitize_entity(object_before)
            if candidate and entity_problem(candidate) is None:
                fact = dict(fact, object=candidate, _gate_object=object_before)
                rescues.append(("object", object_before, candidate))
                obj_problem = None
        if obj_problem is None:
            meta_key = meta_key_problem(fact, parsed)
            if meta_key:
                drops.append(_drop_row(fact, meta_key))
                continue
        if (obj_problem is None and str(fact.get("relation")) == "status"
                and str(fact["object"]).strip().lower() in CLASSIFIER_VALUES):
            drops.append(_drop_row(fact, "process_meta"))
            continue
        if obj_problem is None and is_volatile_counter(fact["object"]):
            drops.append(_drop_row(fact, "volatile_counter"))
            continue
        if (obj_problem is None and table_cells
                and str(fact.get("object") or "").strip() in table_cells
                and str(fact.get("relation") or "").strip() not in CAPABILITY_RELATIONS):
            # Reason before bare_quantity: "cell of a tool table" says WHERE it came from, and
            # that is the diagnosis the next reader needs (br-gx5.104).
            drops.append(_drop_row(fact, "table_cell"))
            continue
        obj_text = str(fact.get("object") or "")
        # br-gx5.134.28: one shared bare-quantity policy decides for the sweep and
        # the judge-side gates. Numeric slots keep decimals/units (config defaults);
        # bare integers are values; only a decimal/unit with no noun is bare_quantity.
        if (obj_problem is None
                and _object_norm().bare_quantity_reason(
                    str(fact.get("relation") or ""), obj_text,
                    str(fact.get("subject") or "")) == "bare_quantity"):
            drops.append(_drop_row(fact, "bare_quantity"))
            continue
        if obj_problem:
            drops.append(_drop_row(fact, f"invalid_entity:{obj_problem}"))
            continue
        # br-gx5.32 before the cap: pass 2 ranks on the relation the fact will LAND under,
        # not the one the model wrote, so a narrative status must already read as `note`.
        rehomed_from = None
        if (BEAD_SUBJECT_RE.match(str(fact["subject"]).strip())
                and fact["relation"] in BEAD_STATUS_RELATIONS):
            drops.append(_drop_row(fact, "bead_status_is_queryable"))
            continue
        if (fact["relation"] in REHOME_RELATIONS
                and MEASUREMENT_RE.match(str(fact["object"]).strip())):
            drops.append(_drop_row(fact, "measurement_not_a_state"))
            continue
        if (fact["relation"] in REHOME_RELATIONS
                and (len(fact["object"].split()) >= REHOME_MIN_WORDS
                     or PAST_TENSE_RE.match(str(fact["object"]).strip()))):
            rehomed_from = fact["relation"]
            fact = dict(fact, relation=NOTE_RELATION)
        # br-gx5.134.24: a prose value that is only a strict prefix of a source-format
        # field (bead title/git subject/table cell/systemctl line) was cut by the
        # extractor before the source delimiter; refuse it rather than storing a
        # value-boundary lie. Check the pre-rewrite text so engine re-homes are not
        # mislabelled as extractor truncations.
        if source_fields:
            boundary = _source_formats().boundary_problem(
                str(fact.get("_gate_object") or object_before or ""), source_fields)
            if boundary:
                drops.append(_drop_row(fact, boundary))
                continue
        survivors.append({"fact": fact, "rescues": rescues,
                          "prose_rehome": prose_rehome, "rehomed_from": rehomed_from})

    # A/B (2026-11-26): the original implementation capped intake at 20. Removed by default,
    # restored verbatim behind LEMMALOG_CAP>0 so the quality question can be measured instead
    # of argued. Ranking, salvage and the cap_exceeded rows are the pre-removal behaviour.
    cap = int(os.environ.get("LEMMALOG_CAP", "0") or 0)
    if cap > 0 and len(survivors) > cap:
        salvaged = 0
        ranked = [row for _, row in sorted(
            enumerate(survivors),
            key=lambda pair: (1 if pair[1]["fact"]["relation"] in NOTE_CLASS_RELATIONS else 0,
                              -_fact_confidence(pair[1]["fact"].get("confidence")),
                              pair[0]))]
        kept_rows = ranked[:cap]
        overflow = ranked[cap:]
        for row in list(overflow):
            if salvaged >= SALVAGE_MAX:
                break
            if not IDENTIFIER_RE.match(str(row["fact"]["object"]).strip()):
                continue
            for i in range(len(kept_rows) - 1, -1, -1):
                back = kept_rows[i]["fact"]
                if back["relation"] in NOTE_CLASS_RELATIONS:
                    continue
                if IDENTIFIER_RE.match(str(back["object"]).strip()):
                    continue
                kept_rows[i] = row
                overflow.remove(row)
                overflow.append({"fact": back, "rescues": None, "prose_rehome": None,
                                 "rehomed_from": None})
                salvaged += 1
                break
        drops.extend(_drop_row(row["fact"], "cap_exceeded") for row in overflow)
    else:
        kept_rows = survivors

    # The rescue counters describe what the STORE received, so they are built here, from the
    # kept rows only: a sanitised or re-homed fact the cap dropped is a drop, not a rescue.
    for row in kept_rows:
        fact = row["fact"]
        if row["rescues"]:
            sanitized["facts"] = int(sanitized.get("facts", 0)) + 1
            by_field = sanitized.setdefault("by_field", {})
            rows = sanitized.setdefault("rows", [])
            for field, before, after in row["rescues"]:
                by_field[field] = int(by_field.get(field, 0)) + 1
                if len(rows) < SANITIZED_EVIDENCE_MAX:
                    rows.append({"line": fact.get("line", ""), "field": field,
                                 "before": before, "after": after})
        if row["prose_rehome"] is not None:
            # br-gx5.40: counted once, and the br-gx5.32 re-home cannot see it (the relation
            # is already `note`), so the two re-home counters stay disjoint.
            prose_rehomed["facts"] = int(prose_rehomed.get("facts", 0)) + 1
            rows = prose_rehomed.setdefault("rows", [])
            if len(rows) < SANITIZED_EVIDENCE_MAX:
                rows.append(row["prose_rehome"])
        if row["rehomed_from"] is not None:
            rehomed[row["rehomed_from"]] = rehomed.get(row["rehomed_from"], 0) + 1
        kept.append(fact)
    # A/B knob (br-gx5.56): note/note_cut are 74% of the live store and a cap raise only
    # produced more of them (20 note_cut + 16 note + 1 status out of 37 "extra" facts).
    # Suppressing them shows what the structured set would be on its own — if the value
    # relations do not rise, notes are carrying real content and must stay.
    if os.environ.get("LEMMALOG_NO_NOTES", "").strip().lower() in ("1", "on", "yes"):
        suppressed = [f for f in kept if f.get("relation") in NOTE_CLASS_RELATIONS]
        kept = [f for f in kept if f.get("relation") not in NOTE_CLASS_RELATIONS]
        drops.extend(_drop_row(f, "note_suppressed") for f in suppressed)
    return kept, drops


def drop_histogram(drops: list[dict]) -> dict[str, int]:
    """Reason -> count, biggest first. The one shape both the flag and the tests read."""
    counts: dict[str, int] = {}
    for row in drops or []:
        reason = (row or {}).get("reason") or "unknown"
        counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def _reason_histogram(result: dict) -> dict[str, int]:
    """drops_by_reason plus the facts a rewrite rescued (br-gx5.37, br-gx5.40).

    `sanitized_punctuation` and `rehomed_prose` are not drops: they are KEPT facts that
    would have been dropped at the same filter (so each is a subset of `kept`, never a
    separate pile). They belong in the same histogram because they are the same decision
    point, and a key appears only when it happened, so a manifest from a clean run keeps
    exactly the old shape.
    """
    hist = drop_histogram(result.get("drops") or [])
    added = False
    for key in ("sanitized_punctuation", "rehomed_prose"):
        n = int(result.get(key) or 0)
        if n:
            hist[key] = n
            added = True
    if added:
        hist = dict(sorted(hist.items(), key=lambda kv: (-kv[1], kv[0])))
    return hist


# ------------------------------------------------------------------------------- the model
def read_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for line in Path(path).read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out


def _config_default_model() -> str:
    """`model.default` out of config.yaml, parsed without a YAML dependency.

    The sweep is stdlib-only by design (it runs from a session-close hook), and the one
    value it needs is a two-line nested scalar. A config that is missing, unreadable or
    shaped differently yields "" — the caller then uses DEFAULT_FALLBACK_MODEL.
    """
    path = Path(os.environ.get("LEMMALOG_CONFIG") or (HOME / ".hermes/config.yaml"))
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return ""
    in_model = False
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            in_model = line.split(":", 1)[0].strip() == "model"
            continue
        if in_model:
            key, _, value = line.strip().partition(":")
            if key.strip() == "default":
                return value.strip().strip("'\"")
    return ""


def fallback_model(env: dict | None = None) -> str:
    """The extraction model for a session whose own model the plan no longer serves.

    br-gx5.38: the route is per-session for cache affinity, so a retired model fails the
    same way forever. The fallback is the CONFIGURED model (or the sweep's default), never
    a guess: LEMMALOG_SWEEP_FALLBACK_MODEL overrides for one run, config.yaml's
    `model.default` is the standing answer.
    """
    explicit = (os.environ.get("LEMMALOG_SWEEP_FALLBACK_MODEL") or "").strip()
    if explicit:
        return explicit
    return _config_default_model() or DEFAULT_FALLBACK_MODEL


_MODEL_UNAVAILABLE_HINTS = ("included in", "model_not_found", "model not found",
                        "unknown model", "no such model",
                        "model is unavailable", "model is not available")


def is_model_unavailable(message: str) -> bool:
    """The provider's model-not-included 400: deterministic, no retry can change it.

    Measured shape: HTTP 400 `Model deepseek-v4-flash isn't included in OpenCode Go`. A 400
    that does not name the model (a bad parameter, a missing session header) stays a
    transient provider error — retrying may work, and falling back on every malformed
    request would hide the malformation.
    """
    text = (message or "").lower()
    if "http 400" not in text or "model" not in text:
        return False
    return any(hint in text for hint in _MODEL_UNAVAILABLE_HINTS)


def is_proxied_upstream_400(message: str, route: dict) -> bool:
    """The fallback proxy wraps an upstream 400 in a 502 and keeps only "400 Bad Request".

    Measured 2026-11-21 on session local-80e79e69…: the route was `gemini-3.5-flash-lite` via
    `opencode-zen+proxy` (no credential on disk), and every call came back as
    `HTTP 502: {"error":{"message":"Client error '400 Bad Request' for url .../zen/go/v1/..."}}`.
    The model name is not in the text, so `is_model_unavailable` could not see it and the sweep
    failed instead of falling back. Narrow on purpose: only a proxied route, only that shape.
    """
    if not str((route or {}).get("provider", "")).endswith("+proxy"):
        return False
    text = (message or "").lower()
    return "http 502" in text and "400 bad request" in text


def affinity_key(session_id: str) -> str:
    """`x-opencode-session` value: the agent's own cache-scope normalization.

    opencode-go pins requests that share this header to one upstream backend and keeps its
    prompt cache warm there. The header is ALSO mandatory (HTTP 400 MissingSessionID
    otherwise, measured), so it is part of "the session's own route", not a nicety.
    Mirrors agent/transports/codex.py:_cache_scope_from_session_id for cron ids.
    """
    m = re.match(r"^(cron_.+)_\d{8}_\d{6}$", session_id or "")
    return m.group(1) if m else (session_id or "")


def resolve_route(session: dict, env: dict, session_id: str = "") -> dict:
    """The session's OWN route, per the plan: same provider, same model, same base URL."""
    session_id = session_id or session.get("id") or ""
    mc = session.get("model_config") or {}
    provider = (session.get("billing_provider") or mc.get("provider")
                or os.environ.get("LEMMALOG_SWEEP_PROVIDER") or "opencode-go")
    base = (session.get("billing_base_url") or mc.get("base_url")
            or PROVIDER_BASE_URLS.get(provider, ""))
    model = session.get("model") or mc.get("model") or ""
    url = os.environ.get("LEMMALOG_SWEEP_URL") or (base.rstrip("/") + "/chat/completions" if base else PROXY_URL)
    key = ""
    key_var = PROVIDER_KEY_ENVS.get(provider, "")
    if key_var:
        key = os.environ.get(key_var) or read_env_file(env["envfile"]).get(key_var, "")
    if not key and not os.environ.get("LEMMALOG_SWEEP_URL"):
        # No credential for this provider on disk: the local fallback proxy holds them and
        # is the only other path to the same upstream account.
        url, key = PROXY_URL, ""
        provider = provider + "+proxy"
    headers = {}
    if provider.startswith("opencode") or "opencode.ai" in url:
        key_value = os.environ.get("LEMMALOG_SWEEP_AFFINITY") or affinity_key(session_id)
        if key_value:
            headers["x-opencode-session"] = key_value
    return {"url": url, "model": model, "key": key, "provider": provider,
            "api_mode": "chat_completions", "headers": headers}


def call_model(route: dict, messages: list[dict], instruction: str, timeout: float,
               max_tokens: int | None = None, session_id: str = "") -> tuple[str, dict, str]:
    """ONE provider call. No retries here: the single truncation retry is decided by the
    caller, so this function's bill is always exactly one request (br-gx5.42)."""
    max_tokens = max_tokens or effective_max_tokens()
    body = {
        "model": route["model"],
        "temperature": 0,
        "max_tokens": int(max_tokens),
        "messages": list(messages) + [{"role": "user", "content": instruction}],
        # measured (lemmalog-eval run.py): with thinking on, a reasoning model spends the
        # whole budget reasoning and returns empty content
        "chat_template_kwargs": {"thinking": False},
        # br-gx5.46: `chat_template_kwargs` is a vLLM-ism this route ignores — measured on four
        # sessions where a 6000-token completion budget produced a 149-char truncated reply
        # (finish=length, reasoning ate the rest). `reasoning_effort` is the OpenAI-standard
        # switch; extraction is mechanical and needs none.
        # LEMMALOG_REASONING=low|medium re-enables deliberation for A/B runs (br-gx5.59):
        # "mechanical" is true for `port 5178` and false for "is this about the world or about
        # the rule that produced me?" — the meta-facts suggest the model was never given room.
        "reasoning_effort": os.environ.get("LEMMALOG_REASONING", "none"),
    }
    # The OpenCode edge sits behind Cloudflare: the default `Python-urllib/3.x` agent is
    # answered 403 "error code: 1010" (measured), so name ourselves.
    headers = {"Content-Type": "application/json",
               "User-Agent": "hermes-lemmalog-end-session-factgen/1.0 (+lemmalog fact layer)"}
    # br-gx5.100: opencode-go routes by session affinity and REJECTS a request without this
    # header (400 MissingSessionID). Without it every extraction was cold: measured cached=0
    # on call 1 and 3584/3597 on calls 2-3 once the header was present.
    if session_id:
        headers["x-opencode-session"] = session_id
    if route.get("key"):
        headers["Authorization"] = f"Bearer {route['key']}"
    headers.update(route.get("headers") or {})
    # The OpenCode relay routes by session and rejects a request without the header
    # (HTTP 400 MissingSessionID, measured 2026-11-23 on a warm-extraction call). A caller
    # that knows the conversation's affinity key sets it upstream of here; a standalone call
    # (backfill, a probe) has no session to pin, so it names itself one-shot and gets a
    # cold but ACCEPTED request.
    if "x-opencode-session" not in {k.lower(): v for k, v in headers.items()} and (
            "opencode" in str(route.get("provider") or "").lower()
            or "opencode.ai" in str(route.get("url") or "").lower()):
        headers["x-opencode-session"] = f"oneshot-{os.urandom(8).hex()}"
    def _send(payload_body: dict) -> dict:
        req = urllib.request.Request(route["url"], data=json.dumps(payload_body).encode(),
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=max(5.0, timeout)) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")[:300]
            except Exception:
                pass
            raise SweepError(f"provider HTTP {exc.code}: {detail}") from exc
        except Exception as exc:  # URLError, timeout, JSONDecodeError
            raise SweepError(f"provider call failed: {type(exc).__name__}: {exc}") from exc

    try:
        payload = _send(body)
    except SweepError as exc:
        # A provider that does not know `reasoning_effort` must not cost the sweep its
        # facts: retry the same request once without the field (br-gx5.46).
        if "HTTP 400" in str(exc) and "reasoning_effort" in str(exc).lower():
            body.pop("reasoning_effort", None)
            payload = _send(body)
        else:
            raise
    choices = payload.get("choices") or []
    content = ""
    finish_reason = ""
    if choices:
        content = ((choices[0].get("message") or {}).get("content") or "").strip()
        finish_reason = str(choices[0].get("finish_reason") or "")
    return content, payload.get("usage") or {}, finish_reason


def attempt_parts(out) -> tuple[str, dict, str]:
    """Normalise one extractor reply to `(text, usage, finish_reason)`.

    A real call (`call_model`) returns all three. An injected extractor keeps the historical
    `(text, usage)` shape, in which case `finish_reason` comes from `usage["finish_reason"]`
    when the fake provides it and is "" otherwise — a fake that says nothing is treated as
    unknown, never as truncated, so old tests cannot trigger a retry by accident.
    """
    parts = list(out) if isinstance(out, (tuple, list)) else [out]
    text = parts[0] if parts and parts[0] is not None else ""
    usage = parts[1] if len(parts) > 1 and isinstance(parts[1], dict) else {}
    finish = parts[2] if len(parts) > 2 else usage.get("finish_reason")
    return str(text), usage, str(finish or "")


def _sum_usage(*parsed: dict) -> dict:
    """Token/cost counters across the attempts of one sweep (a retry is a second charge)."""
    out = {"prompt_tokens": 0, "completion_tokens": 0, "cache_read_tokens": 0, "usd": 0.0}
    for part in parsed:
        for key in out:
            out[key] += (part or {}).get(key) or 0
    out["cache_hit_ratio"] = (out["cache_read_tokens"] / out["prompt_tokens"]
                              if out["prompt_tokens"] else 0.0)
    return out


def call_with_budget(fn, timeout: float):
    """Run the model call but never wait past `timeout`; abandon a slow one.

    T4.9: the sweep is on a session-close path, so a stalled provider must not become a
    stalled close. The abandoned thread is a daemon: the process exits without it.
    """
    import threading

    box: dict = {}

    def runner():
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - re-raised in the caller's shape
            box["error"] = exc

    thread = threading.Thread(target=runner, daemon=True, name="lemmalog-sweep-extract")
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise SweepError("budget_exceeded")
    if "error" in box:
        exc = box["error"]
        if isinstance(exc, SweepError):
            raise exc
        raise SweepError(f"provider:{type(exc).__name__}: {exc}")
    return box.get("value")


def parse_usage(usage: dict) -> dict:
    """Prompt / completion / cache-read / cost, tolerating the shapes this route returns."""
    u = usage or {}
    details = u.get("prompt_tokens_details") or {}
    oc = u.get("opencode") or {}
    tokens = oc.get("tokens") or {}
    cache_read = (u.get("prompt_cache_hit_tokens")
                  or details.get("cached_tokens")
                  or u.get("cache_read_input_tokens")
                  or tokens.get("cache_read")
                  or oc.get("cache_read")
                  or oc.get("cached_tokens") or 0)
    prompt = int(u.get("prompt_tokens") or 0)
    return {
        "prompt_tokens": prompt,
        "completion_tokens": int(u.get("completion_tokens") or 0),
        "cache_read_tokens": int(cache_read or 0),
        "cache_hit_ratio": (float(cache_read) / prompt) if prompt else 0.0,
        "usd": float(oc.get("list_cost") or 0.0),
    }


# ------------------------------------------------------------------------- hook payload
def hook_fields_from_payload(text: str) -> dict:
    """Session id and surface out of the shell-hook stdin payload, and nothing else.

    Only `on_session_finalize` is a boundary; `on_session_end` fires every turn with no
    transcript (agent/turn_finalizer.py:912-926) and must never drive a sweep. The
    `platform` field rides in `extra` on the real fire site (captured payload, T4.9) and is
    a fallback for the DB source, never an override (br-gx5.21).
    """
    try:
        data = json.loads(text or "")
    except (TypeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    event = data.get("hook_event_name") or data.get("event")
    if event and event != "on_session_finalize":
        return {}
    sid = data.get("session_id")
    extra = data.get("extra")
    platform = None
    if isinstance(extra, dict):
        if not (isinstance(sid, str) and sid.strip()):
            sid = extra.get("session_id")
        platform = extra.get("platform")
    if not platform:
        platform = data.get("platform")
    fields = {}
    if isinstance(sid, str) and sid.strip():
        fields["session_id"] = sid.strip()
    if isinstance(platform, str) and platform.strip():
        fields["platform"] = platform.strip()
    return fields


def session_id_from_payload(text: str) -> str | None:
    """Session id out of the shell-hook stdin payload (see hook_fields_from_payload)."""
    return hook_fields_from_payload(text).get("session_id")


def resolve_source(row_source: str | None, platform: str | None) -> tuple[str, str]:
    """(source, origin) — the DB column when it exists, else the payload's platform.

    state.db and the hook use different vocabularies for the same surface (the payload says
    `tui` where the row says `cli`), so comparing the allow-list against the payload skipped
    every interactive TUI session (br-gx5.21). The row is authoritative because it is the
    vocabulary the eligible-session query uses; a blank row source falls back to the
    payload. A row that names an EXCLUDED source is final: a platform must not launder a
    subagent/cron/oneshot action log into the sweep.
    """
    row = (row_source or "").strip()
    plat = (platform or "").strip()
    if row:
        return row, "db"
    if plat:
        return plat, "payload"
    return "", ""


# ----------------------------------------------------------------------------- attribution
def attribute_ts(fact: dict, messages: list[dict], ts_list: list, fallback_ts: int) -> tuple[int, str]:
    """Which message asserted this fact? The earliest USER turn naming the value.

    The one extraction call covers the whole transcript, so a fact's timestamp has to be
    recovered from where its value appears. The user's own turn is when the value became
    true and it is the earliest such turn — a value that is changed later appears as a
    different object, so it gets its own timestamp. Assistant-authored facts (the store's
    worst family) fall back to the first mention of any role, then to the session tail.
    """
    obj = (fact.get("object") or "").strip()
    probes = [obj.lower()]
    words = [w.strip("\"'`,;:()[]").lower() for w in obj.split()]
    words = [w for w in words if len(w) >= 4]
    if words:
        probes.append(max(words, key=len))
    for probe in probes:
        if not probe:
            continue
        for role in ("user", None):
            for idx, msg in enumerate(messages):
                content = msg.get("content")
                if not isinstance(content, str) or probe not in content.lower():
                    continue
                if role is not None and msg.get("role") != role:
                    continue
                ts = ts_list[idx] if idx < len(ts_list) else None
                if ts:
                    return int(ts), "exact" if probe == probes[0] else "token"
    return fallback_ts, "fallback"


def _ts_for_message(row) -> int | None:
    try:
        ts = float(row.get("timestamp"))
    except (TypeError, ValueError):
        return None
    return int(ts)


def future_tolerance() -> float:
    """`LEMMALOG_TS_TOLERANCE_S` widens the skew allowance for a host with a bad clock."""
    raw = os.environ.get("LEMMALOG_TS_TOLERANCE_S")
    if raw:
        try:
            return max(0.0, float(raw))
        except (TypeError, ValueError):
            pass
    return FUTURE_TOLERANCE_S


def future_ts_problem(ts, msg_ts=None, now=None, tolerance=None) -> str | None:
    """Why this timestamp must not be handed to `observe --ts`, or None (br-gx5.2).

    `observe --ts` SETS the store clock. A future-dated edge is therefore not one wrong
    fact: it sits `current` until real time catches up, and because the engine refuses an
    incoming fact older than the newest open edge for that slot (src/agent.rs, P1), every
    real fact for `(subject, relation)` is refused in the meantime — the slot is frozen.
    P3 measured this; the sweep had no guard.

    Two ceilings, both cheap:
      * the wall clock plus a tolerance for ordinary skew (NTP, suspend/resume);
      * the message that evidences the fact — a fact may not be dated after its own
        evidence. attribute_ts() derives ts from a message row today, so this is an
        invariant against a future change (a session-level ts, `now` as a fallback),
        not a condition that fires on the current code path.
    """
    tolerance = future_tolerance() if tolerance is None else float(tolerance)
    now = time.time() if now is None else float(now)
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return "ts_unparseable"
    if ts > now + tolerance:
        return "future_timestamp"
    if msg_ts is not None and ts > int(msg_ts):
        return "ts_after_message"
    return None


# ------------------------------------------------------------------------------ the sweep
# ------------------------------------------------------- the shared write seam
#: What a home without readable config gets: the historical default.
DEFAULT_WRITE_POLICY = {"enabled": True, "write_mode": "assert",
                        "min_confidence": 0.0, "writes_require_approval": False}


def _effective_write_mode(policy: dict) -> str:
    """The mode a run actually applies: approval forces the propose path (br-gx5.169)."""
    if policy.get("write_mode") == "propose" or policy.get("writes_require_approval"):
        return "propose"
    return str(policy.get("write_mode") or "assert")

_WRITE_POLICY_WARNED: set[str] = set()


def _warn_write_policy(message: str) -> None:
    """Emit one visible warning per distinct problem (br-gx5.175: never silently fall back)."""
    if message in _WRITE_POLICY_WARNED:
        return
    _WRITE_POLICY_WARNED.add(message)
    try:
        print(f"lemmalog-factgen-engine: write_policy: {message}", file=sys.stderr)
    except OSError:
        pass


def _load_toggles_module(env: dict | None = None):
    """(module_or_None, error) for the home's plugin toggles module (br-gx5.175)."""
    if "lemmalog_toggles" in sys.modules:
        return sys.modules["lemmalog_toggles"], ""
    home = Path((env or {}).get("hermes_home") or os.environ.get("HERMES_HOME")
                or (Path.home() / ".hermes"))
    plugin = Path(os.environ.get("LEMMALOG_PLUGIN_DIR") or home / "plugins" / "lemmalog-memory")
    if not (plugin / "lemmalog_toggles.py").exists():
        return None, ""
    if str(plugin) not in sys.path:
        sys.path.insert(0, str(plugin))
    try:
        import lemmalog_toggles
        return lemmalog_toggles, ""
    except Exception as exc:  # noqa: BLE001 — the caller warns and reads config directly
        return None, f"toggles import failed ({type(exc).__name__}: {exc})"


_TOGGLES_ERROR = ""


def _toggles_module(env: dict | None = None):
    """The plugin's toggles module, when this process can see it; records import errors."""
    global _TOGGLES_ERROR
    mod, error = _load_toggles_module(env)
    _TOGGLES_ERROR = error
    return mod


def _cfg_scalar(raw: str):
    """One YAML-ish scalar from config.yaml (the engine stays stdlib-only)."""
    value = raw.strip()
    if not value:
        return ""
    if " #" in value:
        value = value.split(" #", 1)[0].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    low = value.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def _parse_memory_block(path: Path) -> tuple[dict | None, str]:
    """Flat depth-1 keys under top-level ``memory:``, or (None, error) when unreadable.

    Mirrors ``lemmalog_memory_provider._parse_memory_block`` but distinguishes a broken
    block from a missing provider key (br-gx5.175).
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, f"{type(exc).__name__}: {exc}"
    out: dict = {}
    in_memory = False
    child_indent: int | None = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] not in " \t":
            in_memory = False
            if ":" not in raw:
                continue
            key, _, value = raw.strip().partition(":")
            if key.strip() != "memory":
                continue
            in_memory = True
            child_indent = None
            inline = value.strip()
            if not inline:
                continue
            if inline in ("{}", "~", "null"):
                in_memory = False
                continue
            if inline.startswith("{") and inline.endswith("}"):
                body = inline[1:-1].strip()
                if not body:
                    in_memory = False
                    continue
                for part in body.split(","):
                    k, sep, v = part.partition(":")
                    if not sep or not k.strip():
                        return None, f"unsupported inline memory block: {inline[:60]}"
                    out[k.strip()] = _cfg_scalar(v)
                in_memory = False
                continue
            return None, f"unsupported inline memory block: {inline[:60]}"
        if not in_memory:
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        if child_indent is None:
            child_indent = indent
        if indent > child_indent:
            continue  # nested block (e.g. session_hints)
        if indent < child_indent:
            return None, "inconsistent indentation in memory block"
        line = raw.strip()
        if line.startswith("-") or ":" not in line:
            return None, f"memory block line is not a key: {line[:60]}"
        key, _, value = line.partition(":")
        if not key.strip():
            return None, "memory block line has no key"
        out[key.strip()] = _cfg_scalar(value)
    return out, ""


def _read_memory_block(home: Path) -> tuple[dict | None, str]:
    """(memory mapping | None, error) for *home*/config.yaml, using Hermes' parser if present."""
    path = home / "config.yaml"
    try:
        from hermes_cli.config_backend import read_config_doc
    except Exception:
        return _parse_memory_block(path)
    try:
        doc = read_config_doc(path)
    except Exception as exc:  # malformed YAML is an unreadable config, not "no provider"
        return None, f"{type(exc).__name__}: {exc}"
    if not isinstance(doc, dict):
        return None, "config document is not a mapping"
    block = doc.get("memory")
    if block is None:
        return {}, ""
    if not isinstance(block, dict):
        return None, "memory block is not a mapping"
    return dict(block), ""


def _cfg_bool(value, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off"):
            return False
    return default


def _cfg_float(value, default: float) -> float:
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number or not (0.0 <= number <= 1.0):
        return default
    return number


def _policy_write_mode(block: dict) -> str:
    """The write mode from the new key or the legacy pair (same rules as lemmalog_toggles)."""
    def mode_value(value) -> str:
        if value is False:
            return "off"
        text = str(value).strip().lower() if value is not None else ""
        return text if text in ("off", "propose", "assert") else "assert"

    if "lemmalog_factgen_write_mode" in block and block.get("lemmalog_factgen_write_mode") is not None:
        return mode_value(block["lemmalog_factgen_write_mode"])
    has_mode = "lemmalog_capture_mode" in block and block.get("lemmalog_capture_mode") is not None
    has_assert = "lemmalog_review_assert" in block and block.get("lemmalog_review_assert") is not None
    if not (has_mode or has_assert):
        return "assert"
    mode = mode_value(block["lemmalog_capture_mode"]) if has_mode else "assert"
    asserted = _cfg_bool(block.get("lemmalog_review_assert"), False) if has_assert else False
    if mode == "assert" and not asserted:
        return "propose"
    return mode


def _policy_from_memory(block: dict, home: Path) -> tuple[dict, str]:
    policy = dict(DEFAULT_WRITE_POLICY)
    provider_present = "provider" in block and block.get("provider") not in (None, "")
    if not provider_present:
        policy["enabled"] = False
        return policy, f"no provider key in {home / 'config.yaml'} memory block (provider not selected; capture off)"
    selected = str(block.get("provider")).strip() == "lemmalog-memory"
    policy["enabled"] = _cfg_bool(block.get("lemmalog_enabled"), True) if selected else False
    policy["write_mode"] = _policy_write_mode(block)
    policy["min_confidence"] = _cfg_float(
        block.get("lemmalog_factgen_min_confidence", 0.0), 0.0)
    policy["writes_require_approval"] = _cfg_bool(
        block.get("lemmalog_writes_require_approval", False), False)
    return policy, ""


def write_policy(env: dict | None = None) -> dict:
    """The write gates both factgen stages obey: enabled / write_mode / min_confidence / approval.

    Single source: ``lemmalog_factgen_lib._observe_groups`` calls this too, so a home
    configured ``off`` or ``propose`` cannot be written by one stage and refused by the
    other. The home's memory block is read directly when the plugin toggles module is
    absent or broken, and an unreadable config or missing provider key is warned about
    instead of silently turning capture off (br-gx5.175).
    """
    policy = dict(DEFAULT_WRITE_POLICY)
    policy["warnings"] = []
    policy["source"] = "default"
    home = Path((env or {}).get("hermes_home") or os.environ.get("HERMES_HOME")
                or (Path.home() / ".hermes"))
    global _TOGGLES_ERROR
    _TOGGLES_ERROR = ""
    try:
        mod = _toggles_module(env)
        mod_error = _TOGGLES_ERROR
    except Exception as exc:  # noqa: BLE001 — a broken import must fall back, visibly
        mod = None
        mod_error = f"toggles import failed ({type(exc).__name__}: {exc})"
    if mod_error:
        message = f"{mod_error}; reading {home / 'config.yaml'} directly"
        policy["warnings"].append(message)
        _warn_write_policy(message)
    if mod is not None:
        try:
            t = mod.load(home)
        except Exception as exc:  # noqa: BLE001 — fall back to the config block, visibly
            message = (f"toggles load failed ({type(exc).__name__}: {exc}); "
                       f"reading {home / 'config.yaml'} directly")
            policy["warnings"].append(message)
            _warn_write_policy(message)
        else:
            # A module whose own config read failed returns provider_selected=False even
            # when the home's config selects lemmalog-memory; that used to silently turn
            # capture off. Trust the home's memory block in that case.
            override = False
            config_path = home / "config.yaml"
            if not getattr(t, "provider_selected", False) and config_path.exists():
                block, err = _read_memory_block(home)
                if err or block is None:
                    override = True  # unreadable config is handled (and warned) below
                elif str(block.get("provider") or "").strip() == "lemmalog-memory":
                    message = ("toggles module reported provider not selected but the memory block "
                               f"selects lemmalog-memory at {config_path}; reading it directly")
                    policy["warnings"].append(message)
                    _warn_write_policy(message)
                    override = True
            if not override:
                policy.update(enabled=bool(t.enabled), write_mode=str(t.write_mode),
                              min_confidence=float(t.min_confidence),
                              writes_require_approval=bool(t.writes_require_approval))
                policy["source"] = "toggles"
                policy["provider_selected"] = bool(getattr(t, "provider_selected", False))
                if policy["write_mode"] not in ("off", "propose", "assert"):
                    policy["write_mode"] = "assert"
                return policy

    config_path = home / "config.yaml"
    if not config_path.exists():
        policy["source"] = "default"
        policy["provider_selected"] = bool(policy["enabled"])
        if policy["write_mode"] not in ("off", "propose", "assert"):
            policy["write_mode"] = "assert"
        return policy

    block, err = _read_memory_block(home)
    if err or block is None:
        message = f"config unreadable at {config_path}: {err or 'no memory block'}; using default"
        policy["warnings"].append(message)
        _warn_write_policy(message)
        policy["source"] = "default-unreadable"
        policy["provider_selected"] = bool(policy["enabled"])
        return policy

    resolved, warning = _policy_from_memory(block, home)
    policy.update(resolved)
    policy["source"] = "config"
    policy["provider_selected"] = bool(str(block.get("provider") or "").strip() == "lemmalog-memory")
    if warning:
        policy["warnings"].append(warning)
        _warn_write_policy(warning)
    if policy["write_mode"] not in ("off", "propose", "assert"):
        policy["write_mode"] = "assert"
    return policy


def drop_below_confidence(groups: dict[int, list[dict]], minimum: float,
                          *, confidence: float = CONFIDENCE) -> tuple[dict, list[dict]]:
    """``(groups, dropped)`` with facts under ``minimum`` removed."""
    if minimum <= 0:
        return groups, []
    kept: dict[int, list[dict]] = {}
    dropped: list[dict] = []
    for ts, items in groups.items():
        for fact in items:
            try:
                conf = float(fact.get("confidence", confidence))
            except (TypeError, ValueError):
                conf = 0.0
            if conf + 1e-9 < minimum:
                dropped.append(fact)
                continue
            kept.setdefault(ts, []).append(fact)
    return kept, dropped


PROPOSALS_NAME = "proposals.jsonl"


def _proposals_path(env: dict) -> Path:
    return Path(env["store"]).parent / "curation" / PROPOSALS_NAME


def propose_groups(env: dict, groups: dict[int, list[dict]],
                   *, limit: int | None = None) -> int:
    """Append one proposals.jsonl row per fact; returns the number of rows written."""
    store = Path(env["store"])
    path = _proposals_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = 0
    ordered = sorted(groups)[:limit] if limit else sorted(groups)
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_fh = open(lock_path, "a+")
    try:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        with path.open("a", encoding="utf-8") as fh:
            for ts in ordered:
                for fact in groups[ts]:
                    row = {
                        "ts": ts, "subject": fact["subject"], "relation": fact["relation"],
                        "object": fact["object"],
                        "confidence": fact.get("confidence", CONFIDENCE),
                        "origin": "capture", "written_at": int(time.time()),
                    }
                    # br-gx5.134.18: a proposal is a staged fact; the write-time axes
                    # travel with it so apply can enforce the same contract.
                    for axis in ("support", "binding", "durability"):
                        if fact.get(axis) is not None:
                            row[axis] = fact.get(axis)
                    fh.write(json.dumps(row, sort_keys=True) + "\n")
                    rows += 1
    finally:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        finally:
            lock_fh.close()
    return rows


def observe_batch(env: dict, ts: int, batch: list[dict]) -> tuple[bool, dict, dict, str]:
    """One ``observe --ts`` call. Returns (ok, counts, dropped_by_line, error)."""
    payload = "\n".join(
        f"{f['subject']} --{f['relation']}[{float(f.get('confidence', CONFIDENCE)):.2f}]--> "
        f"{f['object']}"
        for f in batch)
    proc = _cli(env, ["observe", "--ts", str(ts), "--facts", payload])
    if proc.returncode != 0:
        return False, {}, {}, (proc.stderr or "").strip()[:200]
    counts, dropped = parse_observe_report(proc.stdout)
    return True, counts, {text: why for text, why in dropped}, ""


def _proposal_fact(row: dict) -> tuple[dict | None, str]:
    """Validate one proposals.jsonl row into a filtered-shaped fact (br-gx5.168)."""
    subj = str(row.get("subject") or "").strip()
    rel = str(row.get("relation") or "").strip()
    obj = str(row.get("object") or "").strip()
    if not (subj and rel and obj):
        return None, "missing_fields"
    try:
        ts = int(row.get("ts"))
    except (TypeError, ValueError):
        return None, "invalid_ts"
    conf = _fact_confidence(row.get("confidence"))
    fact = {"line": f"{subj} --{rel}[{conf:.2f}]--> {obj}", "subject": subj,
            "relation": rel, "object": obj, "confidence": conf, "ts": ts,
            "origin": str(row.get("origin") or "capture")}
    for axis in ("support", "binding", "durability"):
        if row.get(axis) is not None:
            fact[axis] = str(row.get(axis))
    return fact, ""


def _rewrite_lines(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line.rstrip("\n") + "\n")
    finally:
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def apply_proposals(env: dict | None = None, *, dry_run: bool = False,
                    limit: int | None = None, now: float | None = None) -> dict:
    """Validate and observe pending ``curation/proposals.jsonl`` rows (br-gx5.168).

    The reader for the propose write path: every pending row goes through the SAME
    ``_filter_facts`` gates (subject/relation/object validation, secret policy, attribution
    and staleness gates, min_confidence) and is written with ``observe --ts`` in timestamp
    groups, exactly like the sweep's write seam. Valid rows leave the pending file; applied
    and no-op rows are appended to ``proposals.log.jsonl``; rejected rows are logged there
    and in ``proposals.rejected.jsonl`` so a refusal is visible rather than silently parked.
    A failed observe keeps its row for retry. Never touches the provider.
    """
    env = {**paths(), **(env or {})}
    store = Path(env["store"])
    path = _proposals_path(env)
    now = time.time() if now is None else float(now)
    result = {"status": "ok", "reason": "", "path": str(path), "read": 0,
              "applied": 0, "noop": 0, "rejected": 0, "would_apply": 0,
              "proposed": 0, "facts_written": 0, "retained": 0, "dry_run": bool(dry_run),
              "rows": []}
    if not path.exists():
        result["reason"] = "no_proposals"
        return result
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_fh = open(lock_path, "a+")
    try:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        all_lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        result["read"] = len(all_lines)
        work_lines = all_lines[:int(limit)] if limit else all_lines
        untouched = all_lines[len(work_lines):]
        policy = write_policy(env)
        min_confidence = float(policy.get("min_confidence") or 0.0)
        declared = declared_relations(env["store"], env) if store.exists() else set()
        allow = load_word_list(env["allow"])
        deny = load_word_list(env["deny"])
        entries: list[dict] = []
        groups: dict[int, list[tuple[dict, dict]]] = {}
        for raw in work_lines:
            entry = {"raw": raw, "subject": "", "relation": "", "object": "", "ts": None,
                     "result": "", "reason": ""}
            entries.append(entry)
            try:
                row = json.loads(raw)
            except ValueError:
                entry.update(result="rejected", reason="unparseable_line")
                continue
            if not isinstance(row, dict):
                entry.update(result="rejected", reason="not_an_object")
                continue
            entry.update(subject=str(row.get("subject") or ""),
                         relation=str(row.get("relation") or ""),
                         object=str(row.get("object") or ""), ts=row.get("ts"))
            fact, why = _proposal_fact(row)
            if why:
                entry.update(result="rejected", reason=why)
                continue
            # br-gx5.134.18: a staged fact that carries a contract axis must carry an
            # admissible one. Legacy rows without axes stay readable until drained; rows
            # written by the new capture always include them (schema in propose_groups).
            bad_axis = next(
                ((axis, fact.get(axis)) for axis, allowed in (("support", ("stated",)),
                                                              ("durability", ("durable",)))
                 if fact.get(axis) is not None and fact.get(axis) not in allowed), None)
            if bad_axis is not None:
                entry.update(result="rejected",
                             reason=f"contract:{bad_axis[0]}:{bad_axis[1]}")
                continue
            future = future_ts_problem(fact["ts"], None, now=now)
            if future:
                entry.update(result="rejected", reason=future)
                continue
            if float(fact.get("confidence", CONFIDENCE)) + 1e-9 < min_confidence:
                entry.update(result="rejected", reason="below_min_confidence")
                continue
            kept, drops = _filter_facts([fact], declared, allow, deny)
            if not kept:
                reason = str((drops[0].get("reason") if drops else "filtered"))
                entry.update(result="rejected", reason=reason)
                continue
            fact = kept[0]
            fact["ts"] = int(entry["ts"])
            entry["fact"] = fact
            entry["result"] = "pending"
            groups.setdefault(int(entry["ts"]), []).append((entry, fact))
        result["proposed"] = sum(1 for e in entries if e["result"] == "pending")
        if dry_run:
            for entry in entries:
                if entry["result"] == "pending":
                    entry["result"] = "would_apply"
            result["would_apply"] = result["proposed"]
            result["rejected"] = sum(1 for e in entries if e["result"] == "rejected")
            result["rows"] = [{k: v for k, v in e.items() if k not in ("raw", "fact")}
                              for e in entries]
            result["reason"] = "dry_run"
            return result
        for ts in sorted(groups):
            open_map = open_edges(store, env) if store.exists() else {}
            batch: list[dict] = []
            planned: list[tuple[dict, dict, str, str]] = []
            for entry, fact in groups[ts]:
                slot = (fact["subject"], fact["relation"])
                open_rows = open_map.get(slot) or []
                newest = max(open_rows or [(None, -1)], key=lambda t: t[1])
                if not relation_verdict(fact["relation"], declared)[0]:
                    if any(obj == fact["object"] for obj, _ in open_rows):
                        planned.append((entry, fact, "noop", "already_current"))
                    else:
                        batch.append(fact)
                        planned.append((entry, fact, "applied", ""))
                    continue
                if ts < newest[1]:
                    planned.append((entry, fact, "rejected", "older_than_open_edge"))
                    continue
                if newest[0] == fact["object"]:
                    planned.append((entry, fact, "noop", "already_current"))
                    continue
                batch.append(fact)
                planned.append((entry, fact, "applied", ""))
            if not batch:
                for entry, _fact, kind, reason in planned:
                    entry.update(result=kind, reason=reason)
                continue
            ok, counts, dropped_by_line, error = observe_batch(env, ts, batch)
            if not ok:
                for entry, _fact, kind, _reason in planned:
                    if kind == "applied":
                        entry.update(result="failed", reason=error or "observe_failed")
                continue
            for entry, fact, kind, reason in planned:
                if kind == "applied" and fact["line"].strip() in dropped_by_line:
                    entry.update(result="rejected",
                                 reason="store:" + dropped_by_line[fact["line"].strip()])
                else:
                    entry.update(result=kind, reason=reason)
            result["facts_written"] += int(counts.get("added", 0)) + int(counts.get("updated", 0))
        log_path = path.parent / "proposals.log.jsonl"
        rejected_path = path.parent / "proposals.rejected.jsonl"
        keep: list[str] = []
        with log_path.open("a", encoding="utf-8") as log_fh, \
                rejected_path.open("a", encoding="utf-8") as rej_fh:
            for entry in entries:
                status = entry["result"] or "failed"
                if status == "pending":
                    status = "failed"
                row = {"at": int(now), "subject": entry["subject"],
                       "relation": entry["relation"], "object": entry["object"],
                       "ts": entry["ts"], "result": status, "reason": entry["reason"]}
                log_fh.write(json.dumps(row, sort_keys=True) + "\n")
                if status == "rejected":
                    rej_fh.write(json.dumps(row, sort_keys=True) + "\n")
                if status in ("applied", "noop", "rejected"):
                    if status == "applied":
                        result["applied"] += 1
                    elif status == "noop":
                        result["noop"] += 1
                    else:
                        result["rejected"] += 1
                else:
                    keep.append(entry["raw"])
        keep.extend(untouched)
        _rewrite_lines(path, keep)
        result["retained"] = len(keep)
        result["rows"] = [{k: v for k, v in e.items() if k not in ("raw", "fact")}
                          for e in entries]
        if any(e["result"] == "failed" for e in entries):
            result.update(status="partial", reason="observe_failed")
        return result
    finally:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        finally:
            lock_fh.close()


def run_sweep(session_id: str, *, extractor=None, env: dict | None = None, force: bool = False,
              budget: float = DEFAULT_BUDGET_S, max_input_tokens: int = MAX_INPUT_TOKENS,
              window_tokens: int = DEFAULT_WINDOW_TOKENS, dry_run: bool = False,
              platform: str | None = None, evidence_messages: list[dict] | None = None) -> dict:
    """Sweep one session. `extractor(messages, request) -> (text, usage)` is the model call.

    `platform` is the hook payload's surface, used only when the DB row has no source
    (br-gx5.21). Returns a result dict; never raises for an expected refusal (source, size,
    budget, duplicate, provider failure) — those are results with a reason, because the
    caller is a hook that must not fail a session close.
    """
    env = {**paths(), **(env or {})}
    started = time.time()
    t0 = time.monotonic()
    result = {
        "session": session_id, "status": "error", "reason": "", "facts": [], "drops": [],
        "facts_written": 0, "facts_would_write": 0, "provider_calls": 0, "ts_groups": 0, "prefix_match": None,
        "prefix_fp": None, "prompt_tokens": 0, "completion_tokens": 0,
        "cache_read_tokens": 0, "cache_hit_ratio": 0.0, "usd": 0.0,
        "duration_s": 0.0, "started_at": started, "source": "", "route": "", "model": "",
        "snapshot": "", "store_bytes": 0, "source_origin": "",
        "window_start": 0, "window_tokens": 0, "total_tokens": 0, "windowed": False,
        "coverage_pct": 0.0,
        # br-gx5.31: which turn alignment opened the window, and what was cut to fit the
        # hard ceiling (count + per-message character counts) — the manifest's audit trail
        "alignment": None, "truncated_messages": 0, "truncated": [],
        "parsed_candidates": 0,
        # br-gx5.37: facts kept only after punctuation was removed, with the before/after
        # of each rewritten field (manifest evidence, never a silent rewrite).
        "sanitized_punctuation": 0, "sanitized": [],
        # br-gx5.38: the model the session's own route named, and the configured model that
        # answered after the provider refused it.
        "route_model": "", "fallback_model": None, "model_unavailable": None, "retry_at": 0.0,
        # br-gx5.39: the class-aware estimate of what was sent, and the provider's own
        # prompt_tokens / estimate after the call — the correction factor, measured.
        "est_tokens": 0, "est_error": None,
        # br-gx5.32: narrative status/current_value objects re-homed to `note`, by the
        # relation the model wrote (e.g. {"status": 13, "current_value": 8}).
        "rehomed_relation": {},
        # br-gx5.40: 9-12-word prose objects re-homed to `note` (the store's 8-word bound),
        # with the full object before the trim and the stored note after — never a silent
        # rewrite, and never a claim that the store holds more than it does.
        "rehomed_prose": 0, "rehomed_prose_rows": [],
        # br-gx5.42: how the provider ended the accepted reply (`stop`, `length`, ...), the
        # reply that was truncated first, and the one bigger retry a length-cut earns.
        "finish_reason": "", "finish_reason_first": "", "finish_reason_retry": None,
        "truncated_retry": False, "retry_error": None,
        "attempts": 0, "retry_prompt_sha256": None,
        "max_tokens": EXTRACT_MAX_TOKENS, "retry_max_tokens": None,
        # br-gx5.29: internal rows (session_meta) dropped from the request, by role
        "dropped_roles": {},
        # br-gx5.24: what the prompt asked the extractor to write, and the hash of the
        # exact prompt sent — the delta from v1 must be auditable from the manifest alone.
        "prompt_subject": None, "store_subject": None, "prompt_overlay": [],
        "prompt_sha256": None, "prompt_chars": 0,
        # br-gx5.134.10 (X1): provenance counters. `no_quote` is the extractor's compliance
        # gap (parsed candidate lines with no `:: quote @ msg_index`); every such fact is
        # kept and carries no_quote=True.
        "no_quote": 0, "quoted_facts": 0,
        # br-gx5.134.18: write-time axis histogram and out-of-band verdict ledger.
        "axes": {}, "axes_ledger": "", "axes_ledger_rows": 0,
    }

    def elapsed():
        return time.monotonic() - t0

    # `transcript`/`session`/`stamp` are filled in below; finish() may be reached before
    # them (no session, no transcript) and then there is nothing to manifest.
    transcript: list[dict] = []
    session: dict | None = None
    stamp: str | None = None

    def finish(status="ok", reason="", *, record=True):
        result["status"] = status
        result["reason"] = reason
        result["duration_s"] = round(elapsed(), 3)
        result["store_bytes"] = env["store"].stat().st_size if env["store"].exists() else 0
        # br-l48fc: a dry run is a PREVIEW, not an answer. It must not write a manifest or a
        # state record: recording one marked the session paid/answered with facts_written=0,
        # so `_already_swept()` refused every later real sweep and eligibility drained to 0.
        if record:
            # br-gx5.23: a run that BILLED must be auditable, whatever it decided. provider_calls
            # is set only after the call returned, so a provider failure (nothing charged) still
            # leaves no manifest — a failure is not cached as done, but a paid decision is.
            if result.get("provider_calls") and stamp is not None:
                try:
                    _write_manifest(env, session_id, result, session or {}, transcript, stamp)
                except Exception:  # noqa: BLE001 — a hook must not fail the session close
                    result.setdefault("warnings", []).append("manifest_write_failed")
            _write_state(env, result, session_id)
            if status == "ok":
                try:
                    _record_confirmations(env, result.get("facts") or [])
                except Exception:  # noqa: BLE001 — bookkeeping must never fail a session close
                    result.setdefault("warnings", []).append("confirmations_write_failed")
        _log(env, result)
        return result

    try:
        session = read_session(env["db"], session_id)
    except SweepError as exc:
        return finish("error", f"db:{exc}")
    if session is None:
        return finish("error", "no_such_session")

    source, origin = resolve_source(session.get("source"), platform)
    result["source"], result["source_origin"] = source, origin
    if source not in ALLOWED_SOURCES:
        return finish("skipped", "source_not_allowed")
    policy = write_policy(env)
    result["write_mode"] = _effective_write_mode(policy)
    for warning in policy.get("warnings") or []:
        result.setdefault("warnings", []).append(warning)
    if not policy["enabled"] or policy["write_mode"] == "off":
        return finish("skipped", "capture_off")

    transcript = (session.get("messages") or [])
    if not transcript:
        return finish("skipped", "empty_transcript")

    try:
        messages, meta = session_messages(session, max_input_tokens, window_tokens)
    except SweepError as exc:
        return finish("error", str(exc))
    result["dropped_roles"] = dict(meta.get("dropped_roles") or {})
    if meta.get("empty"):
        # Nothing but internal rows: no chat to extract from, and no reason to bill.
        return finish("skipped", "no_chat_rows")
    # A tail window (br-gx5.22) does not start at row 0, and internal rows (br-gx5.29) are
    # dropped before the request: `row_indices` names the transcript row behind each sent
    # message (None = the prepended system prompt). The old `i - sys_off` arithmetic is
    # only a fallback for a caller that supplied its own session_messages.
    sys_off = 1 if meta.get("system_prepended") else 0
    idx = list(meta.get("window_indices") or range(len(messages)))
    rows_for_msgs = list(meta.get("row_indices") or [])
    if len(rows_for_msgs) != len(messages):
        rows_for_msgs = [None if (i == 0 and sys_off) else max(0, i - sys_off) for i in idx]
    ts_list = [None if j is None else _ts_for_message(transcript[j]) for j in rows_for_msgs]
    row_ids = [None if j is None else transcript[j].get("id") for j in rows_for_msgs]
    # The tail's first row: `window_start` is an index into the reconstructed list, and a
    # prepended system message shifts it by one. A system row that lives in the transcript
    # is hoisted into the window but is not the window's start.
    start = int(meta.get("window_start") or 0)
    result["window_start"] = max(0, start - sys_off) if start else 0
    result["window_tokens"] = int(meta.get("est_tokens") or 0)
    result["total_tokens"] = int(meta.get("total_tokens") or 0)
    result["windowed"] = bool(meta.get("windowed"))
    result["coverage_pct"] = meta.get("coverage_pct")
    # br-gx5.31: a request that is not the transcript names how it differs.
    result["alignment"] = meta.get("alignment")
    result["truncated_messages"] = int(meta.get("truncated_messages") or 0)
    result["truncated"] = list(meta.get("truncated") or [])

    # A caller that knows the exact text the model read (post-summary replay) passes it:
    # gates and quotes must judge against the evidence the model actually saw, and that
    # text carries no state.db row ids, so ts attribution falls back to the session tail.
    evidence = list(evidence_messages) if evidence_messages else messages
    ev_ts = ts_list if evidence is messages else []
    ev_rows = row_ids if evidence is messages else []

    match, fp = priced_prefix_match(messages, meta)
    result["prefix_match"], result["prefix_fp"] = match, fp

    stamp = _transcript_hash(transcript)
    state = _read_state(env)
    if not force:
        # br-gx5.38: a session whose model the plan no longer serves is deterministic —
        # re-picking it before retry_at only repeats the same 400.
        blocked = _retry_block(state, session_id)
        if blocked:
            result["bytes_hash"] = stamp
            result["retry_at"] = _session_retry_at(state, session_id)
            return finish("skipped", blocked)
        if _already_swept(state, session_id, stamp,
                          manifest_hash=_manifest_transcript_hash(env, session_id),
                          write_mode=result["write_mode"]):
            result["bytes_hash"] = stamp
            return finish("skipped", "already_swept")
    if elapsed() > budget:
        return finish("error", "budget_exceeded")

    try:
        declared = declared_relations(env["store"], env)
    except SweepError as exc:
        return finish("error", f"store:{exc}")
    relations = allowed_relations(declared)
    # br-gx5.24: v1's ALEX rules are rewritten to the owner token before anything is sent.
    # The overlay is literal and its pairs are recorded, so this is auditable text, not a
    # fourth prompt.
    try:
        preamble, overlay = apply_subject_overlay(load_ext_preamble(env["protocol"]))
    except SweepError as exc:
        return finish("error", f"prompt:{exc}")
    date = time.strftime("%Y-%m-%d", time.localtime(session.get("started_at") or time.time()))
    instruction = instruction_for(preamble, relations, date)
    result["prompt_subject"] = overlay["prompt_subject"]
    result["store_subject"] = overlay["store_subject"]
    result["prompt_overlay"] = overlay["rewrites"]
    result["prompt_sha256"] = hashlib.sha256(instruction.encode("utf-8")).hexdigest()
    result["prompt_chars"] = len(instruction)
    route = resolve_route(session, env, session_id)
    result["route"], result["model"] = route["provider"], route["model"]
    result["route_model"] = route["model"]
    result["affinity"] = bool((route.get("headers") or {}).get("x-opencode-session"))

    def attempt(model_name: str, max_tokens: int = EXTRACT_MAX_TOKENS,
                prompt: str | None = None):
        """One billed attempt on `model_name`, through the same route and cache header.

        `prompt` overrides the instruction for the facts-only re-ask (br-gx5.92); the route,
        the cache affinity and the token accounting are unchanged, so the two calls are
        comparable by design.
        """
        call_request = {"model": model_name, "messages": len(messages) + 1,
                        "max_tokens": max_tokens}
        if extractor is None:
            call_route = dict(route, model=model_name)
            fn = lambda: call_model(call_route, messages, prompt or instruction,
                                    max(5.0, budget - elapsed()), max_tokens=max_tokens)
        else:
            fn = lambda: extractor(
                messages + [{"role": "user", "content": prompt or instruction}], call_request)
        return attempt_parts(call_with_budget(fn, max(0.1, budget - elapsed())))

    def unavailable(detail: str):
        # br-gx5.38: deterministic. Record a far retry_at so the session leaves the queue
        # instead of burning a call on every run; the mark never advances.
        result["model_unavailable"] = (detail or "")[:300]
        result["retry_at"] = time.time() + MODEL_UNAVAILABLE_RETRY_S
        result["bytes_hash"] = stamp
        return finish("error", "model_unavailable")

    try:
        text, usage, finish_reason = attempt(route["model"], effective_max_tokens())
    except SweepError as exc:
        if not (is_model_unavailable(str(exc)) or is_proxied_upstream_400(str(exc), route)):
            return finish("error", str(exc))
        fallback = fallback_model(env)
        if not fallback or fallback == route["model"]:
            return unavailable(str(exc))
        # The plan no longer serves the session's model. Retry ONCE on the configured
        # extraction model: no cache affinity, but the facts are still there. A second
        # model-not-included answer is deterministic too — skip, never loop.
        result["fallback_model"] = fallback
        try:
            text, usage, finish_reason = attempt(fallback, effective_max_tokens())
        except SweepError as exc2:
            if not is_model_unavailable(str(exc2)):
                return finish("error", str(exc2))
            return unavailable(str(exc2))
        result["model"] = fallback
        result["route"] = f"{route['provider']}+fallback"
    except Exception as exc:  # an injected extractor that blew up
        return finish("error", f"provider:{type(exc).__name__}")
    result["provider_calls"] = 1
    result["max_tokens"] = effective_max_tokens()
    result["finish_reason"] = result["finish_reason_first"] = finish_reason
    result.update(parse_usage(usage))
    # br-gx5.42: `finish_reason == "length"` means the reply was cut at the cap — the old
    # 1200 hid this and half the sweeps lost their tail in silence. One retry with more
    # room, same prompt; keep whichever reply parses more facts. Both calls are billed, so
    # both usages are summed into the manifest rather than pretending one was free.
    if finish_reason == "length" and elapsed() < budget:
        first_text, first_usage = text, usage
        try:
            text2, usage2, finish2 = attempt(result["model"], effective_max_tokens(retry=True))
        except SweepError as exc:
            result["truncated_retry"] = True
            result["retry_error"] = str(exc)[:200]
        else:
            result["provider_calls"] = 2
            result["truncated_retry"] = True
            result["retry_max_tokens"] = effective_max_tokens(retry=True)
            result["finish_reason_retry"] = finish2
            result.update(_sum_usage(parse_usage(first_usage), parse_usage(usage2)))
            n_first = sum(1 for f in parse_facts(first_text) if not f.get("malformed"))
            n_second = sum(1 for f in parse_facts(text2) if not f.get("malformed"))
            # br-gx5.134.10: provenance is part of the format contract, not a nice-to-have.
            # A larger retry that ignores `:: quote @ msg_index` must not outrank a shorter
            # reply that carries it (measured: a 79-line retry with 1 quote beat a 37-line
            # all-quoted reply and dropped compliance to 1%).
            def _quote_rate(text: str) -> float:
                rows = [f for f in parse_facts(text) if not f.get("malformed")]
                if not rows:
                    return 1.0
                return sum(1 for f in rows if f.get("quote")) / len(rows)

            first_rate, second_rate = _quote_rate(first_text), _quote_rate(text2)
            if second_rate >= 0.95 and first_rate < 0.95:
                take_second = True
            elif first_rate >= 0.95 and second_rate < 0.95:
                take_second = False
            else:
                # More facts wins; on a tie prefer a reply that was NOT cut (so a partial but
                # complete-looking first tail never beats an untruncated retry).
                take_second = (n_second > n_first
                               or (n_second == n_first and finish2 not in ("length", "")))
            if take_second:
                text = text2
                result["finish_reason"] = finish2
    # br-gx5.39: what we said we would send, and the provider's own count for the same
    # request. est_error > 1 means the estimate was low; it is the measured correction the
    # next window (and any future calibration) can use.
    result["est_tokens"] = int(result.get("window_tokens") or 0) + _text_tokens(instruction)
    if result.get("prompt_tokens") and result["est_tokens"]:
        result["est_error"] = round(float(result["prompt_tokens"]) / result["est_tokens"], 3)
    if elapsed() > budget and not result.get("truncated_retry"):
        # The retry was already budget-gated; once a paid reply is in hand, discarding it
        # would throw away exactly the facts this fix exists to keep.
        return finish("error", "budget_exceeded")

    # ---- filter AFTER parsing (never before: the prompt stays the v1 one)
    deny = load_word_list(env["deny"])
    allow = load_word_list(env["allow"])
    parsed = parse_facts(text)
    result["parsed_candidates"] = sum(1 for f in parsed if not f.get("malformed"))
    result["attempts"] = 1

    # br-gx5.92: exactly ONE extra paid attempt, only for the one shape a re-ask can fix — the
    # reply was COMPLETE (finish_reason neither "length" nor empty) and carried no candidate at
    # all. A filter verdict would answer identically, and `length` already spent its second call
    # in truncated_retry. The re-ask is a DIFFERENT request (facts-only), and its hash is recorded
    # so the two prompts are distinguishable afterwards.
    prior_attempts = int(((state.get("sessions") or {}).get(session_id) or {}).get("attempts") or 0)
    if (result["parsed_candidates"] == 0
            and result.get("provider_calls") == 1
            and prior_attempts == 0
            and result.get("finish_reason") not in ("length", "")
            and elapsed() < budget):
        retry_prompt = instruction + RETRY_PROMPT_SUFFIX
        result["retry_prompt_sha256"] = hashlib.sha256(
            retry_prompt.encode("utf-8", "replace")).hexdigest()
        try:
            text2, usage2, finish2 = attempt(result["model"], EXTRACT_MAX_TOKENS,
                                             prompt=retry_prompt)
        except SweepError as exc:
            result["retry_error"] = str(exc)[:200]
        else:
            result["provider_calls"] = 2
            result["attempts"] = 2
            result["finish_reason_retry"] = finish2
            result.update(_sum_usage(parse_usage(usage), parse_usage(usage2)))
            text = text2
            result["finish_reason"] = finish2
            parsed = parse_facts(text)
            result["parsed_candidates"] = sum(1 for f in parsed if not f.get("malformed"))
    parseable = [f for f in parsed if not f.get("malformed")]
    result["no_quote"] = sum(1 for f in parseable if f.get("no_quote"))
    result["quoted_facts"] = len(parseable) - result["no_quote"]
    # br-gx5.46: a reply that yields no fact LINE at all is otherwise invisible — the manifest
    # shows parsed=0 and an empty drops histogram, so a rambling model and a broken parser look
    # identical. Keep a bounded copy whenever the reply produced nothing or was cut off.
    if not result["parsed_candidates"] or result.get("finish_reason") == "length":
        result["reply_chars"] = len(text or "")
        result["reply_head"] = (text or "")[:REPLY_HEAD_CHARS]
    rehomed: dict[str, int] = {}
    sanitized_stats: dict = {}
    prose_rehomed: dict = {}
    source_fields = _source_formats().source_format_fields(transcript or evidence)
    kept, drops = _filter_facts(parsed, declared, allow, deny, rehomed=rehomed,
                                sanitized=sanitized_stats, prose_rehomed=prose_rehomed,
                                table_cells=table_cell_objects(transcript),
                                source_fields=source_fields)
    result["source_format_coverage"] = _source_formats().coverage(transcript or evidence)
    # br-gx5.134.25/.32: one row per (session, subject, relation, object). Reported as its own
    # bucket so a collapsed candidate never reads as a fact and never disappears silently.
    kept, duplicate_rows = dedupe_kept(kept)
    if duplicate_rows:
        result["duplicate_facts"] = len(duplicate_rows)
        result["duplicate_rows"] = [{"line": f.get("line", ""),
                                     "subject": f.get("subject", ""),
                                     "relation": f.get("relation", ""),
                                     "object": f.get("object", "")}
                                    for f in duplicate_rows][:DUPLICATE_ROWS_KEPT]
        result["drops"].extend({"line": f.get("line", ""), "reason": "duplicate_fact",
                                "subject": f.get("subject", ""),
                                "relation": f.get("relation", ""),
                                "object": f.get("object", "")}
                               for f in duplicate_rows)
    result["rehomed_relation"] = dict(sorted(rehomed.items()))
    result["sanitized_punctuation"] = int(sanitized_stats.get("facts", 0))
    result["sanitized"] = list(sanitized_stats.get("rows") or [])
    result["rehomed_prose"] = int(prose_rehomed.get("facts", 0))
    result["rehomed_prose_rows"] = list(prose_rehomed.get("rows") or [])
    result["drops"].extend(drops)

    # br-gx5.5 follow-up: two mechanical gates before anything reaches the store. Counted, so a
    # manifest shows what was refused and why; LEMMALOG_GATES=off restores the ungated path.
    # br-gx5.134.27: the gate must see the WHOLE session. It used to search only the extraction
    # window (the tail), so a fact whose evidence sat earlier was refused as
    # object_not_in_transcript - 77 of 105 measured false drops were this, not a bad rule.
    kept, gate_rejects, gate_rows = apply_gates(kept, transcript or evidence)
    if gate_rejects:
        result["gate_rejects"] = dict(sorted(gate_rejects.items()))
        result["drops"].extend({"line": f.get("line", ""), "reason": f["reason"],
                                "subject": f.get("subject", ""), "relation": f.get("relation", ""),
                                "object": f.get("object", ""), "ts": None} for f in gate_rows)

    if not kept:
        if not result["parsed_candidates"]:
            return finish("error", "no_facts_parsed")
        return finish("error", "no_facts_kept")

    # ---- group by message timestamp, oldest first: one observe --ts per group
    fallback_ts = _ts_for_message(transcript[-1]) or int(session.get("ended_at") or time.time())
    attributed: list[dict] = []
    refused: list[dict] = []
    for fact in kept:
        ts, how = attribute_ts(fact, evidence, ev_ts, fallback_ts)
        problem = future_ts_problem(ts, msg_ts=ts)
        if problem:
            # br-gx5.2: `observe --ts` sets the store clock, so a future-dated fact freezes
            # its slot until real time catches up. Refuse it here, before the snapshot.
            refused.append(dict(fact, ts=ts, msg_ts=ts,
                                confidence=fact.get("confidence", CONFIDENCE),
                                result="skipped", reason=problem, counted_drop=True))
            result["drops"].append({"line": fact["line"], "reason": problem,
                                    "subject": fact["subject"], "relation": fact["relation"],
                                    "object": fact["object"], "ts": ts})
            continue
        fact["ts"], fact["msg_ts"], fact["ts_source"] = ts, ts, how
        # path + grep-able anchor: the session key, the transcript row and the message
        # timestamp — never a bare line number, which rots (the store still carries
        # `agent/system_prompt.py:763` from a line that has moved).
        fact["source"] = (f"state.db:session={session_id}:msg="
                          f"{_msg_anchor(fact, evidence, ev_rows)}:ts={fact['ts']}")
        # br-gx5.133: keep the supporting span next to the pointer. Without it the citation is
        # only "a row whose text contains the value", which cannot be judged for entailment.
        # br-gx5.134.10: an extractor-supplied quote is its own evidence and must not be
        # replaced by this fallback; find_quote only fills rows that arrived with no quote.
        if not (fact.get("quote") or "").strip():
            fact["quote"] = find_quote(fact, evidence)
            fact["quote_source"] = "derived" if fact["quote"] else "none"
        else:
            fact["quote_source"] = "extractor"
        attributed.append(fact)
    if refused:
        result["future_ts_refused"] = len(refused)
        result["facts"] = list(refused)
    if not attributed:
        # Every surviving fact was dated after now+tolerance: nothing may touch the store,
        # and the session stays eligible so a later run can write it once the date arrives.
        return finish("error", "future_ts_refused")
    groups: dict[int, list[dict]] = {}
    for fact in attributed:
        groups.setdefault(fact["ts"], []).append(fact)
    result["ts_groups"] = len(groups)
    groups, below_confidence = drop_below_confidence(groups, policy["min_confidence"])
    for fact in below_confidence:
        result["drops"].append({"line": fact.get("line", ""),
                                "reason": "below_min_confidence",
                                "subject": fact.get("subject", ""),
                                "relation": fact.get("relation", ""),
                                "object": fact.get("object", "")})
        result["facts"].append(dict(fact, result="skipped",
                                    reason="below_min_confidence",
                                    confidence=fact.get("confidence", CONFIDENCE),
                                    counted_drop=True))
    if below_confidence:
        result["below_min_confidence"] = len(below_confidence)
    # br-gx5.134.18: the contract verdict for every fact that passed the gate and the
    # confidence floor. Written BEFORE the store so a failed verdict write cannot leave
    # an unverdictable fact in it (fail closed); the manifest and the hook log also carry
    # the counts and the ledger path.
    admitted = [f for ts in sorted(groups) for f in groups[ts]]
    result["axes"] = axes_histogram(admitted)
    result["axes_ledger"] = str(axes_ledger_path(env))
    if dry_run:
        result["facts"] = [dict(f, result="dry_run") for f in attributed] + refused
        result["bytes_hash"] = stamp
        # What a real run would write (after min_confidence), reported apart from facts_written
        # so the preview is informative and `facts_written` stays truthful (nothing written).
        result["facts_would_write"] = sum(len(items) for items in groups.values())
        return finish("dry_run", "", record=False)
    if admitted:
        try:
            result["axes_ledger_rows"] = record_axes(env, session_id, "end_session", admitted)
        except OSError as exc:
            result.setdefault("warnings", []).append(
                f"axes_ledger_write_failed:{type(exc).__name__}")
            return finish("error", "axes_ledger_failed")

    if policy["write_mode"] == "propose" or policy["writes_require_approval"]:
        count = propose_groups(env, groups)
        result["facts"] = [dict(f, result="proposed") for items in groups.values()
                           for f in items] + refused
        result["facts_written"] = 0
        result["proposed"] = count
        result["write_mode"] = "propose"
        return finish("ok", "propose_mode")

    # ---- snapshot the store, then write. The lock is held for the COPY only.
    #
    # The engine now takes `<store>.lock` itself around every load-modify-save (store.rs
    # ::StoreLock, same path the fork's import/export scripts use). Holding our own flock
    # across the `observe` subprocess therefore deadlocks: the child waits 20 s on a lock
    # its parent holds and then fails "held by another lemmalog writer". So the batch is
    # serialized by the engine's lock (one observe per group is atomic), and ours covers
    # exactly the pre-batch image, which is the only thing a restore can rely on.
    env["dir"].mkdir(parents=True, exist_ok=True)
    result["snapshots_pruned"] = len(prune_snapshots(env["dir"]))
    (env["dir"] / "manifests").mkdir(parents=True, exist_ok=True)
    lock = _acquire_lock(env)
    if lock is None:
        return finish("error", "locked")
    snapshot = env["dir"] / f"{session_id}.snap"
    try:
        try:
            open_edges(env["store"], env)  # fail before the snapshot if the store is unreadable
        except SweepError as exc:
            return finish("error", f"store:{exc}")
        if env["store"].exists():
            _copy_0600(env["store"], snapshot)
            result["snapshot"] = str(snapshot)
        open_map = open_edges(env["store"], env)
    finally:
        lock.close()

    written = 0  # from the CLI report per group: added+updated, never a prediction
    for ts in sorted(groups):
        if elapsed() > budget:
            result["facts"].extend(dict(f, result="skipped", reason="budget_exceeded")
                                   for f in groups[ts] if "result" not in f)
            return finish("error", "budget_exceeded")
        # br-gx5.2, second line of defence: this is the exact call that sets the store
        # clock. If the wall clock stepped backwards after the filter pass, the group
        # is refused here instead of freezing its slot.
        guard = future_ts_problem(ts, None, now=time.time())
        if guard:
            result["facts"].extend(dict(f, result="skipped", reason=guard,
                                        confidence=f.get("confidence", CONFIDENCE), ts=ts)
                                   for f in groups[ts])
            continue
        batch, per_fact = [], []
        seen_multi: set[tuple[str, str, str]] = set()
        # br-gx5.134.34: one observe call applies its lines in order at one `--ts`, so
        # a same-timestamp group can carry an old then a new value for one functional
        # slot. Keep that order: the engine closes each earlier value and leaves the
        # newest current. `slot_objs` is the simulated set of open objects per slot
        # (the pre-group open rows, then each line already queued in this batch).
        slot_objs: dict[tuple[str, str], set[str]] = {}
        for fact in groups[ts]:
            slot = (fact["subject"], fact["relation"])
            open_rows = open_map.get(slot) or []
            newest = max(open_rows or [(None, -1)], key=lambda t: t[1])
            if not relation_verdict(fact["relation"], declared)[0]:
                # A multi-valued relation (`note`, br-gx5.32) never closes a sibling:
                # every distinct object is its own edge, so an older or same-ts object is
                # not a conflict. The engine reports an identical open fact as `noop`.
                pair = (fact["subject"], fact["relation"], fact["object"])
                if pair in seen_multi or any(obj == fact["object"] for obj, _vf in open_rows):
                    per_fact.append((fact, "noop", ""))
                    batch.append(fact)
                    continue
                seen_multi.add(pair)
                batch.append(fact)
                per_fact.append((fact, "added", ""))
                continue
            if ts < newest[1]:
                per_fact.append((fact, "skipped", "older_than_open_edge"))
                continue
            state = slot_objs.setdefault(
                slot, {obj for obj, vf in open_rows if vf <= ts})
            if fact["object"] in state:
                # already open (or repeated in this batch): engine answers noop; send it so
                # the reported count and the store's own report agree.
                per_fact.append((fact, "noop", ""))
                batch.append(fact)
                continue
            kind = "updated" if state else "added"
            state.clear()
            state.add(fact["object"])
            batch.append(fact)
            per_fact.append((fact, kind, ""))
        if batch:
            ok, counts, dropped_by_line, error = observe_batch(env, ts, batch)
            if not ok:
                for fact, _kind, _ in per_fact:
                    result["facts"].append(dict(fact, result="failed", detail=error))
                return finish("error", "observe_failed")
            report = (f"added={counts['added']} updated={counts['updated']}"
                      f" noop={counts['noop']} escalations={counts['escalations']}")
            rows = []
            for fact, kind, reason in per_fact:
                row = dict(fact, confidence=fact.get("confidence", CONFIDENCE),
                           ts=ts, msg_ts=ts, group_report=report)
                if reason:
                    row.update(result="skipped", reason=reason)
                elif fact["line"].strip() in dropped_by_line:
                    # the store refused the line; never report it as written
                    row.update(result="dropped", reason="store:" + dropped_by_line[fact["line"].strip()])
                else:
                    row["result"] = kind
                rows.append(row)
            claimed = len({str(r.get("line", "")).strip() for r in rows
                           if r["result"] in ("added", "updated", "noop")})
            observed = counts["added"] + counts["updated"] + counts["noop"]
            if claimed != observed:
                for row in rows:
                    if row["result"] in ("added", "updated", "noop"):
                        row["result"] = "unknown"
                result.setdefault("warnings", []).append(
                    f"report_mismatch ts={ts} claimed={claimed} observed={observed}")
            written += counts["added"] + counts["updated"]
            result["facts"].extend(rows)
            open_map = open_edges(env["store"], env)
        else:
            for fact, kind, reason in per_fact:
                result["facts"].append(dict(fact, result="skipped", reason=reason,
                                            confidence=fact.get("confidence", CONFIDENCE), ts=ts))
    # `written` accumulated the store's own added+updated counts per group: a predicted
    # kind is a guess, the CLI report is the store answering.
    result["facts_written"] = written
    for f in result["facts"]:
        if f.get("counted_drop"):
            continue  # already in drops from the timestamp refusal
        if f.get("result") in ("skipped", "dropped", "unknown"):
            result["drops"].append({"line": f.get("line", ""),
                                    "reason": f.get("reason") or f.get("result", "")})
    result["bytes_hash"] = stamp

    if result["facts_written"] == 0:
        # A processed session that produced nothing durable is a legitimate no-op (an
        # already-current value, an older value refused, a failed batch): record it so the
        # hook does not re-sweep it every session, and say so.
        return finish("ok", "no_new_edges")
    return finish("ok", "")




REVIEW_INSTRUCTION = """You are the reviewer of extracted facts before they are stored. Judge every candidate below.

Each candidate is shown as its fact line followed by the extractor's QUOTE (the verbatim evidence the
extractor read, with its message index). Use that QUOTE as the evidence; consult the conversation
only when no quote is supplied.

Ask these four questions, in this order, for every candidate:
1. Does the quote contain the fact's object? If the quote does not contain the object verbatim, DROP.
2. Is the quote's subject the fact's subject? A quote about a different subject, or a generic stand-in
   (host, user, system, server), does not support this subject: DROP.
3. Is the value durable (config, declaration, version, path, commit, port assignment) or a passing
   observation (pid, uptime, count, health/status probe, transient state)? Passing state: DROP.
4. Is this a key-name-only twin of a value fact in the same batch (same subject and a key=value or
   value twin for that key)? If so DROP it — the value fact carries both key and value.

DROP a line also when:
- its value is only a code default (an os.environ/argparse/fallback default, a source literal, or a
  config default read from code) and was never stated in the conversation: answer CODE_ONLY instead
  of KEEP or DROP, so it is routed to code_only rather than silently deleted;
- its object carries its own hedge or qualifier ("unconfirmed", "estimate", "probably", "likely",
  "maybe", "TBD") — a guess is not a stated value, even when the turn says it;
- it is a paraphrase of the summary rather than a value the turns state.

KEEP a line when the conversation states that value for that subject, even if the wording differs.

Reply one line per input candidate, in the same order, exactly one of:
KEEP <the original fact line>
DROP <the original fact line> :: <short reason>
CODE_ONLY <the original fact line> :: <short reason>
No other text, no numbering, no markdown."""


def parse_review_verdicts(text: str) -> dict[str, tuple[bool, str]]:
    """line -> (keep, reason). Parses KEEP/DROP/CODE_ONLY; missing lines are NOT keeps.

    `CODE_ONLY <line> :: reason` (R1, br-gx5.134.11) is a third outcome routed apart from
    a plain DROP: it returns ``(False, "code_only[:: reason]")`` so callers can count it.
    br-gx5.134.18: callers MUST apply this map fail-closed through `apply_review_veto`;
    previously `verdicts.get(line, (True, ""))` silently kept every unverdicted line.
    """
    out: dict[str, tuple[bool, str]] = {}
    for raw in (text or "").splitlines():
        line = raw.strip().strip("`")
        if not line:
            continue
        m = re.match(r"^(KEEP|DROP|CODE_ONLY)\s+(.+)$", line, re.I)
        if not m:
            continue
        verdict, rest = m.group(1).upper(), m.group(2).strip()
        # The reason is separated by ` :: `; a fact line may itself carry the extractor's
        # `:: quote @ msg_index` suffix, so split on the LAST separator (the reason is short,
        # the quote lives inside the line the reviewer echoes).
        fact_line, sep, reason = rest.rpartition(" :: ")
        if not sep:
            fact_line, reason = rest, ""
        fact_line, reason = fact_line.strip(), reason.strip()
        if verdict == "CODE_ONLY":
            out[fact_line] = (False, ("code_only" + (f": {reason}" if reason else ""))[:120])
        else:
            out[fact_line] = (verdict == "KEEP", reason[:120])
    return out


def apply_review_veto(text: str, verdicts: dict[str, tuple[bool, str]],
                      aliases: dict[str, str] | None = None) -> tuple[str, dict]:
    """Fail-closed reviewer veto (br-gx5.134.18): only an explicit KEEP keeps a line.

    `verdicts.get(line, (True, ""))` was the old fail-open default: a missing verdict from
    an unparsed/partial review silently kept the candidate. Here a missing verdict is a
    DROP (`reason: "no_verdict"`), CODE_ONLY routes out separately, and only `keep=True`
    survives. `aliases` maps a raw extractor line to the body line the reviewer was shown.

    Returns (kept_text, info) with info {kept, dropped, code_only, no_verdict, drops}.
    """
    kept: list[str] = []
    drops: list[dict] = []
    code_only = 0
    no_verdict = 0
    for raw in (text or "").splitlines():
        key = raw.strip().strip("`")
        if not key:
            continue
        verdict = verdicts.get(key)
        if verdict is None and aliases:
            alias = aliases.get(key)
            if alias is not None:
                verdict = verdicts.get(str(alias).strip().strip("`"))
        if verdict is None:
            no_verdict += 1
            drops.append({"line": key[:300], "reason": "no_verdict"})
            continue
        if not verdict[0]:
            reason = str(verdict[1] or "")
            if reason.startswith("code_only"):
                code_only += 1
                continue
            drops.append({"line": key[:300], "reason": reason[:120]})
            continue
        kept.append(raw)
    return "\n".join(kept), {
        "kept": len(kept), "dropped": len(drops), "code_only": code_only,
        "no_verdict": no_verdict, "drops": drops,
    }


def parse_observe_report(stdout: str) -> tuple[dict, list[tuple[str, str]]]:
    """`added=.. updated=.. noop=.. escalations=..` plus the store's own drop lines.

    The CLI prints at most five `dropped: LINE (reason)` rows, so a large silent-drop group
    cannot be fully attributed; the caller cross-checks the totals and refuses to claim a
    fact the store did not take (found live: a comma in an object is dropped by the store
    validator with no other trace).
    """
    counts = {"added": 0, "updated": 0, "noop": 0, "escalations": 0, "suppressed": 0}
    dropped: list[tuple[str, str]] = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        m = re.match(r"added=(\d+) updated=(\d+) noop=(\d+) escalations=(\d+)"
                     r"(?: suppressed=(\d+))?", line)
        if m:
            counts = {"added": int(m.group(1)), "updated": int(m.group(2)),
                      "noop": int(m.group(3)), "escalations": int(m.group(4)),
                      "suppressed": int(m.group(5) or 0)}
        elif line.startswith("dropped:"):
            body = line[len("dropped:"):].strip()
            if body.endswith(")") and " (" in body:
                text, reason = body.rsplit(" (", 1)
                dropped.append((text.strip(), reason[:-1].strip()))
    return counts, dropped


#: A supporting quote is a VERBATIM sentence from the transcript, bounded because a quote is
#: evidence a reader has to be able to check, not a paragraph. br-gx5.133: the object-derived
#: anchor alone cannot support an entailment audit (the cited row is chosen because it repeats
#: the value), so the extractor's output must be backed by a span that states the fact.
QUOTE_MAX_CHARS = 400
QUOTE_MIN_CHARS = 25
QUOTE_WINDOW_PAD = 200


def _sentences_of(text: str) -> list[str]:
    """Split into sentence-ish spans: newline first, then `.`/`!`/`?` past a 40-char floor.

    A terminator only counts when whitespace (or the end) follows it: filesystem paths and
    dotted names are full of periods, and splitting at `.snap` produced two spans neither of
    which carried the object (caught by the test that lives with this code).
    """
    out: list[str] = []
    for block in (text or "").splitlines():
        block = block.strip()
        if not block:
            continue
        start = 0
        for i, ch in enumerate(block):
            if (ch in ".!?" and len(block) - start >= 40
                    and (i + 1 == len(block) or block[i + 1].isspace())):
                out.append(block[start:i + 1].strip())
                start = i + 1
        tail = block[start:].strip()
        if tail:
            out.append(tail)
    return out


def find_quote(fact: dict, messages: list[dict]) -> str:
    """Verbatim sentence stating the fact: object AND subject in one sentence wins.

    Returns "" rather than a guess when no sentence carries the object; the caller stores the
    absence, which is exactly what an audit needs to see (br-gx5.133).
    """
    obj = (fact.get("object") or "").strip()
    if not obj:
        return ""
    want_obj = obj.lower()
    want_subj = (fact.get("subject") or "").strip().lower()
    best, best_score = "", -1
    for msg in messages:
        content = msg.get("content")
        if not isinstance(content, str) or want_obj not in content.lower():
            continue
        for sent in _sentences_of(content):
            low = sent.lower()
            # A bare token is a mention, not a statement: "SKILL.md" on its own cannot
            # support `user --status--> SKILL.md`. Evidence needs a sentence around it.
            if want_obj not in low or not (QUOTE_MIN_CHARS <= len(sent) <= QUOTE_MAX_CHARS):
                continue
            score = 2 if (want_subj and want_subj in low) else 1
            if score > best_score:
                best, best_score = sent, score
                if score == 2:
                    return best
    if best:
        return best
    # Fallback for table rows and JSON-escaped tool output: no sentence carries the object
    # (lines longer than the cap, or values inside a row), but a VERBATIM window around the
    # object still is evidence a reader can check. Measured: 53 of 231 empty quotes on real
    # sessions were exactly this; the other 178 values occur nowhere in the transcript at all
    # and must stay unquoted — that absence is the signal, not a defect to paper over.
    for msg in messages:
        content = msg.get("content")
        if not isinstance(content, str) or len(content) <= QUOTE_MAX_CHARS:
            # A short message whose "sentence" is just the token (a listing line) is a mention,
            # never evidence: the window fallback exists for long rows, not for bare tokens.
            continue
        i = content.lower().find(want_obj)
        if i < 0:
            continue
        start = max(0, i - QUOTE_WINDOW_PAD)
        end = min(len(content), i + len(obj) + QUOTE_WINDOW_PAD)
        if start > 0:
            j = content.find(" ", start)
            if 0 <= j < i:
                start = j + 1
        if end < len(content):
            j = content.rfind(" ", i + len(obj), end)
            if j > i:
                end = j
        span = content[start:end].strip()
        if len(span) < QUOTE_MIN_CHARS:
            # Snapping to word boundaries can collapse the window onto a couple of words;
            # keep the padded (still verbatim) window instead of dropping the evidence.
            span = content[max(0, i - QUOTE_WINDOW_PAD):
                           min(len(content), i + len(obj) + QUOTE_WINDOW_PAD)].strip()
        if len(span) >= QUOTE_MIN_CHARS:
            if want_subj and want_subj in span.lower():
                return span
            if not best:
                best = span
        if best:
            return best
    return best


def _msg_anchor(fact: dict, messages: list[dict], row_ids: list) -> str:
    """Grep-able anchor: the message row whose text carries the value (never a line number)."""
    needle = (fact.get("object") or "").strip().lower()
    if needle:
        for idx, msg in enumerate(messages):
            content = msg.get("content")
            if isinstance(content, str) and needle in content.lower():
                row_id = row_ids[idx] if idx < len(row_ids) else None
                return f"{row_id}" if row_id else f"ts-{fact.get('ts')}"
    return "session-end"


def _transcript_hash(transcript: list[dict]) -> str:
    import hashlib

    h = hashlib.sha256()
    for row in transcript:
        h.update(str(row.get("id")).encode())
        h.update(str(row.get("role")).encode())
        h.update(str(row.get("timestamp")).encode())
        h.update(str(len(row.get("content") or "")).encode())
    return h.hexdigest()[:32]


# ------------------------------------------------------------------------ files and locks
def _copy_0600(src: Path, dst: Path) -> None:
    data = Path(src).read_bytes()
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(dst, 0o600)


def _acquire_lock(env: dict):
    """flock on `<store>.lock` — the same file the engine and import/export take (P4).

    Held only for the pre-batch snapshot: the engine locks this path itself for every
    write, so holding it across `observe` would deadlock the child (see run_sweep).
    """
    lock_path = Path(str(env["store"]) + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+")
    deadline = time.monotonic() + LOCK_WAIT_S
    while True:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fh
        except OSError:
            if time.monotonic() > deadline:
                fh.close()
                return None
            time.sleep(0.05)


def _write_manifest(env: dict, session_id: str, result: dict, session: dict,
                    transcript: list[dict], stamp: str) -> None:
    path = env["dir"] / "manifests" / f"{session_id}.json"
    manifest = {
        "session": session_id,
        # br-gx5.23: the outcome travels with the evidence. A no_facts_kept run used to
        # return before the manifest was written, which discarded every drop reason.
        "status": result.get("status"),
        "reason": result.get("reason"),
        "source": result.get("source"),
        "route": result.get("route"),
        "affinity_header": result.get("affinity"),
        "model": result.get("model"),
        # br-gx5.38: the session's own model, the configured model that answered when the
        # provider refused it, and the far retry_at if neither was served.
        "route_model": result.get("route_model"),
        "fallback_model": result.get("fallback_model"),
        "model_unavailable": result.get("model_unavailable"),
        "retry_at": result.get("retry_at", 0.0),
        "started_at": result.get("started_at"),
        "duration_s": round(result.get("duration_s") or 0.0, 3),
        "provider_calls": result.get("provider_calls", 0),
        "prompt_tokens": result.get("prompt_tokens", 0),
        "completion_tokens": result.get("completion_tokens", 0),
        # br-gx5.42: what ended the reply, what the cap was, and whether a length-cut reply
        # got its one bigger retry. completion_tokens == max_tokens is now visible instead
        # of looking like a factless session.
        "finish_reason": result.get("finish_reason", ""),
        "finish_reason_first": result.get("finish_reason_first", ""),
        "finish_reason_retry": result.get("finish_reason_retry"),
        "truncated_retry": bool(result.get("truncated_retry")),
        "retry_error": result.get("retry_error"),
        # br-gx5.92: the facts-only re-ask. `attempts` counts paid CALLS on this hash; the
        # hash names the exact second prompt, so "did the re-ask differ" is auditable.
        "attempts": int(result.get("attempts") or 0),
        "retry_prompt_sha256": result.get("retry_prompt_sha256"),
        "max_tokens": result.get("max_tokens", EXTRACT_MAX_TOKENS),
        "retry_max_tokens": result.get("retry_max_tokens"),
        "cache_read_tokens": result.get("cache_read_tokens", 0),
        "cache_hit_ratio": result.get("cache_hit_ratio", 0.0),
        "usd": result.get("usd", 0.0),
        "prefix_match": result.get("prefix_match"),
        "prefix_fp": result.get("prefix_fp"),
        "prefix_algorithm": "sha256 over [(role, message_fingerprint)] of messages[:base_count]",
        "facts_written": result.get("facts_written", 0),
        "ts_groups": result.get("ts_groups", 0),
        # candidates the model produced (excluding unparseable lines) and the reason
        # histogram over every candidate that did not survive the filter
        "parsed_candidates": result.get("parsed_candidates", 0),
        # br-gx5.134.10 (X1): extractor provenance coverage. quoted_facts = candidates that
        # ended `:: quote @ msg_index`; no_quote = kept-but-unprovenanced candidates.
        "quoted_facts": result.get("quoted_facts", 0),
        "no_quote": result.get("no_quote", 0),
        # br-gx5.134.25: candidates collapsed because the session asserted the same
        # (subject, relation, object) twice. Their own bucket, so they never read as facts.
        "duplicate_facts": result.get("duplicate_facts", 0),
        "duplicate_rows": result.get("duplicate_rows") or [],
        # br-gx5.46: evidence for a reply that parsed to nothing (bounded head + size).
        "reply_chars": result.get("reply_chars"),
        "reply_head": result.get("reply_head"),
        "drops_by_reason": _reason_histogram(result),
        # br-gx5.37: facts that survived ONLY because punctuation was removed, with the
        # before/after of each field. Also in drops_by_reason under the same name: it is
        # the same decision point, reported so a rescue is never a silent rewrite.
        "sanitized_punctuation": result.get("sanitized_punctuation", 0),
        "sanitized": result.get("sanitized", []),
        # br-gx5.32: which narrative status/current_value objects went to `note`, by the
        # relation the model wrote. kept + rehomed == parsed candidates - filter drops.
        "rehomed_relation": result.get("rehomed_relation") or {},
        # br-gx5.40: which 9-12-word prose objects went to `note`, with the full text
        # before the store-bound trim and the stored note after. Also in drops_by_reason
        # under the same name: a re-home is a rescue, never a silent rewrite.
        "rehomed_prose": result.get("rehomed_prose", 0),
        "rehomed_prose_rows": result.get("rehomed_prose_rows", []),
        # br-gx5.134.24: per-source-format delimiter coverage (lines seen in the transcript)
        "source_format_coverage": result.get("source_format_coverage") or {},
        "warnings": result.get("warnings", []),
        "confidence": CONFIDENCE,
        "transcript_hash": stamp,
        "transcript_messages": len(transcript),
        # br-gx5.22: which part of the transcript this call actually carried. 0 = whole.
        # br-gx5.81: and HOW MUCH of it that is — the window is the newest suffix, so 4% is a
        # legitimate reading of a 1.5M-token session and nobody should have to divide to see it.
        "coverage_pct": result.get("coverage_pct"),
        "windowed": bool(result.get("windowed")),
        "window_start": result.get("window_start", 0),
        "window_tokens": result.get("window_tokens", 0),
        "total_tokens": result.get("total_tokens", 0),
        # br-gx5.39: the class-aware estimate of the sent request (window + instruction)
        # and prompt_tokens/estimate, the measured error the next window can be corrected by.
        "est_tokens": result.get("est_tokens", 0),
        "est_error": result.get("est_error"),
        "chars_per_token": {"prose": PROSE_CHARS_PER_TOKEN, "tool": TOOL_CHARS_PER_TOKEN},
        # br-gx5.31: which turn alignment produced the window, and every message cut to fit
        # the hard ceiling (original/kept char counts) — a request that is not the
        # transcript must say so in the manifest alone.
        "alignment": result.get("alignment"),
        "truncated_messages": result.get("truncated_messages", 0),
        "truncated": result.get("truncated", []),
        "truncation_floor_chars": TRUNCATE_FLOOR_CHARS,
        # br-gx5.29: which internal rows the request never carried, by role
        "dropped_roles": result.get("dropped_roles") or {},
        "snapshot": result.get("snapshot", ""),
        "store_bytes": result.get("store_bytes", 0),
        "facts": result.get("facts", []),
        # br-gx5.5 follow-up: why the write gates refused a line, by reason ("gate:...").
        "gate_rejects": result.get("gate_rejects", {}),
        # br-gx5.134.18: the write-time axis verdicts (counts; every facts[] row carries
        # support/binding/durability in-band) and the out-of-band ledger beside the store.
        "axes": result.get("axes", {}),
        "axes_ledger": result.get("axes_ledger", ""),
        "axes_ledger_rows": int(result.get("axes_ledger_rows") or 0),
        "drops": result.get("drops", []),
        # br-gx5.24: exactly what was asked of the extractor. `prompt_subject` is the token
        # the prompt names, `store_subject` the one the store accepts, `prompt_overlay` the
        # literal pairs applied to v1's ALEX rules and `prompt_sha256` the hash of the whole
        # final instruction — an audit can see the delta without re-deriving the prompt.
        "prompt_subject": result.get("prompt_subject"),
        "store_subject": result.get("store_subject"),
        "prompt_overlay": result.get("prompt_overlay", []),
        "prompt_sha256": result.get("prompt_sha256"),
        "prompt_chars": result.get("prompt_chars", 0),
        "extraction_prompt": ("v1 EXT_PREAMBLE (lemmalog-eval/longmemeval/run.py) "
                              "+ subject overlay -> 'user' (br-gx5.24)"
                              + ("" if os.environ.get("LEMMALOG_SUBJECT_RULE", "").strip().lower()
                                 in ("off", "0", "no") else " + subject-specificity rule (br-gx5.52)")),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(manifest, indent=2, sort_keys=True).encode())
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def find_manifest(env: dict, session_id: str) -> Path | None:
    """`manifests/<id>.json`, or the newest one for the literal `latest`."""
    base = Path(env["dir"]) / "manifests"
    if session_id in ("", "latest"):
        files = sorted(base.glob("*.json"), key=lambda p: p.stat().st_mtime) if base.is_dir() else []
        return files[-1] if files else None
    path = base / f"{session_id}.json"
    return path if path.exists() else None


def explain_manifest(manifest: dict, *, limit: int = 3) -> dict:
    """Reason histogram + the first `limit` dropped lines per reason, from a manifest only.

    No model call, no store read: the point of br-gx5.23 is that the evidence of a failed
    sweep outlives the run, so explaining it must cost nothing.
    """
    drops = manifest.get("drops") or []
    histogram = manifest.get("drops_by_reason") or drop_histogram(drops)
    examples: dict[str, list[str]] = {}
    for reason in histogram:
        if reason in ("sanitized_punctuation", "rehomed_prose"):
            # not a drop: the evidence is the pre-rewrite line (br-gx5.37, br-gx5.40)
            key = "sanitized" if reason == "sanitized_punctuation" else "rehomed_prose_rows"
            rows = [r.get("line", "") for r in (manifest.get(key) or [])]
        else:
            rows = [r.get("line", "") for r in drops
                    if (r.get("reason") or "unknown") == reason]
        examples[reason] = rows[:max(0, int(limit))]
    candidates = manifest.get("parsed_candidates")
    if candidates is None:
        candidates = manifest.get("candidates")
    unparseable = histogram.get("unparseable_line", 0)
    return {
        "session": manifest.get("session"),
        "status": manifest.get("status"),
        "reason": manifest.get("reason"),
        "facts_written": manifest.get("facts_written", 0),
        "parsed_candidates": candidates,
        "unparseable": unparseable,
        "drops": len(drops),
        "windowed": manifest.get("windowed"),
        "window_tokens": manifest.get("window_tokens"),
        "total_tokens": manifest.get("total_tokens"),
        "prompt_tokens": manifest.get("prompt_tokens", 0),
        "usd": manifest.get("usd", 0.0),
        # br-gx5.42: a truncated reply is distinguishable from a factless one.
        "finish_reason": manifest.get("finish_reason"),
        "truncated_retry": bool(manifest.get("truncated_retry")),
        "prompt_subject": manifest.get("prompt_subject"),
        "prompt_sha256": manifest.get("prompt_sha256"),
        "histogram": histogram,
        "examples": examples,
    }


def print_explanation(path: Path, report: dict, limit: int) -> None:
    print(f"manifest: {path}")
    print(f"session: {report['session']}")
    status = report["status"] or "?"
    print(f"status: {status}  reason: {report['reason'] or '-'}")
    cand = "?" if report["parsed_candidates"] is None else report["parsed_candidates"]
    print(f"facts_written: {report['facts_written']}  parsed_candidates: {cand}"
          f"  unparseable: {report['unparseable']}  dropped: {report['drops']}"
          f"  prompt_tokens: {report['prompt_tokens']}  usd: {report['usd']:.6f}")
    if report["windowed"] is not None:
        print(f"windowed: {report['windowed']}  window_tokens: {report['window_tokens']}"
              f"  total_tokens: {report['total_tokens']}")
    if report.get("prompt_subject"):
        digest = (report.get("prompt_sha256") or "")[:16]
        print(f"prompt_subject: {report['prompt_subject']}  prompt_sha256: {digest}…")
    if report.get("finish_reason"):
        retried = "  (truncated, retried)" if report.get("truncated_retry") else ""
        print(f"finish_reason: {report['finish_reason']}{retried}")
    if not report["histogram"]:
        print("drops_by_reason: (none — no candidate was rejected)")
        return
    print("drops_by_reason:")
    for reason, count in report["histogram"].items():
        print(f"  {reason:<44} {count}")
    print(f"first {limit} dropped line(s) per reason:")
    for reason, lines in report["examples"].items():
        print(f"  {reason} ({report['histogram'][reason]}):")
        if not lines:
            print("    (line not recorded)")
        for line in lines:
            print(f"    - {line}")


def _read_state(env: dict) -> dict:
    path = env["dir"] / "state.json"
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(env: dict, result: dict, session_id: str) -> None:
    """sweeps/state.json — read by the 20:00 full-system check (P4's liveness tests)."""
    # br-l48fc: a dry run is a preview and never persists anything. Guarding here too heals
    # any direct caller or legacy result that still hands a preview to the state writer.
    if result.get("status") == "dry_run":
        return
    env["dir"].mkdir(parents=True, exist_ok=True)
    state = _read_state(env)
    today = time.strftime("%Y-%m-%d")
    sessions = state.get("sessions") or {}
    skips = dict(state.get("skips_by_source") or {})
    if result.get("status") == "skipped" and result.get("source"):
        skips[result["source"]] = int(skips.get(result["source"], 0)) + 1
    if result.get("status") == "ok" and result.get("facts"):
        prev = sessions.get(session_id) or {}
        proposed = int(result.get("proposed") or 0)
        pending_approval = bool(proposed) and not int(result.get("facts_written") or 0)
        sessions[session_id] = {
            "facts": int(prev.get("facts", 0) if prev.get("day") == today else 0)
                     + int(result.get("facts_written", 0)),
            "day": today,
            "started_at": result.get("started_at"),
            "status": result.get("status"),
            # br-gx5.169: the mode that produced this record, the proposal count and its
            # pending-approval status travel with it: a propose run is not a written answer
            # and `_already_swept` must re-sweep it after the policy switches to assert.
            "write_mode": str(result.get("write_mode") or ""),
            "proposed": proposed,
            "pending_approval": pending_approval,
            # A run that BILLED has already produced its best answer for this exact content:
            # re-queueing it pays again and answers the same (br-gx5.60). Retry is for failures
            # that were never charged; `--force` still re-sweeps deliberately. A proposal-only
            # run is not paid-answered because it wrote no edge.
            "paid": bool(result.get("provider_calls")) and not pending_approval,
            "hash": result.get("bytes_hash") or prev.get("hash", ""),
        }
    elif bool(result.get("provider_calls")):
        # br-gx5.85: a run that BILLED and produced nothing is still a paid decision. Until this
        # branch existed it wrote NO record, so _already_swept() returned False and the same
        # bytes were sent again — the `paid` clause was unreachable for exactly the failures it
        # was written for. status/reason/class/attempts make the failure legible to reconcile.
        prev = sessions.get(session_id) or {}
        sessions[session_id] = {
            "facts": int(prev.get("facts", 0) if prev.get("day") == today else 0),
            "day": today,
            "started_at": result.get("started_at"),
            "status": result.get("status") or "error",
            "reason": result.get("reason") or "",
            "class": result.get("reason") or "unknown",
            "write_mode": str(result.get("write_mode") or ""),
            "parsed_candidates": int(result.get("parsed_candidates") or 0),
            "finish_reason": str(result.get("finish_reason") or ""),
            # Paid CALLS, not runs: the facts-only re-ask is the second attempt on the same
            # hash, and the cap must see it (br-gx5.92).
            "attempts": int(prev.get("attempts", 0)) + max(
                1, int(result.get("provider_calls") or 1)),
            "paid": True,
            "hash": result.get("bytes_hash") or prev.get("hash", ""),
        }
    elif result.get("reason") == "model_unavailable":
        # br-gx5.38: neither the session's model nor the fallback is served, so no retry can
        # change the answer. Keep the session record (the mark does not advance) with a far
        # retry_at, which is what keeps the hook from re-billing the same 400 every close.
        prev = sessions.get(session_id) or {}
        sessions[session_id] = {
            "facts": int(prev.get("facts", 0) if prev.get("day") == today else 0),
            "day": today,
            "started_at": result.get("started_at"),
            "status": "skipped",
            "reason": "model_unavailable",
            "hash": result.get("bytes_hash") or prev.get("hash", ""),
            "retry_at": float(result.get("retry_at") or 0.0),
        }
    facts_today = sum(int(v.get("facts", 0)) for v in sessions.values() if v.get("day") == today)
    # Bind sessions BEFORE counting pending: count_pending reads this dict, and computing
    # it from the stale on-disk copy counted the session that was just swept.
    state["sessions"] = sessions
    state["skips_by_source"] = skips
    update: dict = {"facts_today": facts_today}
    if result.get("status") != "skipped":
        # br-l48fc: a refusal (`source_not_allowed`, `empty_transcript`, `already_swept`) is
        # not "the last sweep" — it used to overwrite this marker until a skipped empty
        # session was the only trace in state.json while no real sweep had run for days.
        update["last_sweep"] = {
            "session": session_id,
            "at": result.get("started_at"),
            "status": result.get("status"),
            "reason": result.get("reason"),
            "facts": result.get("facts_written", 0),
            "cache_read_tokens": result.get("cache_read_tokens", 0),
            "prompt_tokens": result.get("prompt_tokens", 0),
            "usd": result.get("usd", 0.0),
            "duration_s": round(result.get("duration_s") or 0.0, 3),
            # br-gx5.22: the window this extraction actually carried (0 = the whole session)
            "coverage_pct": result.get("coverage_pct"),
            "windowed": bool(result.get("windowed")),
            "window_start": result.get("window_start", 0),
            "window_tokens": result.get("window_tokens", 0),
            "total_tokens": result.get("total_tokens", 0),
            # br-gx5.31: an oversized turn was cut to fit, or the alignment reached back
            "alignment": result.get("alignment"),
            "truncated_messages": result.get("truncated_messages", 0),
        }
    state.update(update)
    _write_counts(env, state)


def _write_counts(env: dict, state: dict) -> dict:
    """Refresh the session counts and persist state.json.

    `pending` is the actionable number: sessions that will actually run — inside the
    reconcile pass's floor, above its high-water mark, with no retry backoff. Pre-floor
    history is reported as `skipped` (with `skipped_by_reason`), never as pending; it used
    to inflate pending forever (br-gx5.20 measured 218 against 1 actionable session).
    `eligible` is kept as an alias for the liveness readers.
    """
    counts = pending_counts(env, state)
    state.update({
        "pending": counts["pending"],
        "eligible": counts["eligible"],
        "skipped": counts["skipped"],
        "skipped_by_reason": counts["skipped_by_reason"],
        "bytes": env["store"].stat().st_size if env["store"].exists() else 0,
        "updated_at": time.time(),
    })
    path = env["dir"] / "state.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(state, indent=2, sort_keys=True).encode())
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return counts


CONFIRMATIONS_NAME = "confirmations.json"
CONFIRMATION_CAP = 20000


def _record_confirmations(env: dict, facts: list[dict]) -> None:
    """Record WHEN each fact was last asserted and WHEN each subject was last swept (br-zb8).

    The store cannot answer "is this still true?": re-asserting an identical fact is a `noop`,
    and `asserted_at` deliberately means "when we LEARNED it" (src/agent.rs), so refreshing it
    would destroy the bi-temporal audit trail. This record is the pipeline's own evidence, and
    it is the ONLY thing that separates "old" from "overtaken": a subject swept again whose
    value did not come back. Age alone proves nothing — 70% of the live store predates this
    file, so a missing record must never read as staleness.
    """
    accepted = [f for f in facts if f.get("result") in ("added", "updated", "noop")
                and f.get("subject") and f.get("relation") and f.get("object")]
    if not accepted:
        return
    path = env["dir"] / CONFIRMATIONS_NAME
    data = {}
    try:
        if path.exists():
            data = json.loads(path.read_text())
    except (OSError, ValueError):
        data = {}
    fmap = dict(data.get("facts") or {})
    smap = dict(data.get("subjects") or {})
    now = int(time.time())
    for f in accepted:
        fmap[f"{f['subject']}\t{f['relation']}\t{f['object']}"] = now
        smap[f["subject"]] = now
    if len(fmap) > CONFIRMATION_CAP:  # bound the file; the newest entries are the useful ones
        fmap = dict(sorted(fmap.items(), key=lambda kv: -kv[1])[:CONFIRMATION_CAP])
    payload = {"updated": now, "facts": fmap, "subjects": smap}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(payload, sort_keys=True).encode())
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def refresh_state(env: dict | None = None) -> dict:
    """Rewrite state.json's counts without a sweep result (the reconcile pass calls this).

    A reconcile run that swept nothing used to leave yesterday's numbers in place, so the
    20:00 liveness check read a stale backlog (br-gx5.20).
    """
    env = {**paths(), **(env or {})}
    env["dir"].mkdir(parents=True, exist_ok=True)
    return _write_counts(env, _read_state(env))


#: Appended to the SAME transcript when a complete reply carried no candidate at all
#: (br-gx5.92). A facts-only re-ask, not a tools-enabled retry: the failure this fixes is the
#: model answering in prose because it reached for something other than the fact protocol.
RETRY_PROMPT_SUFFIX = (
    "\n\nIMPORTANT: your previous reply was complete but contained NO fact lines. Reply again "
    "using the fact protocol only — one `subject --relation[confidence]--> object` line per fact, "
    "no prose, no tables, no tool calls. Put your confidence that the transcript states the fact "
    "literally in the brackets, 0.0-1.0 (for example `svc --port[0.9]--> 8080`). If there is "
    "genuinely nothing to record, reply with exactly `NO FACTS`."
)


def _retryable_paid(rec: dict) -> bool:
    """A paid zero-candidate failure that ONE different re-ask may fix (br-gx5.92)."""
    if not rec.get("paid"):
        return False
    if int(rec.get("parsed_candidates") or 0) != 0:
        return False
    if str(rec.get("finish_reason") or "") in ("length", ""):
        return False
    return int(rec.get("attempts") or 0) < 2


def _manifest_transcript_hash(env: dict, session_id: str) -> str:
    """The transcript hash recorded in this session's manifest, or '' (br-gx5.179)."""
    base = (env or {}).get("dir")
    if not base:
        return ""
    path = Path(base) / "manifests" / f"{session_id}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict):
        return ""
    return str(data.get("transcript_hash") or "")


def _already_swept(state: dict, session_id: str, stamp: str,
                   *, manifest_hash: str | None = None,
                   write_mode: str | None = None) -> bool:
    """True when this exact content has already had its answer.

    `status == "ok"` alone is not enough: a run that BILLED and then decided there was nothing
    to keep (`no_facts_parsed`, `no_facts_kept`) is a paid decision, not a transport failure.
    It used to stay eligible and be billed again on every sweep — the same input, the same
    answer, every time (br-gx5.60). A provider failure is never charged, writes no manifest and
    records no `paid`, so it stays retryable; `--force` re-sweeps on purpose.

    br-gx5.179: older paid-error records were written with an empty `hash` even though the
    manifest carries the transcript hash. When the state record's hash is empty, fall back to
    the manifest's `transcript_hash` so a settled answer is not counted eligible forever; the
    paid/non-retryable verdict below still decides whether it is answered.

    br-gx5.169: a record written by one write mode (e.g. `propose`, which wrote candidates
    only) is not an answer for a different mode (`assert`, which writes edges). When both the
    record's mode and the caller's current mode are known and differ, the session is
    eligible again so the switch re-sweeps it.
    """
    rec = (state.get("sessions") or {}).get(session_id) or {}
    if not rec:
        return False
    if rec.get("status") == "dry_run":
        # br-l48fc: a preview is not an answer. Legacy poisoned records heal here instead of
        # hiding the session behind `already_swept` with facts_written=0 forever.
        return False
    recorded = str(rec.get("hash") or "")
    if not recorded and manifest_hash:
        recorded = str(manifest_hash)
    if recorded != stamp:
        return False
    recorded_mode = str(rec.get("write_mode") or "")
    if write_mode and recorded_mode and recorded_mode != str(write_mode):
        return False
    if rec.get("pending_approval") and not recorded_mode and write_mode is None:
        return False  # legacy/caller-less read must not treat a proposal set as written
    if rec.get("status") == "ok":
        return True
    # Paid, but one re-ask is still owed: not answered yet (br-gx5.92). Every other paid
    # failure is an answer, and an unpaid one was never charged.
    return bool(rec.get("paid")) and not _retryable_paid(rec)


def manifest_answer(env: dict, session_id: str, stamp: str) -> bool:
    """The ONE predicate both surfaces use: sweep() and reconcile() (br-gx5.92).

    Reconcile adopted on a manifest-hash match alone, which froze failures as permanently
    answered while the sweep path retried them. A hash match proves a run happened; only
    `_already_swept` says whether it answered. br-gx5.179: a state record with an empty
    hash falls back to the manifest's own transcript hash.
    """
    write_mode = None
    if env and ("store" in env or "hermes_home" in env):
        try:
            write_mode = _effective_write_mode(write_policy(env))
        except Exception:  # noqa: BLE001 — a broken config must not freeze reconcile
            write_mode = None
    return _already_swept(_read_state(env), session_id, stamp,
                          manifest_hash=_manifest_transcript_hash(env, session_id),
                          write_mode=write_mode)


def _session_retry_at(state: dict, session_id: str) -> float:
    rec = (state.get("sessions") or {}).get(session_id) or {}
    return float(rec.get("retry_at") or 0.0)


def _retry_block(state: dict, session_id: str, now: float | None = None) -> str | None:
    """Why this session must not be sent again yet, or None (br-gx5.38).

    A session whose model the plan no longer serves fails identically until the model or
    the session changes: the provider answers the same 400. `retry_at` keeps it off the
    queue for MODEL_UNAVAILABLE_RETRY_S instead of one billed call per session close.
    """
    rec = (state.get("sessions") or {}).get(session_id) or {}
    if rec.get("reason") != "model_unavailable":
        return None
    if float(rec.get("retry_at") or 0.0) > (time.time() if now is None else float(now)):
        return "model_unavailable"
    return None


HIGH_WATER_NAME = "high-water.json"  # same file lemmalog-reconcile.py marks in


def read_high_water(env: dict) -> dict:
    """The reconcile pass's mark: its `floor_ts` and per-session `max_msg_id`."""
    try:
        data = json.loads((Path(env["dir"]) / HIGH_WATER_NAME).read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _allowed_session_rows(env: dict) -> list:
    """Allowed source, finished, non-empty — with the mark inputs, in one aggregate pass."""
    if not Path(env["db"]).exists():
        return []
    placeholders = ",".join("?" for _ in ALLOWED_SOURCES)
    con = sqlite3.connect(f"file:{env['db']}?mode=ro", uri=True, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            f"select s.id as id, s.source as source, s.started_at as started_at,"
            f" coalesce(max(m.id), 0) as max_msg_id, count(m.id) as messages"
            f" from sessions s left join messages m"
            f" on m.session_id = s.id and m.active = 1"
            f" where s.source in ({placeholders}) and s.ended_at is not null"
            f" group by s.id", tuple(ALLOWED_SOURCES)).fetchall()
    finally:
        con.close()
    return [r for r in rows if int(r["messages"] or 0) > 0]


def eligible_sessions(env: dict) -> list[str]:
    """Sessions the sweep would accept: allowed source, finished, with a transcript."""
    return [r["id"] for r in _allowed_session_rows(env)]


def pending_counts(env: dict, state: dict | None = None) -> dict:
    """{"pending", "eligible", "skipped", "skipped_by_reason"} — actionable vs ignored.

    pending (== eligible): an allowed, finished, non-empty session with no state mark and
    no reconcile high-water mark, started at or after `floor_ts`, and not in retry backoff.
    Those are the sessions a run will actually pick up.

    skipped: the rest of the unfinished history, by reason (`before_floor`, `retry_wait`).
    Pre-floor history must never read as work: 125 live sessions predating the install
    floor looked like a backlog while only a handful were actionable (br-gx5.20).
    """
    state = _read_state(env) if state is None else state
    try:
        write_mode = _effective_write_mode(write_policy(env))
    except Exception:  # noqa: BLE001 — never let a config read break the count
        write_mode = None
    mark = read_high_water(env)
    floor = mark.get("floor_ts")
    marked = mark.get("sessions") or {}
    pending = eligible = 0
    skipped_by_reason: dict[str, int] = {}
    for row in _allowed_session_rows(env):
        sid = row["id"]
        rec = (state.get("sessions") or {}).get(sid) or {}
        if rec:
            # Only a stamped state record can be stale (the transcript may have grown);
            # for everything else this hash check would open the DB once per session.
            try:
                session = read_session(env["db"], sid)
            except SweepError:
                session = None
            if session and _already_swept(state, sid,
                                          _transcript_hash(session.get("messages") or []),
                                          manifest_hash=_manifest_transcript_hash(env, sid),
                                          write_mode=write_mode):
                continue
        max_msg_id = int(row["max_msg_id"] or 0)
        if max_msg_id > 0 and max_msg_id <= int((marked.get(sid) or {}).get("max_msg_id") or 0):
            continue  # the reconcile pass already swept it
        if floor is not None and float(row["started_at"] or 0.0) < float(floor):
            skipped_by_reason["before_floor"] = skipped_by_reason.get("before_floor", 0) + 1
            continue
        if _retry_block(state, sid):
            # br-gx5.38: the model is gone and the fallback failed too; the sweep will skip
            # it until retry_at, so it is not actionable and not pending.
            skipped_by_reason["retry_wait"] = skipped_by_reason.get("retry_wait", 0) + 1
            continue
        pending += 1
        eligible += 1
    return {"pending": pending, "eligible": eligible,
            "skipped": sum(skipped_by_reason.values()),
            "skipped_by_reason": skipped_by_reason}


def count_pending(env: dict, state: dict | None = None) -> int:
    return pending_counts(env, state)["pending"]


def _roles_summary(dropped: dict | None) -> str:
    """`session_meta:2,foo:1` or `-`: the internal rows a request never carried (br-gx5.29)."""
    return ",".join(f"{k}:{v}" for k, v in sorted((dropped or {}).items())) or "-"


def _log(env: dict, result: dict) -> None:
    try:
        env["log"].parent.mkdir(parents=True, exist_ok=True)
        line = (
            f"{time.strftime('%Y-%m-%dT%H:%M:%S')} session={result.get('session')}"
            f" source={result.get('source') or '-'} status={result.get('status')}"
            f" reason={result.get('reason') or '-'} facts={result.get('facts_written', 0)}"
            f" drops={len(result.get('drops') or [])} groups={result.get('ts_groups', 0)}"
            f" calls={result.get('provider_calls', 0)} cache_read={result.get('cache_read_tokens', 0)}"
            f" prompt={result.get('prompt_tokens', 0)} usd={result.get('usd', 0.0):.6f}"
            f" dropped_roles={_roles_summary(result.get('dropped_roles'))}"
            f" prefix_match={result.get('prefix_match')} dur={result.get('duration_s')}s"
            f" pruned={result.get('snapshots_pruned', 0)}\n"
        )
        with open(env["log"], "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass


# ----------------------------------------------------------------------------------- main
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="extract end-of-session facts into lemmalog")
    ap.add_argument("--session")
    ap.add_argument("--hook", action="store_true", help="read the shell-hook payload on stdin")
    ap.add_argument("--hook-file", help="same as --hook, from a file (for the detached child)")
    ap.add_argument("--pending", action="store_true", help="print the eligibility count as JSON")
    ap.add_argument("--apply-proposals", action="store_true",
                    help="validate and observe pending curation/proposals.jsonl rows")
    ap.add_argument("--proposals-dry-run", action="store_true",
                    help="with --apply-proposals: validate only, write nothing")
    ap.add_argument("--proposals-limit", type=int, default=None,
                    help="with --apply-proposals: process at most N pending rows")
    ap.add_argument("--print-reviewer-instruction", action="store_true",
                    help="print the mid-session reviewer instruction and exit")
    ap.add_argument("--explain", metavar="SESSION",
                    help="print the drop-reason histogram of an existing manifest and the "
                         "first N dropped lines per reason; never calls the model "
                         "('latest' = newest manifest)")
    ap.add_argument("--drops-json", metavar="SESSION",
                    help="same as --explain, as JSON")
    ap.add_argument("--explain-limit", type=int, default=3,
                    help="dropped lines to show per reason (default 3)")
    ap.add_argument("--force", action="store_true", help="re-sweep an already-swept session")
    ap.add_argument("--dry-run", action="store_true", help="extract and filter, write nothing")
    ap.add_argument("--budget", type=float, default=DEFAULT_BUDGET_S)
    ap.add_argument("--max-input-tokens", type=int, default=MAX_INPUT_TOKENS,
                    help="hard ceiling; a longer session is swept at its tail window")
    ap.add_argument("--window-tokens", type=int, default=DEFAULT_WINDOW_TOKENS,
                    help="tokens one extraction may carry (most recent turn-aligned window)")
    args = ap.parse_args(argv)

    env = paths()
    if args.explain is not None or args.drops_json is not None:
        as_json = args.drops_json is not None
        wanted = args.drops_json if as_json else args.explain
        path = find_manifest(env, wanted or "")
        if path is None:
            print(f"lemmalog-end-session-factgen: no manifest for session={wanted!r} under "
                  f"{Path(env['dir']) / 'manifests'} (a run that never billed has none)",
                  file=sys.stderr)
            return 2
        try:
            manifest = json.loads(path.read_text())
        except (OSError, ValueError) as exc:
            print(f"lemmalog-end-session-factgen: cannot read {path}: {exc}", file=sys.stderr)
            return 2
        report = explain_manifest(manifest, limit=args.explain_limit)
        if as_json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print_explanation(path, report, args.explain_limit)
        return 0
    if args.pending:
        print(json.dumps(pending_counts(env)))
        return 0
    if args.apply_proposals or args.proposals_dry_run:
        out = apply_proposals(env, dry_run=args.proposals_dry_run,
                              limit=args.proposals_limit)
        print(json.dumps({k: out[k] for k in ("status", "reason", "read", "applied", "noop",
                                              "rejected", "would_apply", "proposed",
                                              "facts_written", "retained", "path")},
                         sort_keys=True))
        return 0 if out["status"] in ("ok", "skipped") else 1
    if args.print_reviewer_instruction:
        print(REVIEW_INSTRUCTION)
        return 0

    session_id = args.session
    platform = None
    payload_file = args.hook_file
    if args.hook or payload_file:
        try:
            text = Path(payload_file).read_text() if payload_file else sys.stdin.read()
        finally:
            if payload_file:
                try:
                    Path(payload_file).unlink()
                except OSError:
                    pass
        fields = hook_fields_from_payload(text)
        session_id = session_id or fields.get("session_id")
        platform = fields.get("platform")
        if not session_id:
            return 0  # not a boundary we sweep; never fail a session close
    if not session_id:
        ap.print_usage(sys.stderr)
        return 2

    try:
        result = run_sweep(session_id, force=args.force, budget=args.budget,
                           max_input_tokens=args.max_input_tokens,
                           window_tokens=args.window_tokens, dry_run=args.dry_run,
                           platform=platform)
    except SweepError as exc:
        print(f"lemmalog-end-session-factgen: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({k: result[k] for k in ("session", "status", "reason", "facts_written",
                                             "facts_would_write",
                                             "provider_calls", "ts_groups", "cache_read_tokens",
                                             "prompt_tokens", "usd", "prefix_match")}))
    return 0 if result["status"] in ("ok", "skipped", "dry_run") else 1


if __name__ == "__main__":
    sys.exit(main())
