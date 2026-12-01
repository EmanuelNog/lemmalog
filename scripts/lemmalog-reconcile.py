#!/usr/bin/env python3
"""lemmalog-reconcile — sweep the sessions the session-end hook never saw (P5, br-gx5.2).

WHY IT EXISTS
  The sweep (P2) runs from `on_session_finalize` through a shell hook. That hook does not
  fire when the process is SIGKILLed, when the gateway's session cache evicts a session
  without finalizing it, or when a session ends on a path that never reaches
  `lifecycle.finalize_session`. Those sessions are finished work that was never mined:
  the facts exist in the transcript and nowhere else. This pass finds them and runs the
  same sweep on them.

HOW IT AVOIDS DOUBLE-COUNTING (the high-water mark)
  NOT by epoch. Epochs are process-local and are not persisted (P3 measured that), so two
  runs cannot agree on one. The mark is a **high-water mark of swept message ids**, which
  `state.db` itself makes monotonic: `messages.id` is INTEGER PRIMARY KEY AUTOINCREMENT,
  global across sessions and ordered with the transcript.

    {"version": 1,
     "floor_ts": 1763500000.0,              sessions started before this are out of scope
     "floor_dropped": {"at": ..., "from": 1763500000.0, "reason": "backfill"},
                                            set by --backfill; floor_ts stays 0 afterwards
     "sessions": {"<session-id>": {"max_msg_id": 4242, "messages": 12, "source": "cli",
                                   "swept_at": 1763600000.0, "status": "ok",
                                   "reason": "", "hash": "...", "facts": 2,
                                   "last_error": "", "error_at": 0, "cooldown_until": 0,
                                   "retry_at": 0}},
     "last_run": {...}, "runs": [... last 20 ...]}

  stored at `<sweep dir>/high-water.json` — beside `manifests/`, the same 0600 file family.
  A session is eligible only when `max(messages.id)` in the session is GREATER than the
  mark recorded the last time it was swept. The mark advances only after a sweep that
  actually processed the session (`ok`, or a deliberate `skipped`), never after an error,
  so a failed extraction is retried on the next run; a `no_new_edges` sweep still marks
  the session, because the hook already pays for it every close otherwise. Two runs over
  the same corpus therefore make zero extraction calls and write zero edges.

  A DETERMINISTIC failure is a different animal (br-gx5.35): the mark cannot advance (the
  session is unanswered), but retrying it every run is how a queue starves. A session whose
  sweep failed for a reason that cannot change on its own — today that is only `session too
  large`, whose message names the 500-char floor — gets `retry_at = now + 24 h` in the same
  record, and `plan()` skips it until then. The run summary counts those as
  `backoff_skipped`, so the backlog behind them is drained by the runs in between.

  A session whose manifest already carries the same transcript hash (the hook swept it,
  this pass never did) is ADOPTED: the mark is advanced from the DB without a provider
  call, so the two channels do not pay for the same session twice.

WHO IS IN SCOPE
  Source allow-list `cli`/`local`/`telegram`, the sweep's own list. `subagent`, `cron` and
  `oneshot` are action logs and 73% of the corpus; a "no value tokens" prune cannot
  exclude them (they are almost entirely paths, ports, counts), so they are excluded by
  source and every skipped source is counted. The list is config-driven
  (`LEMMALOG_RECONCILE_SOURCES=cli,telegram`) but may only NARROW the sweep's list —
  widening it is refused at startup with a message.

NEVER BLOCKS A HUMAN SESSION
  * one instance at a time: a non-blocking flock on `<sweep dir>/reconcile.lock`; a second
    invocation exits 0 immediately with `already_running`;
  * the extraction call happens BEFORE the store lock (inherited from run_sweep), so no
    provider latency is ever held against a writer;
  * if the store lock is busy (`reason == "locked"`) the whole run stops at once
    (`store_busy`) instead of retrying: a live writer owns the store, yield to it;
  * a session that is still open (`ended_at IS NULL`) is out of scope unless its last
    message is older than `--stale-hours` (default 6) — that is the SIGKILL / evicted case,
    and a session that may still be in use is never touched;
  * `os.nice(10)`, a per-session budget (default 60 s) and a whole-run deadline
    (default 240 s).

COST
  One extraction call per session swept, same cap (20) and confidence (0.4) as the sweep —
  both are run_sweep's, not re-implemented here. `--max-sessions` (default 4) bounds a run;
  `--bootstrap-hours` (default 72) keeps the first run from draining a year of backlog.
  `--backfill` drops the recorded floor itself (not only the floor of a fresh mark): the
  mark records `floor_dropped: {at, from, reason}` and keeps `floor_ts: 0`, so a later
  normal run does not silently re-raise a floor an operator removed (br-gx5.28).

USAGE
  lemmalog-reconcile.py [--dry-run] [--max-sessions N] [--budget S] [--deadline S]
                        [--stale-hours H] [--bootstrap-hours H] [--backfill]
                        [--oldest-first] [--session ID] [--status] [--json] [--plain]
                        [--config-gate]

  exit 0: ran (or nothing to do), 1: the run stopped on an error, 2: usage.
"""
from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

HOME = Path.home()


SCRIPTS = HOME / ".hermes" / "scripts"
# The engine was renamed from lemmalog-end-session-factgen.py to lemmalog-factgen-engine.py.
# Keep both resolutions so a deployed box can carry either name during the move.
def _engine_path(scripts: Path = SCRIPTS) -> Path:
    explicit = os.environ.get("LEMMALOG_SWEEP_PY")
    if explicit:
        return Path(explicit)
    for name in ("lemmalog-factgen-engine.py", "lemmalog-end-session-factgen.py"):
        candidate = scripts / name
        if candidate.exists():
            return candidate
    return scripts / "lemmalog-factgen-engine.py"


SWEEP_PY = _engine_path()
MARK_NAME = "high-water.json"
LOCK_NAME = "reconcile.lock"
DEFAULT_MAX_SESSIONS = 4
DEFAULT_BUDGET_S = 60.0
DEFAULT_DEADLINE_S = 240.0
DEFAULT_STALE_HOURS = 6.0
DEFAULT_BOOTSTRAP_HOURS = 72.0
DEFAULT_MAX_INPUT_TOKENS = 60_000
FUTURE_TS_COOLDOWN_S = 6 * 3600.0
# br-gx5.35: a failure that cannot change on its own (an input that cannot fit the floor)
# must not be re-picked at the front of the queue every run. 24 h is the queue control; the
# high-water mark still does not advance, because the session is unanswered.
DETERMINISTIC_RETRY_S = 24 * 3600.0
RUN_HISTORY = 20


class ReconcileError(RuntimeError):
    """A run that must write nothing."""


def _load_sweep():
    """Import the canonical engine script by path (it is a script, not a package)."""
    mod = sys.modules.get("lemmalog_sweep")
    if mod is not None:
        return mod
    if not SWEEP_PY.exists():
        raise ReconcileError(f"no sweep script at {SWEEP_PY}")
    spec = importlib.util.spec_from_file_location("lemmalog_sweep", SWEEP_PY)
    if spec is None or spec.loader is None:  # pragma: no cover - a broken install
        raise ReconcileError(f"cannot import {SWEEP_PY}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lemmalog_sweep"] = mod
    spec.loader.exec_module(mod)
    return mod


# ------------------------------------------------------------------------------- sources
def allowed_sources(sweep) -> tuple[str, ...]:
    """Config-driven, but only able to narrow the sweep's allow-list."""
    raw = os.environ.get("LEMMALOG_RECONCILE_SOURCES", "")
    wanted = tuple(s.strip() for s in raw.split(",") if s.strip()) or tuple(sweep.ALLOWED_SOURCES)
    wide = tuple(s for s in wanted if s not in sweep.ALLOWED_SOURCES)
    if wide:
        raise ReconcileError(
            f"refusing to reconcile sources {wide}: subagent/cron/oneshot are action logs "
            f"(73% of the corpus) and the position is that they are not swept")
    return wanted


# ------------------------------------------------------------------------- high-water mark
def mark_path(env: dict) -> Path:
    return Path(env["dir"]) / MARK_NAME


def read_mark(env: dict) -> dict:
    path = mark_path(env)
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {"version": 1, "sessions": {}, "runs": []}
    if not isinstance(data, dict):
        return {"version": 1, "sessions": {}, "runs": []}
    data.setdefault("version", 1)
    data.setdefault("sessions", {})
    data.setdefault("runs", [])
    return data


def write_mark(env: dict, mark: dict) -> None:
    """Atomic (tmp + rename), 0600, never left half-written for the next run to trust."""
    path = mark_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    mark["updated_at"] = time.time()
    payload = json.dumps(mark, indent=2, sort_keys=True).encode()
    tmp = path.with_suffix(".json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


# -------------------------------------------------------------------------- config gate
def _memory_block(path: Path) -> dict[str, str]:
    """The flat ``memory:`` keys, parsed without a YAML dependency (this script is stdlib-only).

    Reconcile is scheduled by Hermes cron, so its enable switch lives in the same
    ``$HERMES_HOME/config.yaml`` as the rest of the lemmalog switchboard. The value parser is
    deliberately small: booleans are the only shape the gate consumes.
    """
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    out: dict[str, str] = {}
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
            if key.strip():
                out[key.strip()] = value.split(" #", 1)[0].strip().strip("'\"")
    return out


def _truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def config_gate_enabled(home: Path | str | None = None) -> bool:
    """True only when the home's config says this reconcile writer may run.

    ``memory.lemmalog_reconcile_enabled`` is default-off; ``memory.lemmalog_enabled`` remains
    the master switch when present (default true). A missing/unreadable config is off, never
    on: an unattended writer must not start because its gate could not be parsed.
    """
    home = Path(home or os.environ.get("HERMES_HOME") or (HOME / ".hermes")).expanduser()
    memory = _memory_block(home / "config.yaml")
    if "lemmalog_enabled" in memory and not _truthy(memory["lemmalog_enabled"]):
        return False
    return _truthy(memory.get("lemmalog_reconcile_enabled", False))


# ---------------------------------------------------------------------------- candidates
_SQL = """
select s.id                                            as id,
       s.source                                        as source,
       s.started_at                                    as started_at,
       s.ended_at                                      as ended_at,
       coalesce(s.message_count, 0)                    as message_count,
       coalesce(max(m.id), 0)                          as max_msg_id,
       count(m.id)                                     as messages,
       max(m.timestamp)                                as last_ts
from sessions s
left join messages m on m.session_id = s.id and m.active = 1
group by s.id
"""


def candidates(env: dict) -> list[dict]:
    """One aggregate pass over state.db — 0.09 s on the live 2.5 GB / 1046-session DB."""
    db = Path(env["db"])
    if not db.exists():
        raise ReconcileError(f"no state.db at {db}")
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in con.execute(_SQL).fetchall()]
    finally:
        con.close()
    return rows


def manifest_hash(env: dict, session_id: str) -> str | None:
    """The transcript hash the sweep recorded, when a manifest exists for the session."""
    path = Path(env["dir"]) / "manifests" / f"{session_id}.json"
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data.get("transcript_hash") if isinstance(data, dict) else None


def is_deterministic_failure(reason: str | None) -> bool:
    """Can this failure repeat identically on the next run, with no new input?

    br-gx5.35: input that not even the sweep's truncation floor can carry (`session too
    large`, which names the floor) repeats identically next run. br-gx5.38: a retired model is
    deterministic too — the sweep falls back once and, if that also refuses, records
    `model_unavailable`; re-listing it every run only costs a plan slot. A provider 5xx, a
    budget overrun or a store failure may resolve on its own and stays a transient retry.
    """
    reason = str(reason or "")
    return reason.startswith("session too large") or "model_unavailable" in reason


def plan(cands: list[dict], mark: dict, *, sources, now: float, stale_s: float,
         floor_ts: float | None, oldest_first: bool = False) -> tuple[list[dict], dict]:
    """Split the corpus into eligible sessions and counted skips. Pure: no I/O, no spend."""
    sessions = mark.get("sessions") or {}
    eligible: list[dict] = []
    skips_by_reason: dict[str, int] = {}
    skips_by_source: dict[str, int] = {}

    def skip(reason: str, source: str = "") -> None:
        skips_by_reason[reason] = skips_by_reason.get(reason, 0) + 1
        if source:
            skips_by_source[source] = skips_by_source.get(source, 0) + 1

    for cand in cands:
        sid, source = cand["id"], cand.get("source") or ""
        if source not in sources:
            # subagent/cron/oneshot/api_server: action logs, out of scope by position
            skip("source_not_allowed", source)
            continue
        if not cand["messages"]:
            skip("empty_transcript", source)
            continue
        last_ts = float(cand["last_ts"] or cand["started_at"] or 0.0)
        if cand["ended_at"] is None and now - last_ts < stale_s:
            # Still open and recently written: a live session must never be mined mid-turn.
            skip("active_session", source)
            continue
        if floor_ts is not None and float(cand["started_at"] or 0.0) < float(floor_ts):
            skip("before_floor", source)
            continue
        rec = sessions.get(sid) or {}
        if int(cand["max_msg_id"]) <= int(rec.get("max_msg_id") or 0):
            skip("high_water", source)
            continue
        if float(rec.get("cooldown_until") or 0.0) > now:
            skip("cooldown", source)
            continue
        # br-gx5.35: the queue control for a failure that cannot change on its own. The
        # high-water mark deliberately stays put (the session is unanswered); this is what
        # keeps it from consuming a slot at the front of every run for the next 24 h.
        if float(rec.get("retry_at") or 0.0) > now:
            skip("backoff", source)
            continue
        eligible.append(dict(cand, mark=rec))

    # newest first by default: a fact layer's newest values are the ones that matter, and a
    # capped run should spend its budget on them. Deterministic either way.
    eligible.sort(key=lambda c: (int(c["max_msg_id"]), c["id"]), reverse=not oldest_first)
    return eligible, {"reasons": skips_by_reason, "sources": skips_by_source}


# ------------------------------------------------------------------------------ the pass
def _acquire(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(path, "a+")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError:
        fh.close()
        return None


def reconcile(*, extractor=None, env: dict | None = None, max_sessions: int = DEFAULT_MAX_SESSIONS,
              budget: float = DEFAULT_BUDGET_S, deadline: float = DEFAULT_DEADLINE_S,
              stale_hours: float = DEFAULT_STALE_HOURS, bootstrap_hours: float = DEFAULT_BOOTSTRAP_HOURS,
              max_input_tokens: int = DEFAULT_MAX_INPUT_TOKENS, backfill: bool = False,
              oldest_first: bool = False, force: bool = False, dry_run: bool = False,
              session: str | None = None, nice: bool = True, now: float | None = None) -> dict:
    """Find and sweep the sessions the hook missed. Returns a summary dict, never raises
    for an expected condition — the caller is a timer, not a human."""
    sweep = _load_sweep()
    env = {**sweep.paths(), **(env or {})}
    env["dir"] = Path(env["dir"])
    env["store"] = Path(env["store"])
    env["db"] = Path(env["db"])
    now = time.time() if now is None else float(now)
    t0 = time.monotonic()
    summary = {
        "at": now, "status": "ok", "stop": "", "considered": 0, "eligible": 0, "swept": 0,
        "provider_calls": 0, "facts_written": 0, "usd": 0.0, "errors": 0, "adopted": 0,
        "backoff_skipped": 0, "skips_by_reason": {}, "skips_by_source": {}, "results": [],
        "duration_s": 0.0, "dry_run": dry_run, "mark": str(mark_path(env)),
    }

    if nice:
        try:
            os.nice(10)  # a background pass must lose every scheduling race to a session
        except OSError:
            pass

    lock = _acquire(env["dir"] / LOCK_NAME)
    if lock is None:
        summary.update(status="skipped", stop="already_running")
        summary["duration_s"] = round(time.monotonic() - t0, 3)
        return summary
    try:
        mark = read_mark(env)
        dropped_floor = mark.get("floor_dropped") or {}
        if "floor_ts" not in mark:
            # First run: do not drain the whole corpus. Only sessions that started inside
            # the bootstrap window are in scope; --backfill records a floor of 0 instead.
            # A mark whose floor was deliberately dropped starts at 0 too: a later normal
            # run must not silently re-raise a floor an operator removed (br-gx5.28).
            mark["floor_ts"] = (0.0 if (backfill or dropped_floor)
                                else now - float(bootstrap_hours) * 3600.0)
        elif backfill and float(mark.get("floor_ts") or 0.0) > 0.0:
            # br-gx5.28: the floor used to be written only when the mark was created, so an
            # existing high-water.json kept its old floor and --backfill swept nothing
            # (measured: eligible=0, skips={before_floor: 271}). Drop it now and record the
            # drop — the record is what stops a later normal run from re-raising it.
            mark["floor_dropped"] = {"at": now, "from": float(mark["floor_ts"]),
                                     "reason": "backfill"}
            dropped_floor = mark["floor_dropped"]
            mark["floor_ts"] = 0.0
        floor_ts = mark["floor_ts"]
        summary["floor_ts"] = float(floor_ts)
        if dropped_floor:
            summary["floor_dropped"] = dict(dropped_floor)
        stale_s = float(stale_hours) * 3600.0

        cands = candidates(env)
        summary["considered"] = len(cands)
        if session:
            cands = [c for c in cands if c["id"] == session]
            if not cands:
                summary.update(status="error", stop="no_such_session")
                return summary
            # An explicitly named session is always in scope: the caller asked for it.
            floor_ts, stale_s = None, 0.0
        sources = allowed_sources(sweep)
        eligible, skips = plan(cands, mark, sources=sources, now=now,
                               stale_s=stale_s, floor_ts=floor_ts,
                               oldest_first=oldest_first)
        summary["skips_by_reason"] = skips["reasons"]
        summary["skips_by_source"] = skips["sources"]
        summary["backoff_skipped"] = int(skips["reasons"].get("backoff", 0))
        summary["eligible"] = len(eligible)

        swept = 0
        for cand in eligible:
            if swept >= max_sessions:
                summary["stop"] = "max_sessions"
                break
            if time.monotonic() - t0 > deadline:
                summary["stop"] = "deadline"
                break
            sid = cand["id"]
            # A manifest with the same transcript hash means the hook already swept this
            # session; adopt the watermark from the DB without a provider call.
            stamp = sweep._transcript_hash(_messages(env, sid))
            if (not force and manifest_hash(env, sid) == stamp
                    and sweep.manifest_answer(env, sid, stamp)):
                # br-gx5.92: a manifest merely PROVES a run happened, so reconcile asks the
                # SAME predicate the sweep uses instead of the hash alone — one answer, one
                # surface. A retryable paid failure is not adopted; it falls through and gets
                # its one re-ask, with the sweep's own counter.
                    mark["sessions"][sid] = _record(cand, now, status="skipped",
                                                    reason="manifest_present", facts=0, hash=None)
                    summary["adopted"] += 1
                    continue
            if dry_run:
                summary["results"].append({"session": sid, "status": "would_sweep",
                                           "source": cand["source"],
                                           "max_msg_id": cand["max_msg_id"]})
                continue

            res = sweep.run_sweep(sid, extractor=extractor, env=env, force=force,
                                  budget=min(budget, max(1.0, deadline - (time.monotonic() - t0))),
                                  max_input_tokens=max_input_tokens)
            swept += 1
            summary["provider_calls"] += int(res.get("provider_calls") or 0)
            summary["facts_written"] += int(res.get("facts_written") or 0)
            summary["usd"] += float(res.get("usd") or 0.0)
            if res.get("status") == "error":
                summary["errors"] += 1
                _record_failure(mark, cand, res, now)
            else:
                mark["sessions"][sid] = _record(cand, now, status=res.get("status") or "ok",
                                                reason=res.get("reason") or "",
                                                facts=int(res.get("facts_written") or 0),
                                                hash=res.get("bytes_hash"))
            summary["swept"] = swept
            summary["results"].append({
                "session": sid, "source": cand["source"], "status": res.get("status"),
                "reason": res.get("reason"), "facts": res.get("facts_written"),
                "provider_calls": res.get("provider_calls"), "max_msg_id": cand["max_msg_id"],
                "future_ts_refused": res.get("future_ts_refused", 0),
                # br-gx5.31: an oversized turn cut to fit is visible in the run summary too
                "truncated_messages": res.get("truncated_messages", 0),
                "alignment": res.get("alignment"),
            })
            if res.get("reason") == "locked":
                # A live writer owns the store. Stop the whole pass, keep the mark as it is.
                summary["stop"] = "store_busy"
                break
            write_mark(env, mark)  # persist after every session: a killed run loses no mark
        mark["floor_ts"] = floor_ts if floor_ts is not None else mark.get("floor_ts") or 0.0
        if dry_run:
            summary["status"] = "dry_run"
        elif summary["errors"] and not swept:
            summary["status"] = "error"
        summary["duration_s"] = round(time.monotonic() - t0, 3)
        mark["last_run"] = {k: summary[k] for k in (
            "at", "status", "stop", "considered", "eligible", "swept", "provider_calls",
            "facts_written", "usd", "errors", "adopted", "backoff_skipped",
            "skips_by_reason", "skips_by_source", "duration_s")}
        mark["last_run"]["at"] = time.time()
        # br-gx5.28: the effective floor is part of the run record, so a log line alone
        # never has to be trusted about which floor a pass actually used.
        mark["last_run"]["floor_ts"] = float(summary.get("floor_ts") or 0.0)
        mark["runs"] = (list(mark.get("runs") or []) + [mark["last_run"]])[-RUN_HISTORY:]
        write_mark(env, mark)
        if not dry_run:
            # br-gx5.20: state.json is what the 20:00 liveness reader samples, and a run
            # that swept nothing would otherwise leave yesterday's backlog in place.
            try:
                sweep.refresh_state(env)
            except (OSError, ValueError, sqlite3.Error):
                pass  # the mark is the durable record; a stale count is not a reason to fail
        _log(env, summary)
        return summary
    finally:
        lock.close()


def _log(env: dict, summary: dict) -> None:
    """One line per run, in its own file: the sweep log stays sweep-only for P4's parsers."""
    path = Path(os.environ.get("LEMMALOG_RECONCILE_LOG")
                or (HOME / ".hermes/logs/lemmalog-reconcile.log"))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        skips = ",".join(f"{k}:{v}" for k, v in sorted((summary.get("skips_by_reason") or {}).items()))
        sources = ",".join(f"{k}:{v}" for k, v in sorted((summary.get("skips_by_source") or {}).items()))
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(
                f"{time.strftime('%Y-%m-%dT%H:%M:%S')} reconcile status={summary.get('status')}"
                f" stop={summary.get('stop') or '-'} considered={summary.get('considered')}"
                f" eligible={summary.get('eligible')} swept={summary.get('swept')}"
                f" adopted={summary.get('adopted')} facts={summary.get('facts_written')}"
                f" calls={summary.get('provider_calls')} errors={summary.get('errors')}"
                f" backoff_skipped={summary.get('backoff_skipped', 0)}"
                f" usd={float(summary.get('usd') or 0.0):.6f}"
                f" floor={float(summary.get('floor_ts') or 0.0):.0f}"
                f" floor_dropped={summary.get('floor_dropped', {}).get('reason') or '-'}"
                f" skips={skips or '-'} skip_sources={sources or '-'}"
                f" dur={summary.get('duration_s')}s\n")
    except OSError:
        pass


def _messages(env: dict, session_id: str) -> list[dict]:
    """The transcript in the shape `_transcript_hash` reads (ids, roles, ts, lengths)."""
    con = sqlite3.connect(f"file:{env['db']}?mode=ro", uri=True, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            "select id, role, content, timestamp from messages"
            " where session_id = ? and active = 1 order by id", (session_id,)).fetchall()
    finally:
        con.close()
    return [dict(r) for r in rows]


def _record(cand: dict, now: float, *, status: str, reason: str, facts: int,
            hash: str | None) -> dict:
    return {
        "max_msg_id": int(cand["max_msg_id"]),
        "messages": int(cand["messages"]),
        "source": cand.get("source") or "",
        "swept_at": now,
        "status": status,
        "reason": reason,
        "facts": int(facts),
        "hash": hash or "",
        "last_error": "",
        "error_at": 0.0,
        "cooldown_until": 0.0,
        # br-gx5.35: when a deterministic failure may be attempted again (0 = now)
        "retry_at": 0.0,
    }


def _record_failure(mark: dict, cand: dict, res: dict, now: float) -> None:
    """Keep the mark where it was, and remember why — with a cool-off for a future date."""
    sid = cand["id"]
    prev = dict(mark["sessions"].get(sid) or {})
    prev.update({
        # a failure never advances the mark: the writable ids are still unanswered
        "max_msg_id": int(prev.get("max_msg_id") or 0),
        "messages": int(cand["messages"]),
        "source": cand.get("source") or "",
        "status": "error",
        "reason": res.get("reason") or "",
        "last_error": f"{res.get('status')}:{res.get('reason')}",
        "error_at": now,
    })
    if res.get("reason") == "future_ts_refused":
        # The transcript is dated in the future. Re-extracting every run would pay for the
        # same answer until the clock catches up, so it waits.
        prev["cooldown_until"] = now + FUTURE_TS_COOLDOWN_S
    if is_deterministic_failure(res.get("reason")):
        # br-gx5.35: input that cannot fit the floor will fail identically next run. Leave
        # the mark alone (not swept) but put the session on a long backoff, or it consumes a
        # slot at the front of every run and the backlog behind it never drains.
        prev["retry_at"] = now + DETERMINISTIC_RETRY_S
    mark["sessions"][sid] = prev


# ----------------------------------------------------------------------------------- main
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="sweep the sessions the session-end hook missed (lemmalog reconcile)")
    ap.add_argument("--dry-run", action="store_true", help="say what would be swept, write nothing")
    ap.add_argument("--max-sessions", type=int, default=DEFAULT_MAX_SESSIONS)
    ap.add_argument("--budget", type=float, default=DEFAULT_BUDGET_S, help="per session, seconds")
    ap.add_argument("--deadline", type=float, default=DEFAULT_DEADLINE_S, help="whole run, seconds")
    ap.add_argument("--stale-hours", type=float, default=DEFAULT_STALE_HOURS,
                    help="an open session idle this long is treated as killed")
    ap.add_argument("--bootstrap-hours", type=float, default=DEFAULT_BOOTSTRAP_HOURS,
                    help="first run: sessions started earlier than this are out of scope")
    ap.add_argument("--backfill", action="store_true", help="drop the floor, consider all history")
    ap.add_argument("--max-input-tokens", type=int, default=DEFAULT_MAX_INPUT_TOKENS)
    ap.add_argument("--oldest-first", action="store_true", help="drain the backlog from the past")
    ap.add_argument("--session", help="reconcile exactly this session id")
    ap.add_argument("--force", action="store_true", help="ignore the mark and manifests")
    ap.add_argument("--status", action="store_true", help="print the high-water mark and exit")
    ap.add_argument("--json", action="store_true", help="JSON summary on stdout")
    ap.add_argument("--no-nice", action="store_true")
    ap.add_argument("--config-gate", action="store_true",
                    help="exit 0 silently unless memory.lemmalog_reconcile_enabled is true")
    args = ap.parse_args(argv)

    if args.config_gate and not args.status and not config_gate_enabled():
        return 0

    try:
        sweep = _load_sweep()
        env = sweep.paths()
        if args.status:
            mark = read_mark(env)
            print(json.dumps({"mark": str(mark_path(env)),
                              "floor_ts": mark.get("floor_ts"),
                              "floor_dropped": mark.get("floor_dropped"),
                              "sessions": len(mark.get("sessions") or {}),
                              "last_run": mark.get("last_run")}, indent=2))
            return 0
        summary = reconcile(extractor=None, env=env, max_sessions=args.max_sessions,
                            budget=args.budget, deadline=args.deadline,
                            stale_hours=args.stale_hours, bootstrap_hours=args.bootstrap_hours,
                            max_input_tokens=args.max_input_tokens, backfill=args.backfill,
                            oldest_first=args.oldest_first, force=args.force,
                            dry_run=args.dry_run, session=args.session, nice=not args.no_nice)
    except ReconcileError as exc:
        print(f"lemmalog-reconcile: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(summary, sort_keys=True))
    else:
        print(f"lemmalog-reconcile: {summary['status']}"
              f"{' (' + summary['stop'] + ')' if summary['stop'] else ''}"
              f" considered={summary['considered']} eligible={summary['eligible']}"
              f" swept={summary['swept']} adopted={summary['adopted']}"
              f" facts={summary['facts_written']} calls={summary['provider_calls']}"
              f" errors={summary['errors']} backoff_skipped={summary['backoff_skipped']}"
              f" {summary['duration_s']}s")
    return 0 if summary["status"] in ("ok", "dry_run", "skipped") else 1


if __name__ == "__main__":
    sys.exit(main())
