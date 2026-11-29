#!/usr/bin/env python3
"""Helpers for the lemmalog fact-sharing scripts, plus the ops guards (P4).

Existing commands (kept, unchanged in behaviour)
------------------------------------------------
  to-line [--omit-secrets] [--omit-count FILE]
                              stdin: `dump --pred current` output -> line protocol on stdout
  retract-filter HOST FILE    stdin: dump output, FILE: that host's exported facts
                              stdout: line-protocol facts owned by HOST (subject ends @HOST)
                                      that FILE no longer asserts -> to be retracted
  withdrawn PREV CUR OWN      facts this host imported LAST time that its file no longer lists
  to-md PRED                  stdin: dump output -> a markdown table
  rules-from-batches          stdin: `batches` output -> plain rule lines

Ops guards added by package P4
------------------------------
  conflicts --incoming F --before F --after F [--host H]
                              cross-host conflict report (br-gx5.12). `before` and `after` are
                              `dump --pred current` of the STAGED store captured around this
                              host's observe: a row is a *currently valid* edge, so a different
                              object for the same (subject, relation) in both sets is exactly
                              "overlapping validity". Prints one `WARN conflict:` line per
                              disagreement. Detection only — last-writer-wins still applies.
  filter-secrets              stdin: line protocol -> stdout line protocol without
                              secret-shaped objects; stderr carries `omitted-secrets: N`.
                              Used by the importer so a foreign file cannot inject one.
  liveness [--state F] [--ledger F] [--verbose] [--json] [--no-write]
                              three checks over the sweep's state.json (br-gx5.7):
                              eligible > 0 for 3 days · facts/session > 25 · snapshot
                              growth over a week (pending is a backlog diagnostic, not
                              an alarm — it includes pre-floor history; br-gx5.20).
                              Silent and exit 0 when healthy, one `WARN` line per
                              finding and exit 1 otherwise. This is the command the 20:00
                              full-system check runs:
                                python3 ~/.hermes/scripts/lemmalog-facts-lib.py liveness
  restore --snapshot F [--store F] [--force]
                              the "undo is a file" operation: verifies the snapshot is a real
                              store, prints both hashes, swaps it in atomically at 0600.
  cascade-delete --session S [--manifest F] [--apply]
                              a deleted transcript takes its facts with it: reads the sweep
                              manifest, retracts only the facts that manifest says that session
                              contributed. Without --apply it prints the plan.

Why this file exists at all: `python3 - <<HEREDOC` consumes stdin, which silently
breaks the pipe feeding it (the CLI dies of SIGPIPE and the filter reads nothing —
cost: one silent no-op retraction pass).
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

SUFFIX_SEP = "@"

DEFAULT_STORE = os.path.expanduser(os.environ.get("LEMMALOG_MCP_PATH", "~/data/lemmalog/memory.snap"))
DEFAULT_STATE = os.path.expanduser("~/data/lemmalog/sweeps/state.json")
DEFAULT_LEDGER = os.path.expanduser("~/data/lemmalog/liveness.state.json")
DEFAULT_SWEEP_DIR = os.path.expanduser("~/data/lemmalog/sweeps")
LEGACY_STATE = os.path.expanduser("~/.hermes/data/lemmalog/sweeps/state.json")

# Thresholds for the liveness checks; named so the bead and the report can cite them.
PENDING_STALE_SECONDS = 3 * 86400
FACTS_PER_SESSION_MAX = 25
GROWTH_WINDOW_SECONDS = 6 * 86400          # "over a week", allowing one missed day
GROWTH_RATIO_MAX = 0.50                    # +50%
GROWTH_BYTES_MIN = 1 << 20                 # and at least 1 MiB, so a 2 KB store cannot trip it
GROWTH_DROP_RATIO = 0.50                   # a sample this much smaller than its predecessor
GROWTH_DROP_MIN = 1 << 20                  # by at least this many bytes = a REPLACED store
STORE_MISSING_WARN_SECONDS = 2 * 86400     # a zero-byte sample younger than this is an incident


# ---------------------------------------------------------------- parsing

def dump_line_to_tuple(line):
    line = line.rstrip("\n")
    if not line.startswith("current(") or not line.endswith(")"):
        return None
    parts = line[len("current("):-1].split(", ", 2)
    if len(parts) != 3:
        return None
    s, r, o = (p.strip() for p in parts)
    if not s or not r or not o:
        return None
    return s, r, o


def protocol_line_to_tuple(line):
    line = line.strip()
    if "--> " not in line or line.startswith("#"):
        return None
    # The format is 'S --rel--> O': the arrow is glued to the relation, so split on
    # '-->' first and only then on ' --'. Splitting on ' --> ' (with a leading
    # space) matches nothing and silently disables every retraction.
    left, right = line.rsplit("-->", 1)
    if " --" not in left:
        return None
    s, r = left.rsplit(" --", 1)
    return s.strip(), r.strip(), right.strip()


def read_current_dump(path):
    """Rows of a `dump --pred current` file as a set of (s, r, o)."""
    out = set()
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                f = dump_line_to_tuple(line)
                if f:
                    out.add(f)
    except OSError:
        pass
    return out


def read_protocol(path):
    out = set()
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                f = protocol_line_to_tuple(line)
                if f:
                    out.add(f)
    except OSError:
        pass
    return out


# ---------------------------------------------------------------- secrets

# Secret-shaped OBJECTS. Deliberately object-only (the spec's unit) and deliberately
# not a generic entropy scorer over everything: a 40/64-char lowercase hex value is a
# legitimate fact shape here (`path --sha--> …`), so hex is never judged. The
# consequences of a miss are covered by the subject allow-list upstream; the
# consequence of a false positive is a real fact silently missing from the record,
# which is why the shapes below are the ones that cannot be anything else.
_SECRET_PATTERNS = [
    re.compile(r"^(sk|rk|pk)_(live|test)_[A-Za-z0-9]{8,}$"),          # stripe-style
    re.compile(r"^sk-[A-Za-z0-9_\-]{16,}$"),                          # openai-style
    # Separator-less provider token (`sk` + 24+ alnum, no hyphen/underscore). The older
    # patterns all require the separator, so the synthetic key in the plugin's redaction test
    # (`sk` + 32 lowercase) survived. Measured 2026-11-26: 0 matches among 3,781 live edges.
    re.compile(r"^(?:sk|rk|pk)[A-Za-z0-9]{24,}$"),
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}$"),                      # github PAT
    re.compile(r"^github_pat_[A-Za-z0-9_]{20,}$"),
    re.compile(r"^glpat-[A-Za-z0-9_\-]{16,}$"),                       # gitlab PAT
    re.compile(r"^xox[abposr]-[A-Za-z0-9\-]{10,}$"),                  # slack
    re.compile(r"^AKIA[0-9A-Z]{16}$"),                                # aws
    re.compile(r"^ASIA[0-9A-Z]{16}$"),
    re.compile(r"^AIza[0-9A-Za-z_\-]{35}$"),                          # google api key
    re.compile(r"^hf_[A-Za-z0-9]{20,}$"),                             # huggingface
    re.compile(r"^eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}"),        # JWT
    re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),                          # PEM
    re.compile(r"^(?i:bearer)\s+[A-Za-z0-9._\-]{12,}$"),
    re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
               r"|client[_-]?secret)\s*[:=]\s*\S+"),
    # Credentials embedded in a URL: `https://user:pw@host/path`. Measured 2026-11-22 — this
    # slipped through the rest of the list, because the fact layer happily stores a full URL as
    # an object and the password rides along into the tracked export.
    re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@"),
]
# `token=`/`auth=` are as often a config word as a credential (`auth=required`), so
# they only count when the value itself is token-like. A miss here is caught by the
# subject allow-list; a false positive silently deletes a real fact from the record,
# which is the worse failure at this boundary.
_WEAK_ASSIGN = re.compile(r"(?i)\b(token|auth|bearer)\s*[:=]\s*(\S+)$")
_TOKENISH = re.compile(r"(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9+/=_\-\.]{10,}")
_RANDOM_ALPHABET = re.compile(r"^[A-Za-z0-9+/=_\-.]+$")
_HEX_ONLY = re.compile(r"^[A-Fa-f0-9]+$")


#: Relations whose object IS a hex digest of a known width. The relation is the noun that makes
#: pure hex a fact: `artifact --sha--> <40 hex>` is legitimate, `<64 hex> --status-->` is not.
#: Mirrored in src/agent.rs (HEX_DIGEST_RELATIONS) and pinned by tests/secret_corpus.tsv.
_HEX_LEN_BY_RELATION = {"sha": 40, "md5": 32}


def is_secret_shaped_object(obj, relation):
    """Object policy: WHAT the object is, given the relation that carries it (br-gx5.93).

    A pure-hex object of 32+ chars is a credential UNLESS the relation names that exact digest
    (sha 40, md5 32) AND the object is that many lowercase hex chars.
    A relation-blind "hex is never a secret" (the old note here) is what let a full fingerprint
    through; a blanket "hex is always a secret" would refuse every legitimate sha fact.
    """
    if is_secret_shaped(obj):
        return True
    t = (obj or "").strip()
    if len(t) >= 32 and _HEX_ONLY.match(t):
        want = _HEX_LEN_BY_RELATION.get((relation or "").strip().lower())
        if want is not None and len(t) == want and all(c in "0123456789abcdef" for c in t):
            return False
        return True
    return False


def is_secret_shaped(obj):
    """True when an object looks like a credential rather than a value.

    Relation-blind: the name/prefix/JWT/PEM/URL shapes cannot be anything but a credential. For
    OBJECTS, prefer `is_secret_shaped_object(obj, relation)` — it adds the hex-digest rule.

    Length-and-alphabet heuristic for the general case: 32+ chars from the
    token alphabets, mixing cases and digits, and NOT pure hex (that is the
    sha/id shape the fact layer itself uses).
    """
    if not obj:
        return False
    for pat in _SECRET_PATTERNS:
        if pat.search(obj):
            return True
    m = _WEAK_ASSIGN.search(obj)
    if m and _TOKENISH.match(m.group(2)):
        return True
    if len(obj) >= 32 and _RANDOM_ALPHABET.match(obj) and not _HEX_ONLY.match(obj):
        has_upper = any(c.isupper() for c in obj)
        has_lower = any(c.islower() for c in obj)
        has_digit = any(c.isdigit() for c in obj)
        if has_upper and has_lower and has_digit:
            return True
    return False


# ---------------------------------------------------------------- commands

def cmd_check_file(path):
    """Fail loudly when a to-be-published facts file still holds a secret-shaped object.

    The export omits secrets on the way out, so this is a self-check of its OWN output: a filter
    regression (measured 2026-11-22 — URL credentials passed every other pattern) would otherwise
    publish silently. Exit 3 on any hit, printing subjects only, never values.
    """
    hits = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                # Line protocol is `S --rel--> O`: the separator is `--rel-->`, so split on the
                # ARROW, not on " --> " (which does not occur). A wrong split yields obj="" and
                # the check passes everything — found by the planted-credential test.
                if "-->" not in line:
                    continue
                obj = line.rsplit("-->", 1)[-1].strip()
                if is_secret_shaped(obj):
                    hits.append(line.rsplit("-->", 1)[0].strip()[:60])
    except OSError as exc:
        print(f"check-file: cannot read {path}: {exc}", file=sys.stderr)
        return 3
    if hits:
        print(
            f"check-file: {len(hits)} secret-shaped object(s) survived into {path} — refusing to "
            f"publish: {', '.join(hits[:5])}",
            file=sys.stderr,
        )
        return 3
    return 0  # quiet on success: the export log stays about the export


def cmd_to_line(omit_secrets=False, count_path=None):
    out = set()
    omitted = 0
    for line in sys.stdin:
        f = dump_line_to_tuple(line)
        if not f:
            continue
        if omit_secrets and is_secret_shaped(f[2]):
            omitted += 1
            continue
        out.add(f"{f[0]} --{f[1]}--> {f[2]}")
    for line in sorted(out):
        print(line)
    if count_path:
        with open(count_path, "w", encoding="utf-8") as fh:
            fh.write(f"{omitted}\n")
    if omitted:
        print(f"omitted-secrets: {omitted}", file=sys.stderr)


def cmd_retract_filter(host, path):
    suffix = SUFFIX_SEP + host
    asserted = read_protocol(path)
    for line in sys.stdin:
        f = dump_line_to_tuple(line)
        if not f:
            continue
        if f[0].endswith(suffix) and f not in asserted:
            print(f"{f[0]} --{f[1]}--> {f[2]}")


def cmd_withdrawn(prev_path, cur_path, own_path):
    """Facts this host imported LAST time that its file no longer asserts.

    Replaces the `@host` suffix convention: tagging every subject pollutes the
    objects that goals must match, and untagged facts were never retractable at
    all (measured: a fact withdrawn on pc1 stayed on pc2 forever). Comparing the
    file against the copy we last imported from it needs no tagging and can only
    touch facts that host actually contributed — minus anything in our own file,
    which is authoritative for us.
    """
    prev, cur, own = read_protocol(prev_path), read_protocol(cur_path), read_protocol(own_path)
    for f in sorted(prev - cur - own):
        print(f"{f[0]} --{f[1]}--> {f[2]}")


def cmd_to_md(pred):
    for line in sys.stdin:
        line = line.rstrip("\n")
        if not line.startswith(pred + "(") or not line.endswith(")"):
            continue
        parts = line[len(pred) + 1:-1].split(", ")
        if pred == "current" and len(parts) >= 3:
            s, r, o = parts[0], parts[1], ", ".join(parts[2:])
        elif len(parts) == 2:
            s, r, o = pred, parts[0], parts[1]
        else:
            continue
        print(f"| `{s}` | `{r}` | `{o}` |")


def cmd_rules_from_batches():
    """Normalize `lemmalog-cli batches` output into plain rule lines.

    Fork patch 7 made `batches` print the WHOLE source of a multi-line batch,
    so the store can finally be compared against the shared `rules.facts` file.
    Output is the file's own shape: one rule per line, blank and `#` lines
    dropped, de-duplicated in store order.
    """
    seen = set()
    for raw in sys.stdin:
        line = raw.rstrip("\n")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith(":") and stripped[:-1].lstrip("b").isdigit():
            continue          # a batch header: "b3:"
        if stripped not in seen:
            seen.add(stripped)
            print(stripped)


def cmd_filter_secrets():
    omitted = 0
    for line in sys.stdin:
        f = protocol_line_to_tuple(line)
        if not f:
            continue
        if is_secret_shaped(f[2]):
            omitted += 1
            continue
        print(f"{f[0]} --{f[1]}--> {f[2]}")
    print(f"omitted-secrets: {omitted}", file=sys.stderr)


def cmd_filter_new(current_path):
    """Facts from stdin that are not already current in the store.

    The engine is not idempotent across timestamps: re-asserting a fact that is
    already current opens a NEW edge (a functional slot closes the old one and
    reopens it, a multi slot just gains a twin). So importing an unchanged foreign
    baseline used to grow the store on every run. Skipping what is already current
    is what makes `import` a no-op when nothing changed.
    """
    have = read_current_dump(current_path)
    seen = set()
    for line in sys.stdin:
        f = protocol_line_to_tuple(line)
        if not f or f in have or f in seen:
            continue
        seen.add(f)
        print(f"{f[0]} --{f[1]}--> {f[2]}")


def cmd_conflicts(incoming, before, after, host):
    """Report same (subject, relation), different object, overlapping validity.

    `before` and `after` are `current` dumps of the staged store captured around
    this host's observe. Both are "valid now" by definition, so the overlap
    question reduces to a set comparison:

      * supersedes   — our open value disappeared because the import closed it
                       (functional/exclusive relation: the engine's own rule).
                       This is a real disagreement: two hosts disagreed and one
                       value lost, so it is a WARN and counts as a conflict.
      * both-current — after the import both objects are current (multi-valued
                       relation, e.g. two ports on one host). This is NOT a
                       disagreement: both were true all along. It is a note with
                       its own counter, because calling it a conflict trains the
                       operator to ignore the real ones (br-gx5.33).

    Neither case is resolved here. Last-writer-wins stays; the point is that an
    operator learns it happened instead of finding two answers later.
    """
    new = read_protocol(incoming)
    before_set = read_current_dump(before)
    after_set = read_current_dump(after)
    # A slot can hold SEVERAL current objects (a multi-valued relation); collapsing
    # it to one value per slot made the report fire again on every import.
    before_by_slot = {}
    for (s, r, o) in before_set:
        before_by_slot.setdefault((s, r), set()).add(o)

    reported = 0
    multi = 0
    for (s, r, o) in sorted(new):
        olds = before_by_slot.get((s, r), set()) - {o}
        if not olds:
            continue
        old = sorted(olds)[0]
        label = host or "foreign"
        if (s, r, old) in after_set:
            multi += 1
            print(f"note multi-valued: {s} --{r}--> {o} ({label}) alongside {old} (this host) "
                  f"— both-current, not a disagreement")
        else:
            reported += 1
            print(f"WARN conflict: {s} --{r}--> {o} ({label}) vs {old} "
                  f"(this host, currently valid) — supersedes")
    print(f"conflicts: {reported}", file=sys.stderr)
    print(f"multi_valued: {multi}", file=sys.stderr)


# ---------------------------------------------------------------- liveness

def _first(d, keys, default=None):
    for k in keys:
        if k in d and d[k] is not None:
            return d[k]
    return default


def _as_int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _as_epoch(v):
    """Accept epoch seconds/ms or an ISO-8601 string; return epoch seconds or None."""
    if v is None:
        return None
    if isinstance(v, (int, float)):
        n = float(v)
        return n / 1000.0 if n > 1e11 else n
    s = str(v).strip()
    if not s:
        return None
    try:
        n = float(s)
        return n / 1000.0 if n > 1e11 else n
    except ValueError:
        pass
    try:
        from datetime import datetime
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


STATE_ALIASES = {
    "pending": ("pending", "pending_sessions", "pending_count", "queue"),
    # br-gx5.20: what the alarm must read — pending minus the pre-floor backlog
    "eligible": ("eligible", "eligible_sessions", "eligible_count", "actionable"),
    "pending_since": ("pending_since", "pending_since_iso", "pending_since_at", "pending_since_ts"),
    "facts_today": ("facts_today", "facts_24h", "facts", "today_facts"),
    "sessions_today": ("sessions_today", "sessions_24h", "sessions", "today_sessions"),
    "bytes": ("bytes", "snapshot_bytes", "total_bytes", "size_bytes", "snap_bytes"),
    "facts_total": ("facts_total", "total_facts", "facts_all"),
    "sessions_total": ("sessions_total", "total_sessions", "sessions_all"),
    "last_sweep": ("last_sweep", "last_sweep_at", "last_run", "last_run_at"),
}


def load_state(path):
    """The sweep's state.json, tolerant of field naming (P2 owns the writer)."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except OSError:
        return None
    except ValueError:
        return {"_malformed": True}
    if not isinstance(raw, dict):
        return {"_malformed": True}
    st = {"_path": path}
    for canon, keys in STATE_ALIASES.items():
        st[canon] = _first(raw, keys)
    for k in ("pending", "eligible", "facts_today", "sessions_today", "bytes",
              "facts_total", "sessions_total"):
        st[k] = _as_int(st.get(k))
    st["pending_since"] = _as_epoch(st.get("pending_since"))
    st["last_sweep"] = _as_epoch(st.get("last_sweep"))
    st["_skips"] = raw.get("skips") if isinstance(raw.get("skips"), dict) else None
    return st


def load_ledger(path):
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        if isinstance(d, dict) and isinstance(d.get("observations"), list):
            return d
    except (OSError, ValueError):
        pass
    return {"observations": [], "pending_first_seen": None}


def save_ledger(path, ledger):
    tmp = f"{path}.tmp.{os.getpid()}"
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(ledger, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def current_epoch(observations):
    """The observations that belong to the store's CURRENT epoch, oldest first.

    The snapshot is rewritten whole (atomic rename) and REPLACED by the daily import and by
    `restore`, so a sample can be a fraction of its predecessor with nothing shrinking: that is
    a new store, not a shrinking one. Measured 2026-11-28 (the WARN this fixes): the ledger held
    27 KiB for 11-19, 15.9 MB for 11-21, 4 KiB for 11-22, ~18.9 MB for 11-23..25 and 0 for 11-26..27,
    so comparing today's 19.5 MB against the oldest sample older than the window reported a
    bootstrap as "+72438% growth" while the store had been flat for five days.

    A sample with bytes<=0 (or store_missing) is not a size at all and never enters the series;
    it is reported separately, because a sweep that ran against an absent path is an incident.
    """
    sized = [o for o in observations
             if isinstance(o.get("bytes"), int) and o["bytes"] > 0 and not o.get("store_missing")]
    if not sized:
        return []
    start = 0
    for i in range(1, len(sized)):
        prev = sized[i - 1]["bytes"]
        drop = prev - sized[i]["bytes"]
        if prev > 0 and drop >= GROWTH_DROP_MIN and drop / prev >= GROWTH_DROP_RATIO:
            start = i
    return sized[start:]


def cmd_liveness(state_path, ledger_path, verbose=False, as_json=False, write=True):
    """Three liveness checks over the sweep's state.json.

    Silent + exit 0 when healthy: the 20:00 check must not gain noise. Each
    finding is one line naming the number that tripped it, so the report can
    quote it without re-deriving anything.
    """
    now = time.time()
    warnings, notes = [], []
    st = load_state(state_path)
    ledger = load_ledger(ledger_path)
    obs = [o for o in ledger.get("observations", []) if isinstance(o, dict) and _as_epoch(o.get("ts"))]
    obs.sort(key=lambda o: _as_epoch(o["ts"]))

    # 1. pending > 0 for three days -----------------------------------------
    # br-gx5.20: `pending` includes sessions older than the 72 h bootstrap floor, which
    # policy never sweeps — alarming on it warns forever (measured: pending=218 against 1
    # reconcilable session). Alarm on `eligible`, the actionable count the sweep now writes,
    # and keep `pending` visible as a backlog diagnostic. A state.json written before this
    # fix has no `eligible`, so it falls back to `pending` rather than going silent.
    pending = st.get("pending") if st and not st.get("_malformed") else None
    eligible = st.get("eligible") if st and not st.get("_malformed") else None
    actionable = eligible if eligible is not None else pending
    label = "eligible" if eligible is not None else "pending"
    if st is None:
        first_missing = _as_epoch(ledger.get("state_missing_since"))
        if first_missing is None:
            ledger["state_missing_since"] = now
            notes.append(f"no state.json yet at {state_path} — recorded, will warn after 3 days")
        elif now - first_missing >= PENDING_STALE_SECONDS:
            warnings.append(
                f"no {os.path.basename(os.path.dirname(state_path))}/state.json for "
                f"{(now - first_missing) / 86400:.1f} days — no session is being swept")
    elif st.get("_malformed"):
        warnings.append(f"{state_path} is not a JSON object — the sweep's liveness is unreadable")
    else:
        ledger.pop("state_missing_since", None)
        if actionable is not None and actionable > 0:
            since = st.get("pending_since") or _as_epoch(ledger.get("pending_first_seen"))
            if since is None:
                ledger["pending_first_seen"] = now
                since = now
            age = now - since
            if age >= PENDING_STALE_SECONDS:
                warnings.append(
                    f"{actionable} {label} session(s) pending for {age / 86400:.1f} days "
                    f"(> {PENDING_STALE_SECONDS // 86400}) — sweeps are not draining")
            else:
                notes.append(f"{label}={actionable} for {age / 3600:.1f}h")
        else:
            ledger["pending_first_seen"] = None
    if pending:
        # Not an alarm: pre-floor history is a backlog number, kept for the report.
        notes.append(f"pending={pending} (incl. pre-floor backlog)")

    # 2. facts/session > 25 --------------------------------------------------
    ratio = None
    basis = ""
    if st and not st.get("_malformed"):
        f_today, s_today = st.get("facts_today"), st.get("sessions_today")
        if f_today is not None and s_today and s_today > 0:
            ratio, basis = f_today / s_today, "today"
        elif len(obs) >= 2:
            oldest = obs[0]
            f0, s0 = oldest.get("facts_total"), oldest.get("sessions_total")
            f1, s1 = st.get("facts_total"), st.get("sessions_total")
            span = now - _as_epoch(oldest["ts"])
            if None not in (f0, s0, f1, s1) and span >= 86400 and (s1 - s0) > 0:
                ratio = (f1 - f0) / (s1 - s0)
                basis = f"last {span / 86400:.1f} days"
    if ratio is not None:
        if ratio > FACTS_PER_SESSION_MAX:
            warnings.append(
                f"{ratio:.1f} facts/session ({basis}, limit {FACTS_PER_SESSION_MAX}) "
                f"— extraction is writing too much per transcript")
        else:
            notes.append(f"facts/session={ratio:.1f} ({basis})")

    # 3. snapshot growth inside the store's CURRENT epoch --------------------
    # br-gx5.38: measured against the start of the epoch, never across a replacement - a store
    # that is rebuilt or restored goes from a few KiB to its whole size, which is a bootstrap,
    # and a sweep that ran with an absent store path wrote bytes=0, which is not a size either.
    size_now = st.get("bytes") if st else None
    missing = [o for o in obs if o.get("store_missing") or o.get("bytes") == 0]
    youngest_missing = _as_epoch(missing[-1]["ts"]) if missing else None
    if isinstance(size_now, int) and size_now <= 0:
        warnings.append(f"the store was missing at the last sweep (bytes={size_now} in "
                        f"state.json) - a sweep ran against a path that does not exist")
    elif isinstance(size_now, int) and youngest_missing is not None \
            and now - youngest_missing < STORE_MISSING_WARN_SECONDS:
        warnings.append(
            f"the store was missing at {time.strftime('%Y-%m-%d %H:%M', time.localtime(youngest_missing))}"
            f" - a sweep ran against a path that does not exist")
    if isinstance(size_now, int) and size_now > 0:
        epoch = current_epoch(obs)
        old = next((o for o in epoch if now - _as_epoch(o["ts"]) >= GROWTH_WINDOW_SECONDS), None)
        if old is None:
            birth = _as_epoch(epoch[0]["ts"]) if epoch else None
            age = f", store replaced {1 + (now - birth) / 86400.0:.1f} days ago" if birth else ""
            notes.append(f"snapshot growth unverified: current epoch is younger than "
                         f"{GROWTH_WINDOW_SECONDS // 86400}d{age} (bytes={size_now})")
        else:
            was = old["bytes"]
            span = (now - _as_epoch(old["ts"])) / 86400.0
            grow = size_now - was
            if was < GROWTH_BYTES_MIN:
                # A near-empty store (the 4 KiB skeleton an atomic rename leaves behind) has no
                # meaningful percentage: filling it is a bootstrap. Measured 2026-11-28: a 27 KiB
                # baseline produced "+72438%" for a store flat at 18.9 MB for five days.
                notes.append(f"snapshot growth unverified: the only sample older than "
                             f"{GROWTH_WINDOW_SECONDS // 86400}d in this epoch is {was} bytes, "
                             f"too small to judge a ratio (now {size_now})")
            elif grow > GROWTH_BYTES_MIN and grow / was > GROWTH_RATIO_MAX:
                warnings.append(
                    f"snapshot grew {was / 1048576:.1f} MB -> {size_now / 1048576:.1f} MB "
                    f"(+{100.0 * grow / was:.0f}%) in {span:.1f} days")
            else:
                notes.append(f"snapshot {was} -> {size_now} bytes in {span:.1f} days")

    # ledger bookkeeping: one observation per hour, keep 30 days
    if write and st and not st.get("_malformed"):
        last = _as_epoch(obs[-1]["ts"]) if obs else None
        if last is None or now - last >= 3600:
            sample = {
                "ts": int(now),
                "pending": st.get("pending"),
                "eligible": st.get("eligible"),
                "facts_total": st.get("facts_total"),
                "sessions_total": st.get("sessions_total"),
            }
            # A zero here means the file was not there at that sweep - a placeholder, not a
            # size. Recording it as bytes=0 is what let the growth rule read a missing store as
            # a 19.5 MB jump, and it hid two real missing-store sweeps (11-26, 11-27).
            if isinstance(st.get("bytes"), int) and st["bytes"] > 0:
                sample["bytes"] = st["bytes"]
            else:
                sample["store_missing"] = True
            obs.append(sample)
        ledger["observations"] = [o for o in obs if now - _as_epoch(o["ts"]) <= 30 * 86400][-500:]
        try:
            save_ledger(ledger_path, ledger)
        except OSError as e:      # a read-only check must not fail on its own bookkeeping
            notes.append(f"cannot write ledger {ledger_path}: {e}")

    if as_json:
        print(json.dumps({"warnings": warnings, "notes": notes, "ok": not warnings}))
    else:
        for w in warnings:
            print(f"WARN lemmalog-liveness: {w}")
        if verbose:
            for n in notes:
                print(f"note: {n}")
            if st and not st.get("_malformed") and st.get("last_sweep"):
                age_h = (now - st["last_sweep"]) / 3600.0
                print(f"note: last sweep {age_h:.1f}h ago"
                      + (f", skips={st['_skips']}" if st.get("_skips") else ""))
    return 1 if warnings else 0


# ---------------------------------------------------------------- store ops

def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_store(path):
    """A store starts with the engine's magic. A truncated copy does not."""
    try:
        with open(path, "rb") as fh:
            return fh.read(9) == b"LEMMALOG1"
    except OSError:
        return False


def cmd_restore(snapshot, store, force):
    """Undo = the file. Restoring must be as boring as `mv` and still check itself."""
    if not os.path.exists(snapshot):
        print(f"RED: no snapshot at {snapshot}", file=sys.stderr)
        return 3
    if os.path.getsize(snapshot) == 0:
        print(f"RED: snapshot {snapshot} is empty — refusing to restore an empty store",
              file=sys.stderr)
        return 3
    if not _is_store(snapshot):
        print(f"RED: snapshot {snapshot} is not a lemmalog store (bad magic)", file=sys.stderr)
        return 3
    snap_sha = _sha256(snapshot)
    cur_sha = _sha256(store) if os.path.exists(store) else "(none)"
    if cur_sha == snap_sha and not force:
        print(f"ok: store already byte-identical to the snapshot (sha256 {snap_sha[:16]})")
        return 0
    stage = f"{store}.restore.{os.getpid()}"
    shutil.copyfile(snapshot, stage)
    if _sha256(stage) != snap_sha:
        os.unlink(stage)
        print("RED: staged restore does not match the snapshot", file=sys.stderr)
        return 3
    os.chmod(stage, 0o600)
    os.replace(stage, store)
    final = _sha256(store)
    if final != snap_sha:
        print(f"RED: restore landed with sha256 {final[:16]} != {snap_sha[:16]}", file=sys.stderr)
        return 3
    print(f"ok: restored {store} from {snapshot} (sha256 {snap_sha[:16]}, was {cur_sha[:16]})")
    return 0


def _manifest_facts(manifest, session):
    """Facts a session's manifest says it contributed. Tolerant of P2's schema."""
    rows = manifest.get("facts") or manifest.get("results") or manifest.get("fact_results") or []
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        ok = row.get("ok", row.get("status", row.get("result")))
        if ok in (False, "skip", "skipped", "refused", "rejected", "error"):
            continue
        s = row.get("subject") or row.get("s")
        r = row.get("relation") or row.get("rel") or row.get("r")
        o = row.get("object") or row.get("obj") or row.get("o")
        owner = row.get("session") or row.get("session_id") or session
        if s and r and o and str(owner) == str(session):
            out.append((str(s), str(r), str(o)))
    return out


def cmd_cascade_delete(session, manifest_path, apply):
    """on_session_delete, as a command: a deleted transcript takes its facts with it.

    Not a snapshot restore: the snapshot predates the batch, so restoring it would
    also erase every later session's facts. The manifest names exactly what this
    session contributed, and only rows whose session field matches are retracted.
    """
    if manifest_path is None:
        for cand in (f"{DEFAULT_SWEEP_DIR}/{session}.json",
                     f"{DEFAULT_SWEEP_DIR}/{session}.manifest.json"):
            if os.path.exists(cand):
                manifest_path = cand
                break
    if not manifest_path or not os.path.exists(manifest_path):
        print(f"RED: no sweep manifest for session {session} — cannot prove which facts "
              f"it contributed; nothing retracted", file=sys.stderr)
        return 3
    try:
        with open(manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
    except ValueError:
        print(f"RED: {manifest_path} is not valid JSON", file=sys.stderr)
        return 3
    facts = _manifest_facts(manifest, session)
    if not facts:
        print(f"ok: manifest for {session} lists no contributed facts")
        return 0
    for (s, r, o) in facts:
        print(f"{s} --{r}--> {o}")
    print(f"# {len(facts)} fact(s) from {manifest_path}", file=sys.stderr)
    if not apply:
        print(f"dry-run: {len(facts)} fact(s) would be retracted (rerun with --apply)",
              file=sys.stderr)
        return 0
    cli = os.environ.get("LEMMALOG_CLI",
                         os.path.expanduser("~/Projects/lemmalog/target/release/lemmalog-cli"))
    payload = "".join(f"{s} --{r}--> {o}\n" for (s, r, o) in facts)
    r = subprocess.run([cli, "retract"], input=payload, text=True,
                       capture_output=True, env={**os.environ, "LEMMALOG_MCP_PATH": DEFAULT_STORE})
    sys.stdout.write(r.stdout)
    if r.returncode != 0:
        print(f"RED: retract failed: {r.stderr.strip()}", file=sys.stderr)
        return 3
    return 0


# ---------------------------------------------------------------- main

def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = argv[0]
    if cmd == "to-line":
        ap = argparse.ArgumentParser(prog="to-line")
        ap.add_argument("--omit-secrets", action="store_true")
        ap.add_argument("--omit-count", default=None)
        a = ap.parse_args(argv[1:])
        cmd_to_line(a.omit_secrets, a.omit_count)
        return 0
    if cmd == "retract-filter" and len(argv) == 3:
        cmd_retract_filter(argv[1], argv[2])
        return 0
    if cmd == "withdrawn" and len(argv) == 4:
        cmd_withdrawn(argv[1], argv[2], argv[3])
        return 0
    if cmd == "rules-from-batches":
        cmd_rules_from_batches()
        return 0
    if cmd == "to-md" and len(argv) == 2:
        cmd_to_md(argv[1])
        return 0
    if cmd == "filter-secrets":
        cmd_filter_secrets()
        return 0
    if cmd == "check-file" and len(argv) == 2:
        return cmd_check_file(argv[1])
    if cmd == "filter-new" and len(argv) == 2:
        cmd_filter_new(argv[1])
        return 0
    if cmd == "conflicts":
        ap = argparse.ArgumentParser(prog="conflicts")
        ap.add_argument("--incoming", required=True)
        ap.add_argument("--before", required=True)
        ap.add_argument("--after", required=True)
        ap.add_argument("--host", default="")
        a = ap.parse_args(argv[1:])
        cmd_conflicts(a.incoming, a.before, a.after, a.host)
        return 0
    if cmd == "liveness":
        ap = argparse.ArgumentParser(prog="liveness")
        ap.add_argument("--state", default=os.environ.get("LEMMALOG_SWEEP_STATE", DEFAULT_STATE))
        ap.add_argument("--ledger", default=os.environ.get("LEMMALOG_LIVENESS_LEDGER", DEFAULT_LEDGER))
        ap.add_argument("--verbose", action="store_true")
        ap.add_argument("--json", action="store_true")
        ap.add_argument("--no-write", action="store_true")
        a = ap.parse_args(argv[1:])
        state = a.state
        # The contract puts state.json outside the repo; a copy inside ~/.hermes is
        # only tolerated so a deploy that still writes there is not silently blind.
        if not os.path.exists(state) and os.path.exists(LEGACY_STATE):
            state = LEGACY_STATE
        return cmd_liveness(state, a.ledger, a.verbose, a.json, write=not a.no_write)
    if cmd == "restore":
        ap = argparse.ArgumentParser(prog="restore")
        ap.add_argument("--snapshot", required=True)
        ap.add_argument("--store", default=DEFAULT_STORE)
        ap.add_argument("--force", action="store_true")
        a = ap.parse_args(argv[1:])
        return cmd_restore(a.snapshot, a.store, a.force)
    if cmd == "cascade-delete":
        ap = argparse.ArgumentParser(prog="cascade-delete")
        ap.add_argument("--session", required=True)
        ap.add_argument("--manifest", default=None)
        ap.add_argument("--apply", action="store_true")
        a = ap.parse_args(argv[1:])
        return cmd_cascade_delete(a.session, a.manifest, a.apply)
    print(f"unknown command: {' '.join(argv)}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
