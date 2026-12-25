#!/usr/bin/env python3
"""Offline test suite for ~/.hermes/scripts/lemmalog-factgen-engine.py  (package P2, bead br-gx5.1).

Every test here is offline: the store is a throwaway snapshot addressed through
LEMMALOG_MCP_PATH, "state.db" is a fixture sqlite file built by these helpers, and the
extraction model is an injected fake.  The one live thing is the engine itself — the
tests drive the real `lemmalog-cli` binary, because the traps this package guards
(supersession prefixes, one-ts-per-call, inverted intervals) are engine behaviour and
faking the engine would test the fake.

Run:  ~/.hermes/venvs/.../python3 -m pytest ~/.hermes/scripts/tests/test_lemmalog_sweep.py -q
      (or plain `python3 -m pytest`, the module has no third-party imports)
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

HOME = Path.home()
# Resolve the script next to this test file: the same suite must exercise the copy it lives in
# (~/.hermes/scripts in the live install, ~/.hermes-dev/scripts in the sandbox). Hard-coding the
# live path made the sandbox suite test the OTHER installation's code.
SCRIPTS = Path(__file__).resolve().parent.parent
SWEEP_PY = SCRIPTS / "lemmalog-factgen-engine.py"
SWEEP_SH = SCRIPTS / "lemmalog-end-session-factgen.sh"
CLI = HOME / "Projects" / "lemmalog" / "target" / "release" / "lemmalog-cli"
RUN_PY = HOME / "Projects" / "lemmalog-eval" / "longmemeval" / "run.py"

pytestmark = pytest.mark.skipif(not CLI.exists(), reason=f"no lemmalog-cli at {CLI}")


# --------------------------------------------------------------------------- fixtures
def load_module():
    spec = importlib.util.spec_from_file_location("lemmalog_sweep", SWEEP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lemmalog_sweep"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def sweep():
    return load_module()


def test_the_shared_secret_corpus_is_honoured(sweep):
    """br-gx5.93: ONE policy file, and one corpus read by BOTH suites.

    The sweep's private copy caught 2 of 15 credential classes and refused every full sha; it is
    deleted in favour of facts-lib, whose object rule exempts a digest only when the relation
    names it. The Rust side reads the same TSV, so the two implementations cannot drift.
    """
    lib = sweep._facts_lib()
    corpus = HOME / "Projects" / "lemmalog" / "tests" / "secret_corpus.tsv"
    rows = [ln for ln in corpus.read_text().splitlines() if ln and not ln.startswith("#")]
    assert len(rows) >= 15, "the corpus must be big enough to pin the rule"
    for row in rows:
        obj, rel, want = row.split("\t")
        assert lib.is_secret_shaped_object(obj, rel) == (want == "secret"), row
    assert not hasattr(sweep, "secret_shaped"), "the private copy must be gone"
    assert not hasattr(sweep, "SECRET_PATTERNS")


def test_the_one_re_ask_can_rescue_a_faceless_reply(sweep, env):
    """br-gx5.92: the re-ask is a DIFFERENT request, and it is allowed to work."""
    make_db(env["db"], [base_session()])
    prompts: list[str] = []

    def extractor(messages, request):
        prompts.append(messages[-1]["content"])
        if "IMPORTANT" in messages[-1]["content"]:
            return "svc --status--> running", {"finish_reason": "stop"}
        return "I could not find anything to record.", {"finish_reason": "stop"}

    res = sweep.run_sweep("s1", extractor=extractor, env=env)
    assert res["status"] == "ok", res.get("reason")
    assert res["provider_calls"] == 2 and res["facts_written"] == 1
    assert len(prompts) == 2 and prompts[0] != prompts[1], "the second prompt must differ"
    manifest = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert manifest["attempts"] == 2 and manifest["retry_prompt_sha256"]


def test_a_run_records_what_it_confirmed(sweep, env):
    """br-zb8: the ONLY evidence that separates "old" from "overtaken".

    The store cannot answer "is this still true?" — re-asserting an identical fact is a noop and
    `asserted_at` means "when we learned it" by contract. So the sweep records, per fact, when it
    was last asserted, and per subject, when it was last swept. A fact that carries a record and
    whose subject was swept later WITHOUT it is the one row the block marks.
    """
    import json as _json
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --status--> running"), env=env)
    assert res["status"] == "ok", res.get("reason")

    path = env["dir"] / "confirmations.json"
    data = _json.loads(path.read_text())
    key = "svc\tstatus\trunning"
    assert data["facts"][key] > 0
    assert data["subjects"]["svc"] == data["facts"][key]
    assert oct(path.stat().st_mode)[-3:] == "600", "the record is as private as the store"


def test_run_artifacts_and_factgen_meta_are_not_facts(sweep):
    """A PID, a start time and a log-field name are observations of one run, not knowledge.

    Measured on the live store 2026-12-03: one mid-session batch wrote
    `hermes-gateway.service --started_at--> 08:35`, `lemmalog-factgen --log_field--> facts`,
    and `ui-tui/dist/entry.js --rebuilt_at--> 10:44` beside durable facts. They become false
    on the next restart/render and add no queryable value; reject them before the write seam.
    """
    parsed = [
        {"subject": "hermes-gateway.service", "relation": "started_at", "object": "08:35", "confidence": 0.9},
        {"subject": "ui-tui/dist/entry.js", "relation": "rebuilt_at", "object": "10:44", "confidence": 0.9},
        {"subject": "lemmalog-factgen", "relation": "log_field", "object": "facts", "confidence": 0.9},
        {"subject": "hermes-gateway.service", "relation": "pid", "object": "2830588", "confidence": 0.9},
        {"subject": "lemmalog", "relation": "snapshot_mtime", "object": "09:36:31", "confidence": 0.9},
        {"subject": "lemmalog", "relation": "runs_today_facts", "object": "44 71 48 67 108 34 35", "confidence": 0.9},
        {"subject": "svc", "relation": "version", "object": "1.2.3", "confidence": 0.9},
    ]
    kept, drops = sweep._filter_facts(parsed, declared=set(), allow=set(), deny=set())
    kept_triples = {(f["subject"], f["relation"], f["object"]) for f in kept}
    assert ("svc", "version", "1.2.3") in kept_triples
    assert len(kept) == 1, kept
    assert {d["reason"] for d in drops} == {"transient_relation"}


def test_no_intake_cap_keeps_every_validated_row(sweep):
    """The intake cap was removed 2026-11-25 (user decision): it dropped 30-90 real facts per
    session as `cap_exceeded`. Every row that passes validation now lands, in the model's order."""
    prose = [{"subject": f"svc{i}", "relation": "current_value",
              "object": "needs a restart", "confidence": 0.9} for i in range(20)]
    shas = [{"subject": f"repo{i}", "relation": "sha",
             "object": f"a1b2c3{i:02d}", "confidence": 0.9} for i in range(6)]
    kept, drops = sweep._filter_facts(prose + shas, declared={"current_value", "sha"},
                                      allow=set(), deny=set())
    assert len(kept) == 26, len(kept)
    assert [f["relation"] for f in kept] == ["current_value"] * 20 + ["sha"] * 6
    assert not any(d["reason"] == "cap_exceeded" for d in drops)


def test_a_count_is_not_a_state(sweep):
    """br-zb8 follow-up, measured live: the block injected "105 tests passing" as current truth.

    It had been true two rounds earlier and was false by the time it was rendered — twice in one
    session. A count is a run artifact (the manifest keeps it with its timestamp); the slot it
    occupies must stay free for a state. The pattern stays narrow because a digit alone is an
    identifier, and a broader rule would eat real facts.
    """
    parsed = [
        {"subject": "lemmalog-end-session-factgen", "relation": "status", "object": "105 tests passing", "confidence": 0.9},
        {"subject": "lemmalog", "relation": "status", "object": "10 open beads", "confidence": 0.9},
        {"subject": "EmanuelNog/generalconf", "relation": "current_value", "object": "126 commits", "confidence": 0.9},
        # The shapes the first rule missed, found in the rendered block AFTER it was in place:
        # "lemmalog --status--> 0 count-shaped statuses" survived because the counted noun was
        # not in the list. A count of anything in a state slot is the same defect.
        {"subject": "lemmalog", "relation": "status", "object": "0 count-shaped statuses", "confidence": 0.9},
        {"subject": "SKILL.md", "relation": "status", "object": "7 sections", "confidence": 0.9},
        {"subject": "gateway", "relation": "status", "object": "3 records", "confidence": 0.9},
        {"subject": "lemmalog-mcp", "relation": "status", "object": "15 tools exposed", "confidence": 0.9},
        # Real STATES that begin with a number and must NOT be read as counts.
        {"subject": "nous", "relation": "status", "object": "402 Payment Required", "confidence": 0.9},
        {"subject": "WSL", "relation": "current_value", "object": "16 GB RAM", "confidence": 0.9},
        # Durable identifiers that MUST survive: a digit is not a measurement.
        {"subject": "opencode-go", "relation": "current_value", "object": "deepseek-v4.1-flash", "confidence": 0.9},
        {"subject": "llama.cpp", "relation": "status", "object": "healthy", "confidence": 0.9},
        {"subject": "pc2", "relation": "current_value", "object": "100.103.247.116", "confidence": 0.9},
    ]
    kept, drops = sweep._filter_facts(parsed, declared={"status", "current_value"},
                                     allow=set(), deny=set())
    kept_triples = {(f["subject"], f["relation"], f["object"]) for f in kept}
    reasons = {d["reason"] for d in drops}
    assert "measurement_not_a_state" in reasons, reasons
    for subj, rel, obj in [("lemmalog-end-session-factgen", "status", "105 tests passing"),
                           ("lemmalog", "status", "10 open beads"),
                           ("EmanuelNog/generalconf", "current_value", "126 commits")]:
        assert (subj, rel, obj) not in kept_triples, (subj, obj)
    assert ("lemmalog-mcp", "status", "15 tools exposed") not in kept_triples
    for subj, rel, obj in [("nous", "status", "402 Payment Required"),
                           ("WSL", "current_value", "16 GB RAM"),
                           ("opencode-go", "current_value", "deepseek-v4.1-flash"),
                           ("llama.cpp", "status", "healthy"),
                           ("pc2", "current_value", "100.103.247.116")]:
        assert (subj, rel, obj) in kept_triples, (subj, obj)


def test_a_bead_status_is_not_stored_because_it_goes_stale_in_hours(sweep):
    """The block rendered nine CLOSED beads as `open` (2026-11-23).

    `br` is the authority and answers in one command; the store's copy is written only by a sweep
    of the conversation that changed it, so it is wrong from the moment the change happens
    elsewhere. Notes about a bead are knowledge and must survive — only the status is refused.
    """
    parsed = [
        {"subject": "br-gx5.71", "relation": "status", "object": "open", "confidence": 0.9},
        {"subject": "br-gx5.24", "relation": "status", "object": "closed", "confidence": 0.9},
        # A bead's FINDING is memory; only its workflow state is a query away.
        {"subject": "br-gx5.84", "relation": "note", "object": "retract deletes the row", "confidence": 0.9},
        # Not a bead id: the rule must not eat an ordinary subject that starts with "br-".
        {"subject": "branch-5", "relation": "status", "object": "merged", "confidence": 0.9},
    ]
    kept, drops = sweep._filter_facts(parsed, declared={"status", "note"}, allow=set(), deny=set())
    kept_triples = {(f["subject"], f["relation"], f["object"]) for f in kept}
    assert ("br-gx5.71", "status", "open") not in kept_triples
    assert ("br-gx5.24", "status", "closed") not in kept_triples
    assert "bead_status_is_queryable" in {d["reason"] for d in drops}
    assert ("br-gx5.84", "note", "retract deletes the row") in kept_triples, "the finding must survive"
    assert ("branch-5", "status", "merged") in kept_triples, "a non-bead subject is not a bead"


def test_a_past_tense_status_becomes_a_note(sweep):
    """br-gx5.59(2): 'was 8 failed' in a status slot reads as current truth forever.

    The store is bitemporal — WHEN a value was true lives in the edge window — so the tense
    belongs there, not in the object. Rehomed rather than dropped: the wording is information.
    """
    parsed = [
        {"subject": "scripts suite", "relation": "status", "object": "was 8 failed", "confidence": 0.9},
        {"subject": "portability lint", "relation": "current_value", "object": "previously 15 FAIL", "confidence": 0.9},
        {"subject": "svc", "relation": "status", "object": "running", "confidence": 0.9},
    ]
    kept, drops = sweep._filter_facts(parsed, declared={"status", "current_value"},
                                     allow=set(), deny=set())
    pairs = {(f["subject"], f["relation"], f["object"]) for f in kept}
    assert ("scripts suite", "note", "was 8 failed") in pairs, pairs
    assert ("portability lint", "note", "previously 15 FAIL") in pairs, pairs
    # A present-tense value keeps its functional slot.
    assert ("svc", "status", "running") in pairs, pairs
    assert not any(f["subject"] == "scripts suite" and f["relation"] == "status" for f in kept)
    """br-gx5.52: measured 2026-11-22, `agentuser --path` had held 136 distinct values.

    A functional slot holds ONE current value per (subject, relation); a stand-in subject makes
    unrelated facts evict each other, so the slot stops meaning anything. The prompt forbids it
    (SUBJECT_SPECIFICITY_RULE); this asserts the write-time net.
    """
    parsed = [
        {"subject": "agentuser", "relation": "path", "object": "/home/agentuser/x", "confidence": 0.9},
        {"subject": "agentuser", "relation": "sha", "object": "deadbeef", "confidence": 0.9},
        {"subject": "agentuser", "relation": "note", "object": "keeps his notes here", "confidence": 0.9},
        {"subject": "agentuser", "relation": "status", "object": "awake", "confidence": 0.9},
        {"subject": "dockerd", "relation": "path", "object": "/run/docker.sock", "confidence": 0.9},
        {"subject": "pc2", "relation": "version", "object": "7.2.15", "confidence": 0.9},
    ]
    declared = {"path", "sha", "note", "status", "version"}
    # cap=20 is the production cap; cap=0 means "keep none" and would mask the behaviour here.
    kept, drops = sweep._filter_facts(parsed, declared=declared, allow=set(), deny=set())
    kept_pairs = {(f["subject"], f["relation"]) for f in kept}
    reasons = {d["reason"] for d in drops}
    # The component relations that had held 136 / 30 distinct values under the stand-in subject.
    assert ("agentuser", "path") not in kept_pairs, kept_pairs
    assert ("agentuser", "sha") not in kept_pairs, kept_pairs
    assert "generic_subject_component_fact" in reasons, reasons
    # A NOTE and the OWNER'S OWN STATUS survive: only component relations collide, and
    # `agentuser` is the store's canonical owner subject (br-gx5.24).
    assert ("agentuser", "note") in kept_pairs, kept_pairs
    assert ("agentuser", "status") in kept_pairs, kept_pairs
    # A real component and a real host keep their component facts.
    assert ("dockerd", "path") in kept_pairs and ("pc2", "version") in kept_pairs, kept_pairs


def test_the_observe_line_parser_accepts_a_trailing_field(sweep):
    """br-gx5.85: `added=.. escalations=..` is a machine contract between CLI and sweep.

    Adding `suppressed=` BEFORE escalations made every count read zero and 31 tests fail. New
    fields go at the end, and the parser accepts both the old and the new line.
    """
    counts, _ = sweep.parse_observe_report(
        "added=2 updated=0 noop=1 escalations=0 suppressed=3\n")
    assert counts == {"added": 2, "updated": 0, "noop": 1, "escalations": 0,
                      "suppressed": 3}
    counts, _ = sweep.parse_observe_report("added=2 updated=0 noop=1 escalations=0")
    assert counts["suppressed"] == 0, "an older CLI line must still parse"


def test_a_paid_failure_is_recorded_instead_of_retried(sweep, tmp_path, monkeypatch):
    """br-gx5.85: the `paid` clause was unreachable for the failures it exists for.

    A blank `reason` is not the only shape of a zero-fact run: `error` + `no_facts_parsed`
    with provider_calls > 0 wrote NO state record, so `_already_swept` read `paid: False` and
    the same bytes were sent — and paid for — again on the next sweep.
    """
    written = {}
    monkeypatch.setattr(sweep, "_write_counts",
                        lambda env, state: written.update(state))
    env = {"dir": tmp_path}
    result = {"status": "error", "reason": "no_facts_parsed", "provider_calls": 3,
              "facts_written": 0, "bytes_hash": "h-1", "started_at": "t0"}
    sweep._write_state(env, result, "s1")
    rec = written["sessions"]["s1"]
    # attempts counts paid CALLS: result said provider_calls=3
    assert rec["paid"] is True and rec["attempts"] == 3
    assert rec["class"] == "no_facts_parsed" and rec["hash"] == "h-1"
    assert sweep._already_swept(written, "s1", "h-1") is True


def test_manifest_answer_is_the_one_predicate_both_surfaces_use(sweep, monkeypatch):
    """br-gx5.92: reconcile asks the sweep's predicate, not the manifest hash.

    A hash match only proves a run happened. The sweep's answer also knows whether a paid
    zero-candidate failure still owes its ONE re-ask — adopt that and the re-ask never happens.
    """
    state = {"sessions": {"s1": {"hash": "h", "status": "ok", "paid": False}}}
    monkeypatch.setattr(sweep, "_read_state", lambda env: state)
    assert sweep.manifest_answer({}, "s1", "h") is True

    state["sessions"]["s1"] = {"hash": "h", "status": "error", "paid": True,
                               "parsed_candidates": 0, "finish_reason": "stop",
                               "attempts": 1}
    assert sweep.manifest_answer({}, "s1", "h") is False, "the re-ask is still owed"

    state["sessions"]["s1"]["attempts"] = 2
    assert sweep.manifest_answer({}, "s1", "h") is True, "the cap is spent"

    state["sessions"]["s1"] = {"hash": "h", "status": "error", "paid": True,
                               "parsed_candidates": 4, "finish_reason": "stop",
                               "attempts": 1}
    assert sweep.manifest_answer({}, "s1", "h") is True, "a filter verdict is an answer"
    assert sweep.manifest_answer({}, "s1", "other") is False, "new content, new question"

def test_a_paid_zero_fact_run_is_not_rebilled(sweep):
    """br-gx5.60: `no_facts_parsed` is a PAID decision, not a transport failure.

    The predicate used to accept only status "ok", so a session whose extraction billed the
    provider and then found nothing stayed eligible: every later sweep sent the same bytes and
    paid again for the same answer. Measured on an oversized transcript: 210k input tokens,
    0 facts, reason "no_facts_parsed".
    """
    stamp = "hash-abc"
    state = {"sessions": {"s1": {"hash": stamp, "status": "error", "paid": True,
                                 "reason": "no_facts_parsed"}}}
    assert sweep._already_swept(state, "s1", stamp) is True, "a billed decision must not re-queue"

    # A provider failure never bills and writes no manifest: still retryable.
    state = {"sessions": {"s2": {"hash": stamp, "status": "error", "paid": False}}}
    assert sweep._already_swept(state, "s2", stamp) is False

    # br-gx5.92: a paid zero-candidate failure with a COMPLETE reply owes exactly one re-ask.
    retryable = {"hash": stamp, "status": "error", "paid": True, "parsed_candidates": 0,
                 "finish_reason": "stop", "attempts": 1}
    assert sweep._already_swept({"sessions": {"s4": retryable}}, "s4", stamp) is False
    # The cap is spent after the re-ask, a filter verdict is an answer, and a length cut has
    # already spent its second call in truncated_retry.
    assert sweep._already_swept({"sessions": {"s4": dict(retryable, attempts=2)}}, "s4", stamp) is True
    assert sweep._already_swept({"sessions": {"s4": dict(retryable, parsed_candidates=3)}},
                                "s4", stamp) is True
    assert sweep._already_swept({"sessions": {"s4": dict(retryable, finish_reason="length")}},
                                "s4", stamp) is True

    # Content that changed is a new question, even for a session already paid for.
    state = {"sessions": {"s3": {"hash": stamp, "status": "ok", "paid": True}}}
    assert sweep._already_swept(state, "s3", "hash-other") is False

    # An ok run stays done, paid flag or not (older state files predate the flag).
    state = {"sessions": {"s4": {"hash": stamp, "status": "ok"}}}
    assert sweep._already_swept(state, "s4", stamp) is True


SESSION_SCHEMA = """
CREATE TABLE sessions (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, model TEXT, model_config TEXT,
    system_prompt TEXT, started_at REAL NOT NULL, ended_at REAL, end_reason TEXT,
    message_count INTEGER DEFAULT 0, billing_provider TEXT, billing_base_url TEXT,
    billing_mode TEXT
);
CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, role TEXT NOT NULL,
    content TEXT, tool_call_id TEXT, tool_calls TEXT, tool_name TEXT,
    timestamp REAL NOT NULL, active INTEGER NOT NULL DEFAULT 1, api_content TEXT
);
"""


def make_db(path: Path, sessions: list[dict]) -> Path:
    """Minimal state.db: only the columns the sweep reads.

    sessions: [{id, source, system_prompt, started_at, ended_at, model, model_config,
                messages: [(role, content, timestamp, {api_content, tool_calls})]}]
    """
    con = sqlite3.connect(path)
    con.executescript(SESSION_SCHEMA)
    for s in sessions:
        msgs = s.get("messages") or []
        con.execute(
            "insert into sessions (id, source, model, model_config, system_prompt, started_at,"
            " ended_at, end_reason, message_count, billing_provider, billing_base_url, billing_mode)"
            " values (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                s["id"], s.get("source", "cli"), s.get("model", "deepseek-v4.1-flash"),
                json.dumps(s["model_config"]) if s.get("model_config") else None,
                s.get("system_prompt", "SYSTEM PROMPT"),
                s.get("started_at", 1000.0), s.get("ended_at", 2000.0), s.get("end_reason", "test"),
                len(msgs), s.get("billing_provider", "opencode-go"),
                s.get("billing_base_url", "https://opencode.ai/zen/go/v1"), "chat_completions",
            ),
        )
        for role, content, ts, *rest in msgs:
            extra = rest[0] if rest else {}
            con.execute(
                "insert into messages (session_id, role, content, api_content, tool_call_id,"
                " tool_calls, timestamp, active) values (?,?,?,?,?,?,?,1)",
                (s["id"], role, content, extra.get("api_content"), extra.get("tool_call_id"),
                 json.dumps(extra["tool_calls"]) if extra.get("tool_calls") else None, ts),
            )
    con.commit()
    con.close()
    return path


def run_cli(store: Path, *args, payload: str | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ, LEMMALOG_MCP_PATH=str(store))
    return subprocess.run(
        [str(CLI), *args], env=env, capture_output=True, text=True,
        input=payload if payload is not None else None,
        stdin=subprocess.DEVNULL if payload is None else None,
    )


def edges(store: Path) -> list[tuple]:
    out = run_cli(store, "dump", "--pred", "edge").stdout
    return [parse_edge(line) for line in out.splitlines() if line.startswith("edge(")]


def current(store: Path) -> set[tuple[str, str, str]]:
    rows = run_cli(store, "dump", "--pred", "current").stdout.splitlines()
    got = set()
    for line in rows:
        if not line.startswith("current(") or not line.endswith(")"):
            continue
        body = line[len("current("):-1]
        subj, rest = body.split(", ", 1)
        rel, obj = rest.split(", ", 1)
        got.add((subj, rel, obj))
    return got


def parse_edge(line: str):
    body = line[len("edge("):-1]
    parts = body.rsplit(", ", 3)
    subj_rel_obj, vf, vt, at = parts[0], int(parts[1]), int(parts[2]), int(parts[3])
    subj, rest = subj_rel_obj.split(", ", 1)
    rel, obj = rest.split(", ", 1)
    return (subj, rel, obj, vf, vt, at)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Call:
    """One recorded extraction-model invocation."""

    def __init__(self, messages, request):
        self.messages = messages
        self.request = request


class FakeExtractor:
    """Stands in for the provider call. Counts calls; can fail, stall or return text."""

    def __init__(self, text="", *, fail=False, delay=0.0, usage=None):
        self.text = text
        self.fail = fail
        self.delay = delay
        self.calls: list[Call] = []
        self.usage = usage or {}

    def __call__(self, messages, request):
        self.calls.append(Call(messages, request))
        if self.delay:
            time.sleep(self.delay)
        if self.fail:
            raise RuntimeError("provider exploded")
        return self.text, self.usage


def base_session(session_id="s1", source="cli", ts=(1500.0, 1600.0), facts_obj=None):
    """A two-turn session. facts_obj plugs the object named in the extractor output."""
    obj = facts_obj or "8080"
    return {
        "id": session_id,
        "source": source,
        "system_prompt": "You are Hermes. Project pc1.",
        "started_at": ts[0],
        "messages": [
            ("user", f"the proxy listens on {obj}", ts[0]),
            ("assistant", f"ok, it is {obj}", ts[1]),
        ],
    }


def declare(store: Path, *relations: str) -> None:
    """Install `exclusive("rel")` — P3 ships the real batch; a sweep test needs it live."""
    rules = " ".join(f'exclusive("{r}").' for r in relations)
    if rules:
        p = run_cli(store, "rules", "--rules", rules)
        assert p.returncode == 0, p.stderr


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """Throwaway store + fixture db + sweep dirs, wired through the module's env knobs.

    The store is seeded with the five `exclusive()` declarations the sweep's vocabulary
    depends on (port/path/sha/budget/timeout are functional only once declared).
    """
    store = tmp_path / "memory.snap"
    db = tmp_path / "state.db"
    home = tmp_path / "sweeps"
    monkeypatch.setenv("LEMMALOG_MCP_PATH", str(store))
    monkeypatch.setenv("LEMMALOG_SWEEP_DB", str(db))
    monkeypatch.setenv("LEMMALOG_SWEEP_DIR", str(home))
    monkeypatch.setenv("LEMMALOG_SWEEP_LOG", str(tmp_path / "sweep.log"))
    # Keep the write-policy home temp: the suite must never read the live home's toggles.
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    declare(store, "port", "path", "sha", "budget", "timeout")
    return {"store": store, "db": db, "dir": home, "tmp": tmp_path}


# ------------------------------------------------------------------- prompt provenance
def test_extraction_prompt_is_v1_from_run_py(sweep):
    """Never invent a fourth prompt: the constant is read from the v1 harness, not copied."""
    text = sweep.load_ext_preamble(RUN_PY)
    assert "Convert the chat turns below into atomic facts" in text
    assert "{turns}" in text and "{rels}" in text and "{date}" in text
    src = RUN_PY.read_text()
    assert text.strip() in src, "prompt must be byte-identical to EXT_PREAMBLE in run.py"
    assert "HARD FORMAT RULES" not in text, "that is the v2 prompt, not v1"


# ------------------------------------------------------------------------- T4.1 / T4.7
def test_t41_sweep_writes_facts_with_zero_agent_action(sweep, env):
    make_db(env["db"], [base_session(facts_obj="8080")])
    ex = FakeExtractor("svc --port[0.9]--> 8080\nsvc --status[0.9]--> listening")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    assert len(ex.calls) == 1, "exactly one extraction call per session"
    assert res["facts_written"] == 2
    assert ("svc", "port", "8080") in current(env["store"])
    assert ("svc", "status", "listening") in current(env["store"])
    log = Path(os.environ["LEMMALOG_SWEEP_LOG"]).read_text().strip().splitlines()
    assert len(log) == 1 and "s1" in log[0] and "facts=2" in log[0]
    # provenance is path + grep-able anchor, never a bare line number
    manifest = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    row = manifest["facts"][0]
    assert row["source"].startswith("state.db:session=s1:msg=")
    assert "state.db" in row["source"]


def test_t47_one_provider_call_per_session_even_with_many_groups(sweep, env):
    sess = {
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [
            ("user", "port is 8080", 1500.0),
            ("assistant", "noted", 1600.0),
            ("user", "now it is 9090", 1700.0),
        ],
    }
    make_db(env["db"], [sess])
    ex = FakeExtractor("svc --port--> 8080\nsvc --port--> 9090")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    assert len(ex.calls) == 1
    assert res["provider_calls"] == 1
    assert res["ts_groups"] == 2, "two message timestamps -> two observe calls, one extraction call"
    assert current(env["store"]) == {("svc", "port", "9090")}


# ---------------------------------------------------------------------------- T1.1-1.3
def test_t11_prefix_identity_against_the_sessions_own_anchor(sweep, env):
    """The sweep's messages[:-1] must be the byte-identical priced prefix the session sent.

    hermes stamps every provider request with a fingerprint of the priced prefix
    (agent/usage_anchor.py); the fixture stores one computed over the same rows, so the
    sweep's own comparison is a real check, not a tautology — see the negative case below.
    """
    sess = base_session()
    prefix = [
        {"role": "system", "content": sess["system_prompt"]},
        {"role": "user", "content": "the proxy listens on 8080"},
        {"role": "assistant", "content": "ok, it is 8080"},
    ]
    sess["model_config"] = {
        "_usage_anchor": {
            "prompt_tokens": 4242, "completion_tokens": 10, "base_count": 3,
            "base_last_role": "assistant",
            "base_last_fp": sweep.message_fingerprint(prefix[-1]),
            "base_prefix_fp": sweep.prefix_fingerprint(prefix),
        }
    }
    make_db(env["db"], [sess])
    ex = FakeExtractor("svc --port--> 8080")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    assert res["prefix_match"] is True
    # and the request really was messages[:-1] + instruction
    sent = ex.calls[0].messages
    assert sent[:-1] == prefix
    assert sent[-1]["role"] == "user"
    assert "atomic facts" in sent[-1]["content"]
    assert res["prefix_fp"] == sess["model_config"]["_usage_anchor"]["base_prefix_fp"]


def test_t13_negative_control_one_byte_of_the_prefix(sweep, env, monkeypatch):
    """One changed byte must break the fingerprint — the guard against a silent refactor.

    The anchored shape is a session with no stored system prompt (the shape every real
    anchored session on this host has), so a mismatch is proven rather than unknown.
    """
    sess = base_session()
    sess["system_prompt"] = ""
    prefix = [
        {"role": "user", "content": "the proxy listens on 8080"},
        {"role": "assistant", "content": "ok, it is 8080"},
    ]
    sess["model_config"] = {"_usage_anchor": {
        "prompt_tokens": 4242, "completion_tokens": 10, "base_count": 2,
        "base_last_role": "assistant",
        "base_last_fp": sweep.message_fingerprint(prefix[-1]),
        "base_prefix_fp": sweep.prefix_fingerprint(prefix),
    }}
    make_db(env["db"], [sess])

    clean = sweep.run_sweep("s1", extractor=FakeExtractor("svc --version--> 1.2.3"),
                            env=env, dry_run=True)
    assert clean["prefix_match"] is True

    real = sweep.session_messages

    def tampered(*a, **kw):
        msgs, meta = real(*a, **kw)
        msgs[0] = dict(msgs[0], content=msgs[0]["content"] + " ")  # one byte
        return msgs, meta

    monkeypatch.setattr(sweep, "session_messages", tampered)
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --version--> 1.2.3"), env=env)
    assert res["prefix_match"] is False, "a changed prefix must not claim a cache hit"


def test_t12_usage_is_recorded_in_the_manifest(sweep, env):
    make_db(env["db"], [base_session()])
    usage = {"prompt_tokens": 10000, "completion_tokens": 40,
             "prompt_tokens_details": {"cached_tokens": 7300},
             "opencode": {"list_cost": 0.00042}}
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080", usage=usage), env=env)
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["cache_read_tokens"] == 7300
    assert m["prompt_tokens"] == 10000
    assert res["cache_read_tokens"] == 7300
    assert m["usd"] == pytest.approx(0.00042)
    assert m["cache_hit_ratio"] == pytest.approx(0.73)


# --------------------------------------------------------------------------------- T4.4
def test_t44_second_sweep_adds_nothing(sweep, env):
    make_db(env["db"], [base_session()])
    ex = FakeExtractor("svc --port--> 8080")
    first = sweep.run_sweep("s1", extractor=ex, env=env)
    assert first["facts_written"] == 1
    before_edges = sorted(edges(env["store"]))
    before_manifest = (env["dir"] / "manifests" / "s1.json").read_bytes()

    ex2 = FakeExtractor("svc --port--> 8080")
    second = sweep.run_sweep("s1", extractor=ex2, env=env)

    assert second["status"] == "skipped"
    assert second["reason"] == "already_swept"
    assert ex2.calls == [], "an already-swept session must not pay for a second extraction"
    assert sorted(edges(env["store"])) == before_edges
    assert (env["dir"] / "manifests" / "s1.json").read_bytes() == before_manifest

    # and a forced re-run is a noop at the engine, not a new edge
    ex3 = FakeExtractor("svc --port--> 8080")
    third = sweep.run_sweep("s1", extractor=ex3, env=env, force=True)
    assert len(ex3.calls) == 1
    assert third["facts_written"] == 0
    assert third["facts"][0]["result"] == "noop"
    assert sorted(edges(env["store"])) == before_edges


# --------------------------------------------------------------------------------- T4.5
def test_t45_out_of_order_fact_is_refused(sweep, env):
    """Session A (newer) is swept first; session B is older and must not close A's edge."""
    store = env["store"]
    run_cli(store, "observe", "--ts", "2500", "--facts", "svc --port--> 9090")
    assert ("svc", "port", "9090") in current(store)

    make_db(env["db"], [{
        "id": "b", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [("user", "the port was 8080", 1500.0)],
    }])
    res = sweep.run_sweep("b", extractor=FakeExtractor("svc --port--> 8080"), env=env)

    assert res["facts_written"] == 0
    assert res["facts"][0]["result"] == "skipped"
    assert res["facts"][0]["reason"] == "older_than_open_edge"
    assert current(store) == {("svc", "port", "9090")}, "B must not displace A"
    assert all(vf <= vt for _s, _r, _o, vf, vt, _at in edges(store))


# --------------------------------------------------------------------------------- T4.6
@pytest.mark.parametrize("source,expected", [
    ("cli", True), ("local", True), ("telegram", True),
    ("subagent", False), ("cron", False), ("oneshot", False),
])
def test_t46_source_allow_list(sweep, env, source, expected):
    make_db(env["db"], [base_session("s1", source=source)])
    before = sha(env["store"])
    ex = FakeExtractor("svc --port--> 8080")
    res = sweep.run_sweep("s1", extractor=ex, env=env)
    if expected:
        assert res["status"] == "ok"
        assert ("svc", "port", "8080") in current(env["store"])
    else:
        assert res["status"] == "skipped"
        assert res["reason"] == "source_not_allowed"
        assert ex.calls == [], "a refused source costs nothing"
        assert sha(env["store"]) == before
        state = json.loads((env["dir"] / "state.json").read_text())
        assert state["skips_by_source"][source] >= 1


# --------------------------------------------------------------------------------- T4.8
def test_t48_failed_or_empty_extraction_writes_nothing(sweep, env):
    make_db(env["db"], [base_session()])
    env["store"].write_bytes(b"")  # an empty but present snapshot
    before = sha(env["store"])
    res = sweep.run_sweep("s1", extractor=FakeExtractor(fail=True), env=env)
    assert res["status"] == "error"
    assert sha(env["store"]) == before
    assert not (env["dir"] / "manifests" / "s1.json").exists(), "a failure is not cached as done"

    res2 = sweep.run_sweep(
        "s1", extractor=FakeExtractor("no facts here, sorry",
                                      usage={"finish_reason": "stop"}), env=env)
    assert res2["status"] == "error"
    assert res2["reason"] == "no_facts_parsed"
    assert sha(env["store"]) == before
    # br-gx5.92: a COMPLETE reply with no candidate earns ONE re-ask, on a different prompt.
    # The fake answers the same prose to both calls, so this run ends paid with the cap spent.
    assert res2["provider_calls"] == 2
    assert res2.get("retry_prompt_sha256"), "the second prompt must be distinguishable"
    state = json.loads((env["dir"] / "state.json").read_text())
    rec = state["sessions"]["s1"]
    assert rec["paid"] is True and rec["attempts"] == 2
    assert state["pending"] == 0 and state["eligible"] == 0, \
        "br-gx5.179: a paid decision whose re-ask is spent is settled, not pending"


# --------------------------------------------------------------------------------- T4.9
def test_t49_budget_abandons_and_writes_nothing(sweep, env):
    make_db(env["db"], [base_session()])
    before = env["store"].write_bytes(b"")
    before = sha(env["store"])
    t0 = time.monotonic()
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080", delay=2.0),
                          env=env, budget=0.5)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.5, f"a slow sweep must be abandoned, not waited on ({elapsed:.1f}s)"
    assert res["status"] == "error"
    assert res["reason"] == "budget_exceeded"
    assert sha(env["store"]) == before


def test_t49_hook_wrapper_returns_within_five_seconds(env, tmp_path):
    """The hook command must hand off and exit; a 10 s sweep must not hold the session close."""
    slow = tmp_path / "slow.py"
    slow.write_text("import time; time.sleep(10)\n")
    payload = json.dumps({"hook_event_name": "on_session_finalize", "session_id": "s1",
                          "cwd": str(tmp_path), "profile": "default", "extra": {}})
    t0 = time.monotonic()
    p = subprocess.run([str(SWEEP_SH), "--hook"], input=payload, text=True,
                       capture_output=True, env=dict(os.environ, LEMMALOG_SWEEP_PY=str(slow)),
                       timeout=30)
    elapsed = time.monotonic() - t0
    assert p.returncode == 0, p.stderr
    assert elapsed < 5.0, f"hook wrapper took {elapsed:.2f}s"


# --------------------------------------------------------------------------------- T5.1
def test_t51_every_allowed_relation_supersedes(sweep, env, tmp_path):
    """Two values per relation in the sweep's allow-list -> exactly one current row, updated=1."""
    store = env["store"]
    declared = " ".join(f'exclusive("{r}").' for r in sweep.DECLARABLE_RELATIONS)
    p = run_cli(store, "rules", "--rules", declared)
    assert p.returncode == 0, p.stderr
    allowed = sweep.allowed_relations(declared=sweep.declared_relations(store, env))
    assert set(sweep.DECLARABLE_RELATIONS) <= set(allowed), allowed
    for rel in allowed:
        # br-gx5.52: list-shaped relations (path, sha, note, tag, …) deliberately do NOT
        # supersede — asserting a second value keeps both open. They are asserted below as
        # multi, which is the behaviour this test now pins for them.
        # ENGINE_MULTI is the engine's compiled MULTI list (src/agent.rs:487): relations in it
        # never supersede, whatever the store declares. Keep it in step with that list.
        ENGINE_MULTI = {"path", "sha", "note"}
        ok, reason = sweep.relation_verdict(rel, declared=set(sweep.DECLARABLE_RELATIONS))
        if rel in ENGINE_MULTI or (not ok and "MULTI" in reason):
            first = run_cli(store, "observe", "--ts", "2000", "--facts", f"svc --{rel}--> one")
            second = run_cli(store, "observe", "--ts", "3000", "--facts", f"svc --{rel}--> two")
            assert "added=" in second.stdout, (rel, second.stdout)
            rows = sorted(c for c in current(store) if c[0] == "svc" and c[1] == rel)
            assert rows == [("svc", rel, "one"), ("svc", rel, "two")], (rel, rows)
            assert first.returncode == 0
            continue
        first = run_cli(store, "observe", "--ts", "2000", "--facts", f"svc --{rel}--> one")
        second = run_cli(store, "observe", "--ts", "3000", "--facts", f"svc --{rel}--> two")
        assert "updated=1" in second.stdout, (rel, second.stdout)
        rows = [c for c in current(store) if c[0] == "svc" and c[1] == rel]
        assert rows == [("svc", rel, "two")], (rel, rows, first.stdout)
        assert first.returncode == 0


# --------------------------------------------------------------------------------- T5.2
def test_multi_prefixed_relations_are_written_as_multi_edges(sweep, env):
    """Open vocabulary: MULTI-prefixed names are not superseding slots, but the engine stores
    them as multi-valued edges, so they are written rather than refused."""
    ok, reason = sweep.relation_verdict("tagged", declared={"tagged"})
    assert ok is False and "MULTI" in reason
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("repo --tagged--> v1.2"), env=env)
    assert res["facts_written"] == 1, res["drops"]
    assert ("repo", "tagged", "v1.2") in current(env["store"])


def test_rendered_cells_is_a_functional_slot(sweep):
    """A rendered-cell count is one measurement per image, not an accumulating tag list.

    The same 10:46 batch wrote both 57x16 and 160x45 and both stayed current because
    `rendered_cells` was neither functional nor declared. The measurement relations are
    functional by name; one current value survives a same-timestamp batch.
    """
    for rel in ("rendered_cells", "rendered_as", "renders_as", "rendered_before"):
        ok, reason = sweep.relation_verdict(rel, declared=set())
        assert ok is True, (rel, reason)
    assert sweep.relation_verdict("rendered", declared=set())[0] is False


def test_rendered_cells_same_timestamp_batch_keeps_one_current_value(sweep, env):
    """The same measurement twice in one batch must leave one current value, the newest.

    This is the live 10:46 batch: the extractor saw 57x16 then 160x45 and wrote both.
    The measurement relations are functional in the engine as well as the sweep, so the
    ordered same-ts batch closes the old value and keeps 160x45 current.
    """
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep(
        "s1",
        extractor=FakeExtractor("1920x1080 image --rendered_cells--> 57x16\n"
                                "1920x1080 image --rendered_cells--> 160x45"),
        env=env)
    assert res["status"] == "ok", res
    values = [row for row in current(env["store"])
              if row[0] == "1920x1080 image" and row[1] == "rendered_cells"]
    assert values == [("1920x1080 image", "rendered_cells", "160x45")], values
    rendered = [e for e in edges(env["store"])
                if e[0] == "1920x1080 image" and e[1] == "rendered_cells"]
    old = [e for e in rendered if e[2] == "57x16"]
    assert len(old) == 1 and old[0][3] == old[0][4] and old[0][4] != 2**63 - 1, rendered
    # the injected context must not show two current readings for one slot
    ctx = run_cli(env["store"], "context",
                  "--query", "1920x1080 image rendered_cells", "--budget", "900").stdout
    hits = [ln for ln in ctx.splitlines() if ln.startswith("current(1920x1080 image")]
    assert hits == ["current(1920x1080 image, rendered_cells, 160x45)"], hits


def test_relation_verdict_rejects_undeclared_lookalikes(sweep):
    """port/path/sha/budget/timeout are only functional once exclusive() says so."""
    ok, reason = sweep.relation_verdict("port", declared=set())
    assert ok is False and "exclusive" in reason
    assert sweep.relation_verdict("port", declared={"port"})[0] is True
    assert sweep.relation_verdict("status", declared=set())[0] is True  # FUNCTIONAL prefix
    assert sweep.relation_verdict("listens", declared={"listens"})[0] is True


# --------------------------------------------------------------------------------- T5.3
def test_t53_ts_grouping_one_observe_per_message_timestamp(sweep, env):
    sess = {
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [
            ("user", "the port is 8080", 1500.0),
            ("assistant", "noted", 1510.0),
            ("user", "no, the port is 9090", 1700.0),
        ],
    }
    make_db(env["db"], [sess])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080\nsvc --port--> 9090"),
                          env=env)
    rows = [e for e in edges(env["store"]) if e[0] == "svc" and e[1] == "port"]
    open_rows = [r for r in rows if r[4] == 2**63 - 1]
    closed = [r for r in rows if r[4] != 2**63 - 1]
    assert len(open_rows) == 1 and open_rows[0][2] == "9090"
    assert len(closed) == 1 and closed[0][2] == "8080"
    assert closed[0][4] == 1700 and closed[0][3] == 1500, "closed at the newer value's ts"
    assert res["ts_groups"] == 2
    ts_by_obj = {f["object"]: f["msg_ts"] for f in res["facts"] if f["result"] != "skipped"}
    assert ts_by_obj == {"8080": 1500, "9090": 1700}


# --------------------------------------------------------------------------------- T5.4
def test_t54_no_inverted_intervals_after_any_sweep(sweep, env):
    """A store edge newer than the whole session: its facts are refused, none invert."""
    store = env["store"]
    run_cli(store, "observe", "--ts", "5000", "--facts", "svc --port--> 9999")
    make_db(env["db"], [{
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [
            ("user", "svc port 8080", 1500.0),
            ("user", "later svc port 8081", 9000.0),
            ("user", "earlier svc port 6060", 1200.0),
        ],
    }])
    res = sweep.run_sweep("s1", extractor=FakeExtractor(
        "svc --port--> 8080\nsvc --port--> 8081\nsvc --port--> 6060"), env=env)
    bad = [e for e in edges(store) if e[3] > e[4]]
    assert bad == [], f"inverted intervals: {bad}"
    reasons = {f["object"]: f.get("reason") for f in res["facts"]}
    assert reasons["8080"] == "older_than_open_edge", reasons
    assert reasons["6060"] == "older_than_open_edge", reasons
    assert reasons["8081"] is None, reasons
    assert ("svc", "port", "8081") in current(store)
    assert res["facts_written"] == 1
    closed = [e for e in edges(store) if e[0] == "svc" and e[4] != 2**63 - 1]
    assert closed == [("svc", "port", "9999", 5000, 9000, closed[0][5])], closed


def test_same_ts_conflict_keeps_newest_and_closes_old(sweep, env):
    """Two values for one slot at one message timestamp: the later line wins and the
    earlier one is closed, not dropped and not left open beside the new one."""
    make_db(env["db"], [{
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 4000.0,
        "messages": [("user", "svc port 8080 or 8081?", 4000.0)],
    }])
    res = sweep.run_sweep("s1", extractor=FakeExtractor(
        "svc --port--> 8080\nsvc --port--> 8081"), env=env)
    open_rows = [e for e in edges(env["store"]) if e[4] == 2**63 - 1]
    assert len(open_rows) == 1 and open_rows[0][2] == "8081", open_rows
    closed = [e for e in edges(env["store"]) if e[4] != 2**63 - 1]
    assert [(e[0], e[1], e[2]) for e in closed] == [("svc", "port", "8080")], closed
    assert res["facts_written"] == 2
    assert {f["object"]: f.get("reason") for f in res["facts"]} == {
        "8080": None, "8081": None}


# ------------------------------------------------------------------------------ manifest
def test_manifest_state_and_modes(sweep, env):
    make_db(env["db"], [base_session()])
    sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"), env=env)
    manifest = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    for key in ("session", "source", "route", "model", "ts_groups", "facts", "drops", "gate_rejects",
                "prefix_fp", "prefix_match", "prompt_tokens", "cache_read_tokens", "usd",
                "duration_s", "started_at", "snapshot", "store_bytes"):
        assert key in manifest, key
    assert manifest["facts"][0]["confidence"] == 0.4
    assert manifest["facts"][0]["ts"] == 1500
    state = json.loads((env["dir"] / "state.json").read_text())
    assert state["last_sweep"]["session"] == "s1"
    assert state["facts_today"] == 1
    assert state["bytes"] > 0
    assert state["pending"] == 0
    assert (env["dir"] / "s1.snap").exists(), "a snapshot is copied before the batch"
    snap_mode = (env["dir"] / "s1.snap").stat().st_mode & 0o777
    assert snap_mode == 0o600
    man_mode = (env["dir"] / "manifests" / "s1.json").stat().st_mode & 0o777
    assert man_mode == 0o600


def test_manifest_counts_gate_rejects(sweep, env, monkeypatch):
    """A refused line is visible in the manifest with its reason, not silently gone."""
    monkeypatch.setenv("LEMMALOG_GATES", "on")
    sess = {"id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
            "messages": [("user", "svc listens on 8080, nothing else", 1500.0)]}
    make_db(env["db"], [sess])
    res = sweep.run_sweep("s1", extractor=FakeExtractor(
        "svc --port--> 8080\nsvc --port--> 9090"), env=env)
    man = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert man["gate_rejects"] == {"gate:object_not_in_transcript": 1}
    assert res["facts_written"] == 1


def test_all_candidates_land_without_a_cap(sweep, env):
    sess = {
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [("user", " ".join(f"svc{i} listens on 8080" for i in range(30)), 1500.0)],
    }
    make_db(env["db"], [sess])
    text = "\n".join(f"svc{i} --port--> 8080" for i in range(30))
    res = sweep.run_sweep("s1", extractor=FakeExtractor(text), env=env)
    assert res["facts_written"] == 30, res["drops"]
    assert not any(d["reason"] == "cap_exceeded" for d in res["drops"])
    assert all(f["confidence"] == 0.4 for f in res["facts"])
    lines = run_cli(env["store"], "dump", "--pred", "edge").stdout
    assert len([l for l in lines.splitlines() if l.startswith("edge(svc")]) == 30


def test_person_shaped_subject_dropped_and_counted(sweep, env):
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("ALEX --status--> tired\nsvc --status--> up"),
                          env=env)
    assert res["facts_written"] == 1
    assert any(d["reason"] == "subject_not_allowed" for d in res["drops"])
    assert current(env["store"]) == {("svc", "status", "up")}


# ------------------------------------------- br-gx5.24: the owner subject, third parties out
def test_br_gx524_overlay_rewrites_only_the_alex_rules(sweep):
    """The prompt asks for `user`; every other byte of v1 is still run.py's."""
    v1 = sweep.load_ext_preamble(RUN_PY)
    prompt, meta = sweep.apply_subject_overlay(v1)

    assert "as user" in prompt
    assert "as ALEX" not in prompt
    assert meta["prompt_subject"] == "user"
    assert meta["store_subject"] == sweep.STORE_SUBJECT
    # v1 carries one ALEX rule (v2's restatement is not in the v1 constant), so the
    # overlay must record exactly that one edit and nothing else.
    assert len(meta["rewrites"]) == 1
    # undoable substitution, not a new prompt: reverse it and v1 comes back byte-identical
    for row in meta["rewrites"]:
        prompt = prompt.replace(row["to"], row["from"])
    assert prompt == v1


def test_br_gx524_alex_is_still_dropped_and_user_is_kept(sweep, env):
    """The two halves of the collision: ALEX still dies, the owner token now lives."""
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep(
        "s1", extractor=FakeExtractor("ALEX --status--> tired\nuser --status--> awake"), env=env)

    assert res["facts_written"] == 1
    assert [(d["reason"], d["subject"]) for d in res["drops"]] == [
        ("subject_not_allowed", "ALEX")]
    # `user` is the token the prompt names but the engine refuses (src/agent.rs:97), so it
    # is stored under the owner subject the engine accepts — the fact survives instead of
    # being lost at the write boundary.
    assert current(env["store"]) == {(sweep.STORE_SUBJECT, "status", "awake")}
    assert res["facts"][0]["subject"] == sweep.STORE_SUBJECT


def test_br_gx524_owner_name_variants_normalise_to_one_subject(sweep, env):
    """`Nog` is person-shaped and passes the lowercase-shape test: it must normalise."""
    assert sweep.canonical_subject("Nog") == sweep.STORE_SUBJECT
    assert sweep.canonical_subject("nog-s") == sweep.STORE_SUBJECT
    assert sweep.canonical_subject("Sonarr") == "Sonarr"
    # `the user` is not the owner token — it stays denied and countable
    assert sweep.subject_allowed("the user", set(), set()) is False
    assert sweep.subject_allowed("Alex", set(), set()) is False

    make_db(env["db"], [base_session()])
    res = sweep.run_sweep(
        "s1", extractor=FakeExtractor("Nog --status--> resting\nnog-s --status--> resting"),
        env=env)

    assert res["facts_written"] >= 1
    assert {s for s, _, _ in current(env["store"])} == {sweep.STORE_SUBJECT}


def test_br_gx524_manifest_records_prompt_subject_and_hash(sweep, env):
    """An audit must see the token and a hash of the exact prompt, from the manifest."""
    make_db(env["db"], [base_session()])
    sweep.run_sweep("s1", extractor=FakeExtractor("user --status--> awake"), env=env)

    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["prompt_subject"] == "user"
    assert m["store_subject"] == sweep.STORE_SUBJECT
    assert len(m["prompt_overlay"]) == 1
    assert "as user" in m["prompt_overlay"][0]["to"]
    assert "as ALEX" in m["prompt_overlay"][0]["from"], "the pair records what it replaced"
    assert len(m["prompt_sha256"]) == 64 and m["prompt_chars"] > 1000
    # the hash is of the prompt that was actually sent, not of the v1 preamble
    sent = sweep.instruction_for(
        sweep.apply_subject_overlay(sweep.load_ext_preamble(RUN_PY))[0],
        sweep.allowed_relations(sweep.declared_relations(env["store"], env)),
        time.strftime("%Y-%m-%d", time.localtime(1000.0)))
    assert m["prompt_sha256"] == hashlib.sha256(sent.encode("utf-8")).hexdigest()


def test_secret_shaped_object_refused(sweep, env):
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep(
        "s1", extractor=FakeExtractor("svc --sha--> ghp_0123456789abcdefghijABCDEFGHIJ0123"), env=env)
    assert res["facts_written"] == 0
    assert res["drops"][0]["reason"] == "secret_shaped"


# ------------------------------------------------------------------------- route pinning
def test_route_pins_the_sessions_own_route_and_cache_scope(sweep, monkeypatch):
    """T1.6 in practice: the sweep must ride the session's provider/model, not an aux route."""
    monkeypatch.setenv("OPENCODE_GO_API_KEY", "test-key-not-a-secret")
    sess = {"id": "local-abc", "model": "deepseek-v4.1-flash", "billing_provider": "opencode-go",
            "billing_base_url": "https://opencode.ai/zen/go/v1", "model_config": {}}
    route = sweep.resolve_route(sess, {"envfile": Path("/nonexistent")}, "local-abc")
    assert route["url"] == "https://opencode.ai/zen/go/v1/chat/completions"
    assert route["model"] == "deepseek-v4.1-flash"
    # opencode-go rejects a request without this header (400 MissingSessionID, measured) and
    # uses it to pin the backend that holds the prompt cache, so it is part of the route.
    assert route["headers"]["x-opencode-session"] == "local-abc"
    assert sweep.affinity_key("cron_nightly_20261119_200004") == "cron_nightly"
    assert sweep.affinity_key("cron_nightly_20261118_200004") == "cron_nightly"


def test_store_silent_drop_is_never_reported_as_written(sweep, env, monkeypatch):
    """Found live: a comma makes the store drop an object with no other trace.

    br-gx5.37 changed the REMEDY: a comma object that survives the 8-word prose rule is
    now sanitised and kept, not dropped by the sweep. What must not regress is the second
    half — when a line still reaches a store whose validator disagrees, the manifest
    reports what the store did, not what we expected.
    """
    make_db(env["db"], [{
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [("user", "the mod changes nothing, it only proxies d3d11", 1500.0)],
    }])
    res = sweep.run_sweep(
        "s1", extractor=FakeExtractor("EDVR --status--> modifies no game file, memory or code"),
        env=env)
    assert res["facts_written"] == 1, res["drops"]
    assert ("EDVR", "note", "modifies no game file memory or code") in current(env["store"])
    assert res["sanitized_punctuation"] == 1

    # and if such a line does reach the store (a validator that drifted from the engine's),
    # the manifest must report what the store did, not what we expected
    monkeypatch.setattr(sweep, "entity_problem", lambda text: None)
    res2 = sweep.run_sweep(
        "s1", extractor=FakeExtractor("EDVR --status--> modifies no game file, memory or code"),
        env=env, force=True)
    assert res2["facts_written"] == 0
    assert res2["facts"][0]["result"] in ("dropped", "unknown"), res2["facts"][0]


# --------------------------------------------------------------------------- hook surface
def test_hook_payload_from_the_real_fire_site(sweep):
    """Captured verbatim from lifecycle.finalize_session via a registered shell hook."""
    payload = json.dumps({
        "hook_event_name": "on_session_finalize", "tool_name": None, "tool_input": None,
        "session_id": "20261119_212321_0f44ee", "cwd": "/home/agentuser",
        "profile": "default",
        "extra": {"platform": "cli", "reason": "probe",
                  "telemetry_schema_version": "hermes.observer.v1", "kanban_task_id": ""},
    })
    assert sweep.session_id_from_payload(payload) == "20261119_212321_0f44ee"
    assert sweep.session_id_from_payload("") is None
    assert sweep.session_id_from_payload("{}") is None
    assert sweep.session_id_from_payload("not json") is None
    # on_session_end (the trap: fires every turn, no transcript) must not be accepted as a boundary
    assert sweep.session_id_from_payload(
        json.dumps({"hook_event_name": "on_session_end", "session_id": "x"})) is None


# --------------------------------------------- br-gx5.29: internal roles stay home
def test_br_gx529_session_meta_rows_never_reach_the_provider(sweep, env):
    """Measured: session 20261114_123416_1848cfc4 (telegram, 33 messages) died with
    provider HTTP 400 'chat message role session_meta is not supported by the router gRPC
    frontend'. The row is bookkeeping; the chat around it is the extraction's whole input.
    The request must carry chat roles only, the mapping back to the transcript rows must
    survive the gap, and the fact must still come out of the surrounding turns.
    """
    sess = base_session("m1", source="telegram")
    sess["messages"] = [
        ("session_meta", '{"platform": "telegram", "chat_id": 42}', 1500.0),
        ("user", "the proxy listens on 8080", 1501.0),
        ("session_meta", '{"turn": 1}', 1502.0),
        ("assistant", "ok, it is 8080", 1503.0),
    ]
    make_db(env["db"], [sess])

    # The reconstruction itself: chat roles only, counted, and row indices not shifted.
    session = sweep.read_session(env["db"], "m1")
    msgs, meta = sweep.session_messages(session)
    assert [m["role"] for m in msgs] == ["system", "user", "assistant"], msgs
    assert meta["row_indices"] == [None, 1, 3], meta["row_indices"]
    assert meta["dropped_roles"] == {"session_meta": 2}

    ex = FakeExtractor("svc --port--> 8080")
    res = sweep.run_sweep("m1", extractor=ex, env=env)

    assert res["status"] == "ok", res
    assert res["facts_written"] == 1
    sent_roles = [m["role"] for m in ex.calls[0].messages]
    assert "session_meta" not in sent_roles, sent_roles
    assert set(sent_roles) <= set(sweep.CHAT_ROLES)
    # the surrounding turns arrived in order and the fact was mined from them
    assert [m["content"] for m in ex.calls[0].messages if m["role"] == "user"][:1] == [
        "the proxy listens on 8080"]
    assert ("svc", "port", "8080") in current(env["store"])
    # the drop is observable, never silent
    assert res["dropped_roles"] == {"session_meta": 2}
    manifest = json.loads((env["dir"] / "manifests" / "m1.json").read_text())
    assert manifest["dropped_roles"] == {"session_meta": 2}
    log = Path(os.environ["LEMMALOG_SWEEP_LOG"]).read_text().strip().splitlines()
    assert "dropped_roles=session_meta:2" in log[-1], log[-1]


def test_br_gx529_a_transcript_of_only_internal_rows_is_skipped_not_billed(sweep, env):
    """Nothing chat-shaped to extract: skip it (a terminal state the mark can record),
    never pay for an empty prompt and never retry it forever as an 'error'."""
    sess = base_session("m2")
    sess["messages"] = [("session_meta", '{"platform": "telegram"}', 1500.0)]
    make_db(env["db"], [sess])
    ex = FakeExtractor("")

    res = sweep.run_sweep("m2", extractor=ex, env=env)

    assert res["status"] == "skipped" and res["reason"] == "no_chat_rows", res
    assert ex.calls == [] and res["provider_calls"] == 0
    assert res["dropped_roles"] == {"session_meta": 1}
    assert not (env["dir"] / "manifests" / "m2.json").exists()


# =========================================================== P6b: br-gx5.21 / .22 / .20
# Three production defects found on the live sweep. Each test below fails on the code
# that shipped, and the engine is the real one (only the extractor is fake).
FACTS_LIB = SCRIPTS / "lemmalog-facts-lib.py"
RECONCILE_PY = SCRIPTS / "lemmalog-reconcile.py"


def load_path(name: str, path: Path):
    import importlib.util as _ilu

    spec = _ilu.spec_from_file_location(name, path)
    mod = _ilu.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def rec(sweep):
    """The reconcile module, imported against the same sweep module object."""
    return load_path("lemmalog_reconcile", RECONCILE_PY)


# ------------------------------------------------------------------ br-gx5.21 (P1) source
def test_br_gx521_tui_session_is_swept(sweep, env):
    """The DB `source` vocabulary has `tui` for interactive sessions; it must be allowed.

    live: two interactive sessions were refused as source_not_allowed with source=tui.
    """
    make_db(env["db"], [base_session("s1", source="tui")])
    ex = FakeExtractor("svc --port--> 8080")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    assert res["status"] == "ok", res
    assert res["source"] == "tui" and res["source_origin"] == "db"
    assert ("svc", "port", "8080") in current(env["store"])


def test_br_gx521_payload_platform_is_the_fallback_when_the_row_has_no_source(sweep, env):
    """No DB source: the hook's platform decides (it is the same surface, other vocabulary)."""
    make_db(env["db"], [base_session("s1", source="")])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"), env=env,
                          platform="tui")
    assert res["status"] == "ok", res
    assert res["source"] == "tui" and res["source_origin"] == "payload"
    assert ("svc", "port", "8080") in current(env["store"])


def test_br_gx521_db_source_wins_and_exclusion_is_not_overridable(sweep, env):
    """The row is authoritative: platform=tui must not launder a cron session, and a
    platform=subagent payload must not disqualify a cli row."""
    make_db(env["db"], [base_session("s1", source="cli"), base_session("s2", source="cron")])

    a = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"), env=env,
                        platform="subagent")
    assert a["status"] == "ok" and a["source"] == "cli" and a["source_origin"] == "db"

    ex = FakeExtractor("svc --port--> 9090")
    b = sweep.run_sweep("s2", extractor=ex, env=env, platform="tui")
    assert b["status"] == "skipped" and b["reason"] == "source_not_allowed"
    assert ex.calls == [], "an excluded source costs nothing even with an allowed platform"


def test_br_gx521_hook_payload_carries_the_platform(sweep):
    payload = json.dumps({
        "hook_event_name": "on_session_finalize", "session_id": "20261119_212321_0f44ee",
        "cwd": "/home/agentuser", "profile": "default",
        "extra": {"platform": "tui", "reason": "shutdown"},
    })
    assert sweep.hook_fields_from_payload(payload) == {
        "session_id": "20261119_212321_0f44ee", "platform": "tui"}
    assert sweep.hook_fields_from_payload("not json") == {}
    assert sweep.hook_fields_from_payload("") == {}
    # not a boundary -> no fields at all, even though it carries a session id
    assert sweep.hook_fields_from_payload(json.dumps(
        {"hook_event_name": "on_session_end", "session_id": "x"})) == {}


def test_br_gx521_eligible_sessions_include_tui(sweep, env):
    make_db(env["db"], [base_session("s1", source="tui"), base_session("s2", source="subagent")])
    assert sweep.eligible_sessions(env) == ["s1"]
    assert set(sweep.ALLOWED_SOURCES) >= {"tui", "cli", "local", "telegram"}
    assert not set(sweep.ALLOWED_SOURCES) & {"subagent", "cron", "oneshot"}


# ------------------------------------------------------------------ br-gx5.22 (P2) window
def _long_session(session_id: str = "s1", n: int = 9, chars: int = 60_000) -> dict:
    """Alternating turns, each ~chars/4 tokens: ~135k tokens, over the old 120k refusal."""
    msgs = []
    for i in range(n):
        role = "user" if i % 2 == 0 else "assistant"
        msgs.append((role, f"turn {i} " + ("x" * chars), 1500.0 + i))
    return {"id": session_id, "source": "cli", "system_prompt": "sys",
            "started_at": 1400.0, "messages": msgs}


def test_br_gx522_long_session_sweeps_its_tail_window(sweep, env):
    """Measured live: 173446 and 80412 tokens were refused whole -> facts=0, status=error."""
    sess = _long_session()
    sess["messages"][-1] = ("assistant", "final: the port is 9191 " + ("y" * 60_000), 1600.0)
    make_db(env["db"], [sess])
    ex = FakeExtractor("svc --port--> 9191")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    assert res["status"] == "ok", res
    assert res["facts_written"] == 1
    assert res["windowed"] is True
    assert res["total_tokens"] > 120_000, "the fixture must overflow the old ceiling"
    assert res["window_tokens"] <= sweep.DEFAULT_WINDOW_TOKENS
    sent = ex.calls[0].messages
    assert [m["role"] for m in sent[:2]] == ["system", "user"], "window starts on a turn"
    assert len(sent) < len(sess["messages"]), "the whole transcript was not sent"
    assert any("final: the port is 9191" in str(m.get("content")) for m in sent)
    assert not any("turn 0 " in str(m.get("content")) for m in sent), "the tail, not the head"
    assert res["prefix_match"] is None, "a window cannot claim the session's priced prefix"

    man = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert man["windowed"] is True and man["window_start"] > 0
    assert man["window_tokens"] == res["window_tokens"]
    assert man["total_tokens"] == res["total_tokens"]
    st = json.loads((env["dir"] / "state.json").read_text())
    assert st["last_sweep"]["window_start"] == res["window_start"]
    assert st["last_sweep"]["window_tokens"] == res["window_tokens"]


def test_br_gx581_a_windowed_sweep_states_how_little_it_saw(sweep, env):
    """The window is the newest suffix, so a long session is swept at a FEW PERCENT (br-gx5.81).

    Measured on the live session that produced this bead: 1.59M tokens, 60k window, 4%. The
    number was derivable before (window_tokens / total_tokens) and therefore invisible in
    practice; the manifest now states it.
    """
    sess = _long_session()
    sess["messages"][-1] = ("assistant", "final: the port is 9191 " + ("y" * 60_000), 1600.0)
    make_db(env["db"], [sess])

    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 9191"), env=env)

    assert res["status"] == "ok", res
    assert res["coverage_pct"] == round(100.0 * res["window_tokens"] / res["total_tokens"], 1)
    assert res["coverage_pct"] < 50, f"the fixture must be swept as a minority: {res['coverage_pct']}"
    man = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert man["coverage_pct"] == res["coverage_pct"], "the record must carry the fraction"


def test_br_gx581_a_whole_session_reports_full_coverage(sweep, env):
    sess = {"id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1400.0,
            "messages": [("user", "the port is 9191", 1500.0),
                         ("assistant", "noted", 1501.0)]}
    make_db(env["db"], [sess])

    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 9191"), env=env)

    assert res["status"] == "ok", res
    assert res["coverage_pct"] == 100.0
    assert res["windowed"] is False


def test_br_gx522_window_never_opens_mid_turn(sweep, env):
    """A tail of assistant/tool rows only: reach back to the enclosing user turn."""
    msgs = [
        ("user", "first ask " + ("a" * 60_000), 1500.0),
        ("assistant", "first answer " + ("b" * 60_000), 1501.0),
        ("user", "second ask " + ("c" * 60_000), 1502.0),
    ]
    for i in range(5):  # a long run of tool work after the last user turn
        msgs.append(("assistant", f"tool output {i} " + ("d" * 60_000), 1510.0 + i))
    sess = {"id": "s1", "source": "cli", "system_prompt": "sys",
            "started_at": 1400.0, "messages": msgs}
    make_db(env["db"], [sess])
    ex = FakeExtractor("svc --port--> 8080")

    res = sweep.run_sweep("s1", extractor=ex, env=env, window_tokens=30_000)

    assert res["status"] == "ok", res
    sent = ex.calls[0].messages
    assert sent[1]["role"] == "user", "the window must not open on an assistant/tool row"
    assert "second ask" in sent[1]["content"] or "first ask" in sent[1]["content"]
    assert res["window_start"] <= 2


def test_br_gx522_window_keeps_a_transcript_system_row(sweep, env):
    """A system row that lives in the transcript is context, not a row to window past."""
    sess = _long_session()
    sess["system_prompt"] = ""
    sess["messages"].insert(0, ("system", "SYSROW " + ("s" * 20_000), 1400.0))
    make_db(env["db"], [sess])
    ex = FakeExtractor("svc --port--> 9191")
    res = sweep.run_sweep("s1", extractor=ex, env=env)
    assert res["status"] == "ok", res
    assert res["windowed"] is True
    sent = ex.calls[0].messages
    assert sent[0]["role"] == "system" and sent[0]["content"].startswith("SYSROW")
    assert sent[1]["role"] == "user"
    assert res["window_start"] > 0


def test_br_gx522_window_is_configurable(sweep, env):
    make_db(env["db"], [_long_session()])
    ex = FakeExtractor("svc --port--> 9191")
    res = sweep.run_sweep("s1", extractor=ex, env=env, window_tokens=30_000)
    assert res["status"] == "ok", res
    assert res["window_tokens"] <= 30_000
    assert res["windowed"] is True


def test_br_gx522_ceiling_below_the_window_is_clamped_and_truncated(sweep, env):
    """`--max-input-tokens` is a ceiling: clamp to it, then cut the oversized message.

    br-gx5.31 changed the second half: a single 10k-token message under a 5k ceiling used to
    refuse the session; it is now truncated (the degenerate refusal is covered below).
    """
    pathological = {
        "id": "big1", "source": "cli", "system_prompt": "sys", "started_at": 1400.0,
        "messages": [("user", "big " + ("z" * 40_000), 1500.0)],
    }  # ~10k tokens
    make_db(env["db"], [pathological, _long_session("long1")])

    res = sweep.run_sweep("big1", extractor=FakeExtractor("svc --port--> 1"), env=env,
                          max_input_tokens=5_000, window_tokens=5_000)
    assert res["status"] == "ok", res
    assert res["truncated_messages"] == 1, res
    assert res["window_tokens"] <= 5_000, res

    # a ceiling below the window is a caller's cap: clamp to it, never send more than it
    res2 = sweep.run_sweep("long1", extractor=FakeExtractor("svc --port--> 9191"), env=env,
                           window_tokens=100_000, max_input_tokens=30_000)
    assert res2["status"] == "ok", res2
    assert res2["windowed"] is True and res2["window_tokens"] <= 30_000, res2


# ------------------------------------------------- br-gx5.31 oversized turn + alignment
def _oversized_newest_turn(session_id: str = "s1", chars: int = 188_000) -> dict:
    """An otherwise small session whose newest turn alone is ~47k tokens (188k chars / 4)."""
    return {
        "id": session_id, "source": "cli", "system_prompt": "sys", "started_at": 1400.0,
        "messages": [
            ("user", "start: the proxy listens on 8080", 1500.0),
            ("assistant", "noted", 1501.0),
            ("user", "pasted log follows", 1502.0),
            ("assistant", "log: " + ("z" * chars), 1503.0),
        ],
    }


def test_br_gx531_an_oversized_turn_is_truncated_not_refused(sweep, env):
    """Measured live: 30453/47120/43684-token sessions were refused whole -> facts 0.

    The session with the most tool output is exactly the one worth mining, so one oversized
    message must be cut head+tail instead of losing the session.
    """
    sess = _oversized_newest_turn()
    make_db(env["db"], [sess])
    ex = FakeExtractor("svc --port--> 8080")

    res = sweep.run_sweep("s1", extractor=ex, env=env, max_input_tokens=30_000)

    assert res["status"] == "ok", res
    assert res["facts_written"] == 1
    assert ("svc", "port", "8080") in current(env["store"])
    assert res["truncated_messages"] == 1, res
    # the meta (what the manifest is written from) carries the per-message audit trail
    stored = sweep.read_session(env["db"], "s1")
    _msgs, meta = sweep.session_messages(stored, 30_000, 30_000)
    assert meta["truncated_messages"] == 1
    rec = meta["truncated"][0]
    assert rec["original_chars"] == 188_000 + len("log: ")
    assert rec["kept_chars"] < rec["original_chars"]
    assert rec["est_tokens_after"] < rec["est_tokens_before"]
    # a cut message is not the text the agent sent: the anchor cannot be claimed
    assert res["prefix_match"] is None

    man = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert man["truncated_messages"] == 1
    assert man["truncated"][0]["kept_chars"] < man["truncated"][0]["original_chars"]
    assert man["alignment"] == res["alignment"]
    st = json.loads((env["dir"] / "state.json").read_text())
    assert st["last_sweep"]["truncated_messages"] == 1


def test_br_gx531_the_truncated_request_fits_the_ceiling(sweep, env):
    make_db(env["db"], [_oversized_newest_turn()])
    ex = FakeExtractor("svc --port--> 8080")

    res = sweep.run_sweep("s1", extractor=ex, env=env, max_input_tokens=30_000)

    sent_window = ex.calls[0].messages[:-1]  # the last message is the instruction
    estimate = sum(len(json.dumps(m, default=str)) // 4 for m in sent_window)
    assert estimate <= 30_000, estimate
    assert res["window_tokens"] <= 30_000
    # the truncation is minimal: the window is still most of the budget
    assert res["window_tokens"] > 30_000 * 0.95, res["window_tokens"]


def test_br_gx531_a_session_that_fits_is_byte_identical(sweep, env):
    """No truncation, no re-serialisation: the request is the transcript plus the prompt."""
    sess = base_session()
    make_db(env["db"], [sess])
    ex = FakeExtractor("svc --port--> 8080")

    res = sweep.run_sweep("s1", extractor=ex, env=env, max_input_tokens=30_000)

    assert res["truncated_messages"] == 0
    expected = [
        {"role": "system", "content": sess["system_prompt"]},
        {"role": "user", "content": "the proxy listens on 8080"},
        {"role": "assistant", "content": "ok, it is 8080"},
    ]
    sent = ex.calls[0].messages
    assert sent[:-1] == expected
    assert json.dumps(sent[:-1]) == json.dumps(expected), "byte-identical to the transcript"
    man = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert man["truncated_messages"] == 0 and man["truncated"] == []
    assert man["alignment"] == "whole_session"


def test_br_gx531_refuses_only_when_the_floor_cannot_fit(sweep, env):
    """Two 10k-token messages under a 200-token ceiling: even 500 chars each is too big."""
    sess = {
        "id": "huge", "source": "cli", "system_prompt": "sys", "started_at": 1400.0,
        "messages": [("user", "a" * 40_000, 1500.0),
                     ("assistant", "b" * 40_000, 1501.0)],
    }
    make_db(env["db"], [sess])
    ex = FakeExtractor("svc --port--> 1")

    res = sweep.run_sweep("huge", extractor=ex, env=env,
                          max_input_tokens=200, window_tokens=200)

    assert res["status"] == "error", res
    assert res["reason"].startswith("session too large"), res["reason"]
    assert str(sweep.TRUNCATE_FLOOR_CHARS) in res["reason"], res["reason"]
    assert "floor" in res["reason"], res["reason"]
    assert ex.calls == [], "a request that cannot fit must never be billed"


def _only_final_user_session(session_id: str = "s1") -> dict:
    """Several small turns fit, but the only `user` row inside the suffix is the last one.

    This is the shape measured on local-6158c792 (32 rows, 2 user): the alignment loop
    returned index 31 and sent a ONE-message window worth 180 tokens, so the extractor had
    nothing to parse (facts=0, prompt_tokens=772).
    """
    return {
        "id": session_id, "source": "cli", "system_prompt": "sys", "started_at": 1400.0,
        "messages": [
            ("user", "the proxy listens on 8080", 1500.0),
            ("assistant", "looking", 1501.0),
            ("tool", "t" * 100_000, 1502.0),   # ~25k tokens: stops the fitting suffix
            ("assistant", "ok", 1503.0),
            ("tool", "u" * 400, 1504.0),
            ("assistant", "w" * 40_000, 1505.0),  # ~10k tokens
            ("tool", "v" * 40, 1506.0),
            ("user", "anything else?", 1507.0),   # the ONLY user row after the suffix
        ],
    }


def test_br_gx531_alignment_never_collapses_the_window_to_one_message(sweep, env):
    sess = _only_final_user_session()
    make_db(env["db"], [sess])

    stored = sweep.read_session(env["db"], "s1")
    msgs, meta = sweep.session_messages(stored, 30_000, 30_000)

    assert meta["alignment"] == "reached_back"
    assert len(msgs) > 1, "the window must not be the final user row alone"
    assert len(msgs) == len(sess["messages"]) + 1, (
        "reach back to the turn that opened the session (the +1 is the prepended system row)")
    assert meta["est_tokens"] > 0.10 * 30_000, meta["est_tokens"]
    assert meta["est_tokens"] <= 30_000, "the request still fits the ceiling"
    assert meta["truncated_messages"] == 1, "the oversized tool result was cut to fit"

    ex = FakeExtractor("svc --port--> 8080")
    res = sweep.run_sweep("s1", extractor=ex, env=env, max_input_tokens=30_000)
    assert res["status"] == "ok", res
    assert res["facts_written"] == 1
    assert res["alignment"] == "reached_back"
    sent = ex.calls[0].messages[:-1]
    assert sent[1]["content"] == "the proxy listens on 8080", "the preceding turns were sent"
    man = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert man["alignment"] == "reached_back"


# ------------------------------------------------------------- br-gx5.20 (P2) liveness
def test_br_gx520_state_counts_eligible_not_pre_floor_backlog(sweep, env):
    """live: pending=218 while reconcile found 1 eligible — the rest predate the 72h floor."""
    now = time.time()
    floor = now - 72 * 3600.0
    make_db(env["db"], [
        {"id": "recent", "source": "cli", "started_at": now - 3600,
         "ended_at": now - 60, "messages": [("user", "port 8080", now - 500)]},
        {"id": "old1", "source": "cli", "started_at": now - 30 * 86400,
         "ended_at": now - 29 * 86400,
         "messages": [("user", "port 8081", now - 29 * 86400)]},
        {"id": "old2", "source": "tui", "started_at": now - 20 * 86400,
         "ended_at": now - 19 * 86400,
         "messages": [("user", "port 8082", now - 19 * 86400)]},
    ])
    env["dir"].mkdir(parents=True, exist_ok=True)
    (env["dir"] / "high-water.json").write_text(json.dumps(
        {"version": 1, "floor_ts": floor, "sessions": {}}))

    assert sweep.pending_counts(env) == {
        "pending": 1, "eligible": 1, "skipped": 2,
        "skipped_by_reason": {"before_floor": 2},
    }

    sweep.run_sweep("recent", extractor=FakeExtractor("svc --port--> 8080"), env=env)
    st = json.loads((env["dir"] / "state.json").read_text())
    assert st["eligible"] == 0, "the only actionable session was just swept"
    assert st["pending"] == 0, "pending means actionable, not backlog"
    assert st["skipped"] == 2 and st["skipped_by_reason"] == {"before_floor": 2}


def test_br_gx520_reconcile_refreshes_state_json(rec, env):
    """A reconcile run must not leave yesterday's counts behind (br-gx5.20)."""
    now = time.time()
    make_db(env["db"], [{
        "id": "old", "source": "cli", "started_at": now - 30 * 86400,
        "ended_at": now - 29 * 86400,
        "messages": [("user", "port 8080", now - 29 * 86400)]}])
    env["dir"].mkdir(parents=True, exist_ok=True)
    (env["dir"] / "state.json").write_text(json.dumps({"pending": 99, "eligible": 99,
                                                       "updated_at": 0.0}))

    rec.reconcile(extractor=None, env=env, bootstrap_hours=24)

    st = json.loads((env["dir"] / "state.json").read_text())
    assert st["updated_at"] > 0, "state.json was not refreshed"
    assert st["pending"] == 0 and st["eligible"] == 0, st
    assert st["skipped"] == 1 and st["skipped_by_reason"] == {"before_floor": 1}


def test_br_gx520_liveness_prefers_eligible(tmp_path):
    lib = load_path("lemmalog_facts_lib", FACTS_LIB)
    state, ledger = tmp_path / "state.json", tmp_path / "ledger.json"
    old = time.time() - 10 * 86400

    # 218 pre-floor sessions are a backlog diagnostic, never the alarm
    state.write_text(json.dumps({"pending": 218, "eligible": 0, "pending_since": old,
                                 "facts_today": 3, "sessions_today": 1}))
    assert lib.cmd_liveness(state, ledger, verbose=True, write=False) == 0

    # an actionable session stuck for 3 days is the alarm
    ledger2 = tmp_path / "ledger2.json"
    state.write_text(json.dumps({"pending": 218, "eligible": 2, "pending_since": old,
                                 "facts_today": 3, "sessions_today": 1}))
    assert lib.cmd_liveness(state, ledger2, verbose=True, write=False) == 1

    # a state.json from before this fix still alarms on `pending`
    state.write_text(json.dumps({"pending": 4, "pending_since": old}))
    assert lib.cmd_liveness(state, tmp_path / "ledger3.json", write=False) == 1


# ------------------------------------------------------- br-gx5.179: empty state hash
def test_br_gx5179_settled_paid_error_with_empty_hash_uses_manifest_hash(sweep, env):
    """A settled paid error written with hash='' must use its manifest hash and not stay eligible."""
    now = time.time()
    sid = "paid-empty-hash"
    make_db(env["db"], [{
        "id": sid, "source": "cli", "started_at": now - 3600, "ended_at": now - 60,
        "messages": [("user", "the proxy listens on 8080", now - 500)],
    }])
    live = sweep.read_session(env["db"], sid)
    stamp = sweep._transcript_hash(live["messages"])
    env["dir"].mkdir(parents=True, exist_ok=True)
    manifests = env["dir"] / "manifests"
    manifests.mkdir(parents=True, exist_ok=True)
    manifest = {
        "session": sid, "status": "error", "reason": "no_facts_kept",
        "transcript_hash": stamp, "parsed_candidates": 289,
        "finish_reason": "length", "attempts": 1,
        "drops_by_reason": {"duplicate_fact": 277},
    }
    (manifests / f"{sid}.json").write_text(json.dumps(manifest))
    state = {"sessions": {sid: {
        "facts": 0, "status": "error", "reason": "no_facts_kept",
        "class": "no_facts_kept", "paid": True, "attempts": 2,
        "finish_reason": "length", "hash": "",
    }}}
    (env["dir"] / "state.json").write_text(json.dumps(state))

    assert sweep._already_swept(state, sid, stamp) is False, "empty hash alone does not match"
    assert sweep.manifest_answer(env, sid, stamp) is True, "manifest hash fills the empty state hash"
    counts = sweep.pending_counts(env)
    assert counts["eligible"] == 0 and counts["pending"] == 0, counts

    # The sweep itself must skip it without billing, not send the same transcript again.
    ex = FakeExtractor("svc --port--> 8080")
    res = sweep.run_sweep(sid, extractor=ex, env=env)
    assert res["status"] == "skipped" and res["reason"] == "already_swept", res
    assert ex.calls == []

    # A retryable paid failure keeps its re-ask even with a matching manifest hash.
    retryable = {"sessions": {sid: {
        "status": "error", "reason": "no_facts_kept", "paid": True, "attempts": 1,
        "parsed_candidates": 0, "finish_reason": "stop", "hash": "",
    }}}
    (env["dir"] / "state.json").write_text(json.dumps(retryable))
    assert sweep.pending_counts(env)["eligible"] == 1, "the one re-ask is still owed"

    # A manifest for DIFFERENT content is a new question: still eligible.
    (manifests / f"{sid}.json").write_text(json.dumps(dict(manifest, transcript_hash="other")))
    (env["dir"] / "state.json").write_text(json.dumps(state))
    assert sweep.pending_counts(env)["eligible"] == 1


# ------------------------------------------------------- br-gx5.23: no-facts is auditable
def _all_dropped_extractor():
    """Three candidates, each rejected by a DIFFERENT filter — a real zero-fact run."""
    return FakeExtractor(
        "Alex --version--> 2.0\n"                   # subject_not_allowed (person-shaped)
        "svc --status--> too many words in one object that is plainly prose and far too long\n"
        "svc --Flavour--> vanilla\n"                # relation_syntax (uppercase is not snake_case)
    )


def test_br_gx523_no_facts_kept_writes_the_manifest_and_every_reason(sweep, env):
    """The 65-candidate failure: zero kept must still leave per-fact rows and reasons."""
    make_db(env["db"], [base_session()])
    before = sha(env["store"])
    # every line here is rejected -> no_facts_kept
    ex = FakeExtractor("Alex --port--> 8080\n"
                       "svc --status--> this object is far too long to be anything but prose "
                       "and it has punctuation, too\n"
                       "svc --Flavour--> vanilla")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    assert res["status"] == "error"
    assert res["reason"] == "no_facts_kept"
    assert res["facts_written"] == 0
    assert res["parsed_candidates"] == 3, res["parsed_candidates"]
    assert sha(env["store"]) == before, "a zero-fact run writes nothing to the store"

    path = env["dir"] / "manifests" / "s1.json"
    assert path.exists(), "a no-facts run must be as auditable as a success"
    m = json.loads(path.read_text())
    assert m["status"] == "error" and m["reason"] == "no_facts_kept"
    assert m["parsed_candidates"] == 3
    assert len(m["drops"]) == 3, m["drops"]
    assert m["drops_by_reason"] == {"subject_not_allowed": 1,
                                    "invalid_entity:prose": 1,
                                    "relation_syntax": 1}, m["drops_by_reason"]
    for row in m["drops"]:
        assert row["line"], row
        assert row["reason"], row
        assert {"subject", "relation", "object"} <= set(row), row  # the parsed triple survives
    assert m["facts"] == []
    assert (path.stat().st_mode & 0o777) == 0o600


def test_br_gx523_no_facts_parsed_also_manifests(sweep, env):
    """Prose-only reply: nothing parsed, still a record of what the call cost."""
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("I could not find any facts."), env=env)

    assert res["reason"] == "no_facts_parsed"
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["status"] == "error" and m["reason"] == "no_facts_parsed"
    assert m["parsed_candidates"] == 0
    assert m["provider_calls"] == 1 and m["prompt_tokens"] >= 0


def test_br_gx523_a_provider_failure_writes_no_manifest(sweep, env):
    """Nothing was billed; the session must stay retryable, so no manifest is cached."""
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor(fail=True), env=env)
    assert res["status"] == "error"
    assert not (env["dir"] / "manifests" / "s1.json").exists()


def test_br_gx523_success_manifest_records_status_and_histogram(sweep, env):
    make_db(env["db"], [base_session()])
    sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080\n"
                                                  "Alex --version--> 2.0"), env=env)
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["status"] == "ok" and m["reason"] in ("", "no_new_edges")
    assert m["parsed_candidates"] == 2
    assert m["drops_by_reason"] == {"subject_not_allowed": 1}


def test_br_gx523_explain_prints_histogram_and_examples_without_a_call(sweep, env, monkeypatch,
                                                                      capsys):
    make_db(env["db"], [base_session()])
    sweep.run_sweep("s1", extractor=_all_dropped_extractor(), env=env)

    def boom(*a, **k):  # --explain must never reach the provider
        raise AssertionError("--explain called the model")

    monkeypatch.setattr(sweep, "call_model", boom)

    rc = sweep.main(["--explain", "s1", "--explain-limit", "2"])
    out = capsys.readouterr().out

    assert rc == 0, out
    assert "reason: no_facts_kept" in out
    assert "parsed_candidates: 3" in out
    assert "drops_by_reason:" in out
    assert "subject_not_allowed" in out and "invalid_entity:prose" in out
    assert "first 2 dropped line(s) per reason:" in out
    assert "- Alex --version--> 2.0" in out


def test_br_gx523_explain_latest_and_json(sweep, env, capsys):
    make_db(env["db"], [base_session()])
    sweep.run_sweep("s1", extractor=_all_dropped_extractor(), env=env)

    rc = sweep.main(["--drops-json", "latest"])
    payload = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert payload["session"] == "s1"
    assert payload["reason"] == "no_facts_kept"
    assert payload["histogram"]["subject_not_allowed"] == 1
    assert payload["examples"]["subject_not_allowed"] == ["Alex --version--> 2.0"]


def test_br_gx523_explain_without_a_manifest_is_a_clear_error(sweep, env, capsys):
    rc = sweep.main(["--explain", "nope"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "no manifest for session='nope'" in err


def test_br_gx523_drop_histogram_is_ordered_and_total(sweep):
    drops = [{"reason": "b"}, {"reason": "a"}, {"reason": "b"}, {"reason": "c"}, {}]
    hist = sweep.drop_histogram(drops)
    assert list(hist) == ["b", "a", "c", "unknown"]
    assert sum(hist.values()) == len(drops)


def test_br_gx523_unparseable_line_is_counted_separately(sweep, env):
    """`parsed_candidates` excludes the malformed line; the histogram still accounts for it."""
    make_db(env["db"], [base_session()])
    sweep.run_sweep("s1", extractor=FakeExtractor("Alex --version-->\n"
                                                  "svc --Flavour--> vanilla"), env=env)
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["parsed_candidates"] == 1, m["parsed_candidates"]
    assert m["drops_by_reason"] == {"unparseable_line": 1, "relation_syntax": 1}
    report = sweep.explain_manifest(m)
    assert report["parsed_candidates"] == 1 and report["unparseable"] == 1
    assert report["drops"] == 2


# ------------------------------------------------ br-gx5.32: narrative status -> note
def test_br_gx532_three_narrative_statuses_become_three_current_notes(sweep, env):
    """Three narrative statuses for one subject are three live notes, not one status."""
    sess = {
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [
            ("user", "what is quadros doing", 1500.0),
            ("assistant", "droplet active and healthy; tailscaled running again cleanly; "
                          "no OOM entries found", 1600.0),
        ],
    }
    make_db(env["db"], [sess])
    ex = FakeExtractor("quadros --status--> droplet active and healthy\n"
                       "quadros --status--> tailscaled running again cleanly\n"
                       "quadros --status--> no OOM entries found")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    notes = {row for row in current(env["store"]) if row[1] == "note"}
    assert notes == {
        ("quadros", "note", "droplet active and healthy"),
        ("quadros", "note", "tailscaled running again cleanly"),
        ("quadros", "note", "no OOM entries found"),
    }
    assert [e for e in edges(env["store"]) if e[1] == "status"] == [], \
        "a narrative status must not open (and close) a status edge"
    assert res["rehomed_relation"] == {"status": 3}
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["rehomed_relation"] == {"status": 3}


def test_br_gx532_value_shaped_status_stays_status_and_supersedes(sweep, env):
    """`pc1 --status--> active` is a value: it keeps the slot and still supersedes."""
    sess = {
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [
            ("user", "pc1 status is active", 1500.0),
            ("assistant", "noted", 1600.0),
            ("user", "pc1 is degraded now", 1700.0),
        ],
    }
    make_db(env["db"], [sess])
    ex = FakeExtractor("pc1 --status--> active\npc1 --status--> degraded")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    cur = current(env["store"])
    assert ("pc1", "status", "degraded") in cur
    assert ("pc1", "status", "active") not in cur
    old = [e for e in edges(env["store"]) if e[:3] == ("pc1", "status", "active")]
    assert old and old[0][4] != sweep.I64MAX, "the superseded value is closed, not lost"
    assert res["rehomed_relation"] == {}
    assert not any(rel == "note" for _s, rel, _o in cur)


def test_br_gx532_three_word_object_stays_status_four_word_goes_note(sweep, env):
    """The boundary is the word count: 3 words is a value, 4 is narrative."""
    make_db(env["db"], [base_session(facts_obj="waiting on user")])
    ex = FakeExtractor("pc1 --status--> waiting on user\n"
                       "pc2 --status--> waiting on the user")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    cur = current(env["store"])
    assert ("pc1", "status", "waiting on user") in cur
    assert ("pc2", "status", "waiting on the user") not in cur
    assert ("pc2", "note", "waiting on the user") in cur
    assert res["rehomed_relation"] == {"status": 1}


def test_br_gx532_narrative_current_value_becomes_note(sweep, env):
    """`current_value` is the same exclusive bucket; narrative objects re-home the same."""
    make_db(env["db"], [base_session()])
    ex = FakeExtractor("quadros --current_value--> memory usage is normal\n"
                       "quadros --current_value--> disk usage is high\n"
                       "svc --current_value--> 8080")

    res = sweep.run_sweep("s1", extractor=ex, env=env)

    cur = current(env["store"])
    assert ("quadros", "note", "memory usage is normal") in cur
    assert ("quadros", "note", "disk usage is high") in cur
    assert ("svc", "current_value", "8080") in cur
    assert not any(r == "current_value" and s == "quadros" for s, r, _o in cur)
    assert res["rehomed_relation"] == {"current_value": 2}


def test_br_gx532_corpus_is_unchanged_except_the_rehomed(sweep, env):
    """A mixed corpus keeps every fact in place except the narrative status/current_value.

    Count parity: facts kept under their original relation + re-homed facts == the parsed
    candidates that survived the filter.
    """
    sess = {
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [
            ("user", "quadros status is droplet active", 1500.0),
            ("assistant", "noted", 1550.0),
            ("user", "quadros is tailscaled running again", 1600.0),
            ("assistant", "noted", 1650.0),
            ("user", "quadros: no OOM entries found; memory usage is normal; "
                     "svc status listening; repo 1.2.3; port 8080", 1700.0),
        ],
    }
    make_db(env["db"], [sess])
    text = ("svc --port--> 8080\n"
            "svc --status--> listening\n"
            "quadros --status--> droplet active\n"
            "quadros --status--> tailscaled running again\n"
            "quadros --status--> no OOM entries found\n"
            "quadros --current_value--> memory usage is normal\n"
            "repo --version--> 1.2.3")

    res = sweep.run_sweep("s1", extractor=FakeExtractor(text), env=env)

    assert current(env["store"]) == {
        ("svc", "port", "8080"),
        ("svc", "status", "listening"),
        ("quadros", "status", "tailscaled running again"),
        ("quadros", "note", "no OOM entries found"),
        ("quadros", "note", "memory usage is normal"),
        ("repo", "version", "1.2.3"),
    }
    assert res["rehomed_relation"] == {"status": 1, "current_value": 1}

    parsed = sweep.parse_facts(text)
    rehomed: dict[str, int] = {}
    kept, drops = sweep._filter_facts(parsed, sweep.declared_relations(env["store"]),
                                      set(), set(), rehomed=rehomed)
    parsed_ok = [f for f in parsed if not f.get("malformed")]
    kept_as_written = [f for f in kept if f["relation"] not in ("note", "note_cut")]
    assert len(kept_as_written) + sum(rehomed.values()) == len(parsed_ok) - len(drops)
    assert len(kept) == len(parsed_ok) - len(drops)


# ------------------------- br-gx5.37: sanitise punctuation instead of dropping the fact
def test_br_gx537_comma_object_is_kept_sanitised(sweep, env):
    """Measured: 294 of 1007 parsed candidates died on a comma, and 293 survive sanitising.

    `publickey,password on vps1` is a real fact; the store cannot carry the comma, so the
    sweep removes the punctuation and keeps the fact rather than discarding it.
    """
    make_db(env["db"], [{
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [("user", "publickey,password on vps1", 1500.0),
                     ("assistant", "noted", 1600.0)],
    }])
    res = sweep.run_sweep(
        "s1", extractor=FakeExtractor("vps1 --path--> publickey,password on vps1"), env=env)

    assert res["status"] == "ok", res
    assert res["facts_written"] == 1, res["drops"]
    assert ("vps1", "path", "publickey password on vps1") in current(env["store"])
    assert not any(d["reason"].startswith("invalid_entity") for d in res["drops"]), res["drops"]

    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["sanitized_punctuation"] == 1
    assert m["drops_by_reason"]["sanitized_punctuation"] == 1
    assert m["sanitized"][0]["field"] == "object"
    assert m["sanitized"][0]["before"] == "publickey,password on vps1"
    assert m["sanitized"][0]["after"] == "publickey password on vps1"


def test_br_gx537_parens_are_sanitised_and_angle_brackets_survive_verbatim(sweep, env):
    """Two different fates, because they are different characters.

    Parentheses are a prose signal and are removed; `<` and `>` are visible text, so since
    2026-11-22 the object keeps its placeholder instead of being mangled (`<id>` -> `id`).
    Storing the value intact is the better outcome; the old expectation recorded the mangling.
    """
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor(
        "svc --value_of--> completed normally (exit code 0)\n"
        "hermes --path--> resume command hermes chat --resume <id> -q"), env=env)

    assert res["facts_written"] == 2, res["drops"]
    cur = current(env["store"])
    assert ("svc", "value_of", "completed normally exit code 0") in cur
    assert ("hermes", "path", "resume command hermes chat --resume <id> -q") in cur


def test_br_gx537_thirteen_word_object_is_still_dropped_as_prose(sweep, env):
    """Sanitising punctuation must not smuggle prose past the drop rule.

    br-gx5.40 moved the drop boundary from 9 to 13 words (9-12 is re-homed to `note`);
    this stays the sanitise-then-still-too-long case, now above the new boundary.
    """
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor(
        "svc --status--> one, two, three, four, five, six, seven, eight, nine, ten, "
        "eleven, twelve, thirteen"), env=env)

    assert res["facts_written"] == 0
    assert res["drops"][0]["reason"] == "invalid_entity:prose", res["drops"]
    assert res["rehomed_prose"] == 0
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m.get("sanitized_punctuation", 0) == 0


def test_br_gx537_glob_object_is_salvaged_not_mangled(sweep, env):
    """A glob keeps '/' ':' and '.', which the spaced-name rule refuses — but the glob IS the
    value, so salvage the trailing token instead of mangling it into words (br-gx5.57).

    Sanitising would store `gitignore 122 pattern skills . .` (a fact that says nothing);
    dropping loses a real path. Taking the tail is the only option that keeps the meaning.
    """
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor(
        "repo --path--> .gitignore:122 pattern skills/**/.*"), env=env)

    assert res["facts_written"] == 1, res["drops"]
    assert ("repo", "path", "skills/**/.*") in current(env["store"]), current(env["store"])


def test_br_gx537_subject_with_comma_is_sanitised(sweep, env):
    make_db(env["db"], [{
        "id": "s1", "source": "cli", "system_prompt": "sys", "started_at": 1500.0,
        "messages": [("user", "vps1, backup is up", 1500.0),
                     ("assistant", "noted", 1600.0)],
    }])
    res = sweep.run_sweep(
        "s1", extractor=FakeExtractor("vps1, backup --status--> running"), env=env)

    assert res["facts_written"] == 1, res["drops"]
    assert ("vps1 backup", "status", "running") in current(env["store"])
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["sanitized_punctuation"] == 1
    assert m["sanitized"][0]["field"] == "subject"


# ------------------------------ br-gx5.40: 9-12-word prose is re-homed to note, not lost
def test_br_gx540_ten_word_prose_becomes_a_note_and_is_counted(sweep, env):
    """A 10-word object is a fact the model tried to say; the store refuses >8 words, so
    the sweep writes the storable prefix under the multi-valued `note_cut` and keeps the full
    text in the manifest evidence."""
    make_db(env["db"], [base_session()])
    obj = "droplet is active and healthy and serving traffic without errors"
    res = sweep.run_sweep("s1", extractor=FakeExtractor(f"quadros --status--> {obj}"), env=env)

    assert res["status"] == "ok", res
    assert res["facts_written"] == 1, res["drops"]
    assert ("quadros", "note_cut", "droplet is active and healthy and serving traffic") \
        in current(env["store"])
    assert res["rehomed_prose"] == 1
    assert res["rehomed_relation"] == {}
    assert res["drops"] == [], res["drops"]

    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["rehomed_prose"] == 1
    assert m["rehomed_relation"] == {}
    assert m["drops_by_reason"]["rehomed_prose"] == 1
    row = m["rehomed_prose_rows"][0]
    assert row["relation"] == "status"
    assert row["before"] == obj
    assert row["after"] == "droplet is active and healthy and serving traffic"
    assert row["line"] == f"quadros --status--> {obj}"


def test_br_gx540_nine_word_comma_object_is_sanitised_then_noted(sweep, env):
    """Sanitisation runs first (br-gx5.37), then the prose re-home (br-gx5.40): both
    counters see the same fact exactly once."""
    make_db(env["db"], [base_session()])
    raw = "checked disk, memory and network usage on quadros today"
    san = "checked disk memory and network usage on quadros today"
    res = sweep.run_sweep("s1", extractor=FakeExtractor(f"quadros --status--> {raw}"), env=env)

    assert res["status"] == "ok", res
    assert res["facts_written"] == 1, res["drops"]
    assert ("quadros", "note_cut", "checked disk memory and network usage on quadros") \
        in current(env["store"])
    assert res["sanitized_punctuation"] == 1
    assert res["rehomed_prose"] == 1

    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["drops_by_reason"]["sanitized_punctuation"] == 1
    assert m["drops_by_reason"]["rehomed_prose"] == 1
    assert m["sanitized"][0]["before"] == raw
    assert m["sanitized"][0]["after"] == san
    assert m["rehomed_prose_rows"][0]["before"] == raw
    assert m["rehomed_prose_rows"][0]["after"] \
        == "checked disk memory and network usage on quadros"


def test_br_gx540_fifteen_word_prose_is_still_dropped(sweep, env):
    """The re-home is for a name that ran long, not for a paragraph: >12 words still drops."""
    make_db(env["db"], [base_session()])
    obj = "the droplet is active and healthy and serving traffic and has no errors at all"
    res = sweep.run_sweep("s1", extractor=FakeExtractor(f"quadros --status--> {obj}"), env=env)

    assert res["status"] == "error" and res["reason"] == "no_facts_kept", res
    assert res["facts_written"] == 0
    assert res["rehomed_prose"] == 0
    assert res["drops"][0]["reason"] == "invalid_entity:prose", res["drops"]
    assert not any(rel in ("note", "note_cut") for _s, rel, _o in current(env["store"]))

    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["drops_by_reason"]["invalid_entity:prose"] == 1
    assert m.get("rehomed_prose", 0) == 0


def test_br_gx540_seven_word_object_keeps_its_original_relation(sweep, env):
    """<=8 words is untouched: still a functional value under the relation written."""
    make_db(env["db"], [base_session()])
    obj = "config lives under the hermes cache dir"
    res = sweep.run_sweep("s1", extractor=FakeExtractor(f"pc1 --path--> {obj}"), env=env)

    assert res["status"] == "ok", res
    assert ("pc1", "path", obj) in current(env["store"])
    assert res["rehomed_prose"] == 0
    assert res["rehomed_relation"] == {}
    assert not any(rel in ("note", "note_cut") for _s, rel, _o in current(env["store"]))


def test_br_gx540_all_prose_session_writes_notes_instead_of_no_facts_kept(sweep, env):
    """The telegram shape (20261114_123416…): every fact prose, every fact used to vanish."""
    make_db(env["db"], [base_session()])
    text = ("quadros --status--> droplet is active and healthy and serving traffic now\n"
            "pc2 --current_value--> ollama context bench qwen model runs thirty two tokens per second\n"
            "repo --version--> release branch built from the november changes today cleanly")
    res = sweep.run_sweep("s1", extractor=FakeExtractor(text), env=env)

    assert res["status"] == "ok", res
    assert res["reason"] != "no_facts_kept"
    assert res["facts_written"] == 3, res["drops"]
    assert res["rehomed_prose"] == 3
    assert res["rehomed_relation"] == {}
    cur = current(env["store"])
    assert ("quadros", "note_cut", "droplet is active and healthy and serving traffic") in cur
    assert ("pc2", "note_cut", "ollama context bench qwen model runs thirty two") in cur
    assert ("repo", "note_cut", "release branch built from the november changes today") in cur

    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["status"] == "ok" and m["reason"] != "no_facts_kept"
    assert m["rehomed_prose"] == 3


def test_br_gx540_rehome_counters_do_not_double_count(sweep, env):
    """br-gx5.32's re-home and br-gx5.40's are disjoint: one fact, one counter."""
    make_db(env["db"], [base_session()])
    text = ("quadros --status--> droplet active and healthy after reboot\n"
            "quadros --status--> droplet is active and healthy and serving traffic without errors\n"
            "pc1 --path--> config lives under the hermes cache dir")
    res = sweep.run_sweep("s1", extractor=FakeExtractor(text), env=env)

    cur = current(env["store"])
    assert ("quadros", "note", "droplet active and healthy after reboot") in cur
    assert ("quadros", "note_cut", "droplet is active and healthy and serving traffic") in cur
    assert ("pc1", "path", "config lives under the hermes cache dir") in cur
    assert res["rehomed_relation"] == {"status": 1}
    assert res["rehomed_prose"] == 1

    rehomed: dict[str, int] = {}
    prose: dict = {}
    parsed = sweep.parse_facts(text)
    kept, drops = sweep._filter_facts(parsed, sweep.declared_relations(env["store"]),
                                      set(), set(), rehomed=rehomed, prose_rehomed=prose)
    kept_as_written = [f for f in kept if f["relation"] not in ("note", "note_cut")]
    assert sum(rehomed.values()) == 1
    assert prose["facts"] == 1
    assert len(kept) == len(parsed) - len(drops)
    assert len(kept_as_written) + sum(rehomed.values()) + prose["facts"] == len(kept)
    # one narrative status re-homed by br-gx5.32 (note) and one prose prefix by br-gx5.40
    # (note_cut): the two counters must describe disjoint facts.
    assert len([f for f in kept if f["relation"] == "note"]) == 1
    assert len([f for f in kept if f["relation"] == "note_cut"]) == 1


# --------------------------- br-gx5.38: a retired session model falls back exactly once
RETIRED_400 = ("provider HTTP 400: {{\"error\":{{\"message\":\"Model {model} isn't included in "
               "OpenCode Go\",\"type\":\"invalid_request_error\"}}}}")


def retired_400(model: str) -> str:
    """The measured shape of the provider's model-not-included 400 (br-gx5.38)."""
    return RETIRED_400.format(model=model)


def _retired_session(model="deepseek-v4-flash", session_id="s1"):
    return {"id": session_id, "source": "cli", "model": model, "system_prompt": "sys",
            "started_at": 1500.0,
            "messages": [("user", "the proxy listens on 8080", 1500.0),
                         ("assistant", "noted", 1600.0)]}


def test_br_gx538_retired_model_falls_back_once_and_names_the_model(sweep, env, monkeypatch):
    monkeypatch.setenv("LEMMALOG_SWEEP_FALLBACK_MODEL", "deepseek-v4.1-flash")
    make_db(env["db"], [_retired_session()])
    calls: list[str] = []

    def fake(messages, request):
        calls.append(request["model"])
        if request["model"] == "deepseek-v4-flash":
            raise sweep.SweepError(retired_400("deepseek-v4-flash"))
        return "svc --port--> 8080", {"prompt_tokens": 1200}

    res = sweep.run_sweep("s1", extractor=fake, env=env)

    assert calls == ["deepseek-v4-flash", "deepseek-v4.1-flash"], "one fallback, not a loop"
    assert res["status"] == "ok", res
    assert res["facts_written"] == 1
    assert ("svc", "port", "8080") in current(env["store"])
    assert res["model"] == "deepseek-v4.1-flash"
    assert res["route_model"] == "deepseek-v4-flash"
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["fallback_model"] == "deepseek-v4.1-flash"
    assert m["route_model"] == "deepseek-v4-flash"
    assert m["model"] == "deepseek-v4.1-flash"


def test_br_gx538_fallback_model_is_read_from_config_then_the_default(sweep, tmp_path,
                                                                    monkeypatch):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("model:\n  provider: opencode-go\n  default: cfg-extract-model\n")
    monkeypatch.setenv("LEMMALOG_CONFIG", str(cfg))
    monkeypatch.delenv("LEMMALOG_SWEEP_FALLBACK_MODEL", raising=False)
    assert sweep.fallback_model({}) == "cfg-extract-model"

    monkeypatch.setenv("LEMMALOG_CONFIG", str(tmp_path / "missing.yaml"))
    assert sweep.fallback_model({}) == sweep.DEFAULT_FALLBACK_MODEL


def test_br_gx538_doubly_failing_route_is_skipped_and_not_repicked(sweep, env, monkeypatch):
    """Never an infinite silent retry: two attempts, then a far retry_at in state."""
    monkeypatch.setenv("LEMMALOG_SWEEP_FALLBACK_MODEL", "deepseek-v4.1-flash")
    make_db(env["db"], [_retired_session()])
    calls: list[str] = []

    def fake(messages, request):
        calls.append(request["model"])
        raise sweep.SweepError(retired_400(request["model"]))

    res = sweep.run_sweep("s1", extractor=fake, env=env)

    assert res["status"] == "error" and res["reason"] == "model_unavailable", res
    assert calls == ["deepseek-v4-flash", "deepseek-v4.1-flash"], calls
    assert res["retry_at"] > time.time() + 24 * 3600, res["retry_at"]

    state = json.loads((env["dir"] / "state.json").read_text())
    rec = state["sessions"]["s1"]
    assert rec["reason"] == "model_unavailable"
    assert rec["retry_at"] == res["retry_at"]
    # the liveness numbers must agree: unanswered, but skipped until the backoff expires
    assert state["pending"] == 0 and state["eligible"] == 0, state
    assert state["skipped"] == 1 and state["skipped_by_reason"] == {"retry_wait": 1}

    # the next run must not be picked again while the backoff is live
    res2 = sweep.run_sweep("s1", extractor=fake, env=env)
    assert len(calls) == 2, "the retired route was re-picked"
    assert res2["status"] == "skipped" and res2["reason"] == "model_unavailable", res2


# ------------------------------- br-gx5.39: a class-aware token estimate + est_error
def _dense_rows(session_id: str = "s1") -> list[dict]:
    """Provider-shaped rows for a tool-dense window: JSON, absolute paths and digests."""
    rows = []
    for i in range(120):
        rows.append(json.dumps({
            "path": f"/home/agentuser/.hermes/scripts/tool_{i:03d}.py",
            "sha256": f"{i:064x}",
            "args": {"session": session_id, "window": "tool-heavy", "index": i},
            "stdout": f"ok {i}",
        }, sort_keys=True))
    return [
        {"role": "user", "content": "run the checks", "timestamp": 1500.0},
        {"role": "assistant", "content": "", "timestamp": 1501.0,
         "tool_calls": [{"id": "c1", "type": "function",
                         "function": {"name": "run", "arguments": "{}"}}]},
        {"role": "tool", "content": "\n".join(rows), "timestamp": 1502.0,
         "tool_call_id": "c1"},
        {"role": "assistant", "content": "all green", "timestamp": 1503.0},
    ]


def _dense_tool_session(session_id: str = "s1") -> dict:
    """A tool-dense window: JSON rows with absolute paths and digests (br-gx5.39).

    Each of the 120 tool rows is ~250 chars of JSON; the prose turns are a few dozen
    chars. chars/2.5 is a fair reference for this window, and the old chars/4 estimate
    lands ~38% under it — outside the 20% band the fix must hold.
    """
    msgs = []
    for row in _dense_rows(session_id):
        extra = {}
        if row.get("tool_calls"):
            extra["tool_calls"] = row["tool_calls"]
        if row.get("tool_call_id"):
            extra["tool_call_id"] = row["tool_call_id"]
        msgs.append((row["role"], row["content"], row["timestamp"], extra))
    return {"id": session_id, "source": "cli", "system_prompt": "sys", "started_at": 1400.0,
            "messages": msgs}


def test_br_gx539_dense_tool_estimate_is_within_20_percent(sweep):
    session = _dense_tool_session()
    session["messages"] = _dense_rows()  # session_messages reads provider-shaped rows
    window, meta = sweep.session_messages(session, max_input_tokens=400_000,
                                          window_tokens=200_000)
    chars = sum(len(json.dumps(m, default=str)) for m in window)
    # documented reference: a tool/JSON window tokenizes near 2.5 chars/token
    reference = chars / 2.5
    est = meta["est_tokens"]
    assert est >= reference * 0.80, f"estimate {est} is >20% under {reference:.0f}"
    assert est <= reference * 1.20, f"estimate {est} is >20% over {reference:.0f}"
    # what the old all-prose divisor produced, and why this test is red before the fix
    assert chars // 4 < reference * 0.80


def test_br_gx539_manifest_carries_est_error(sweep, env):
    make_db(env["db"], [_dense_tool_session()])
    res = sweep.run_sweep(
        "s1", extractor=FakeExtractor("svc --port--> 8080",
                                      usage={"prompt_tokens": 12_345}), env=env)

    assert res["status"] == "ok", res
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["est_tokens"] > 0
    assert m["est_error"] == pytest.approx(12_345 / m["est_tokens"], rel=1e-3)
    assert m["chars_per_token"] == {"prose": 4.0, "tool": 2.5}


# ------------------- br-gx5.42: a truncated reply is visible and gets one bigger retry
class ScriptedExtractor:
    """A provider whose reply (and finish_reason) changes per call.

    Each reply is `(text, usage, finish_reason)`; the request dict is recorded so a test
    can assert the cap that was actually sent.
    """

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls: list[dict] = []

    def __call__(self, messages, request):
        self.calls.append(dict(request))
        idx = min(len(self.calls) - 1, len(self.replies) - 1)
        return self.replies[idx]


def test_br_gx542_length_reply_retries_once_with_the_larger_cap(sweep, env):
    """A reply cut at the cap is an unread tail, not a factless session: retry once."""
    make_db(env["db"], [base_session()])
    ex = ScriptedExtractor([
        ("svc --port--> 8080\nquadros --status droplet is active and healthy",
         {"prompt_tokens": 1000, "completion_tokens": 1200}, "length"),
        ("svc --port--> 8080\nsvc --status--> listening",
         {"prompt_tokens": 1000, "completion_tokens": 40}, "stop"),
    ])
    res = sweep.run_sweep("s1", extractor=ex, env=env)

    assert len(ex.calls) == 2, "exactly one retry, never a loop"
    assert ex.calls[0]["max_tokens"] >= 2400
    assert ex.calls[1]["max_tokens"] > ex.calls[0]["max_tokens"]
    assert res["status"] == "ok", res
    assert res["truncated_retry"] is True
    assert res["finish_reason"] == "stop"
    assert res["finish_reason_first"] == "length"
    assert res["provider_calls"] == 2
    assert res["completion_tokens"] == 1240, "both calls are charged and counted"
    cur = current(env["store"])
    assert ("svc", "port", "8080") in cur
    assert ("svc", "status", "listening") in cur

    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["truncated_retry"] is True
    assert m["finish_reason"] == "stop" and m["finish_reason_first"] == "length"
    assert m["max_tokens"] >= 2400 and m["retry_max_tokens"] > m["max_tokens"]
    assert m["provider_calls"] == 2


def test_br_gx542_stop_reply_does_not_retry_and_records_finish_reason(sweep, env):
    make_db(env["db"], [base_session()])
    ex = ScriptedExtractor([
        ("svc --port--> 8080", {"prompt_tokens": 100, "completion_tokens": 9}, "stop"),
    ])
    res = sweep.run_sweep("s1", extractor=ex, env=env)

    assert len(ex.calls) == 1
    assert res["finish_reason"] == "stop"
    assert res["truncated_retry"] is False
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["finish_reason"] == "stop"
    assert m["truncated_retry"] is False


def test_br_gx542_truncated_reply_keeps_its_valid_head_lines(sweep, env):
    """Per-line parsing: a cut tail must never discard the complete facts before it."""
    make_db(env["db"], [base_session()])
    ex = ScriptedExtractor([
        ("svc --port--> 8080\nsvc --status--> listening\nquadros --status droplet is active",
         {"prompt_tokens": 1000, "completion_tokens": 1200}, "length"),
        # the retry itself fails: the first reply's head is still kept
        (None, None, None),
    ])

    def extractor(messages, request):
        reply = ex(messages, request)
        if reply[0] is None:
            raise sweep.SweepError("provider:timeout: retry abandoned")
        return reply

    res = sweep.run_sweep("s1", extractor=extractor, env=env)

    assert res["status"] == "ok", res
    assert res["truncated_retry"] is True
    assert res["retry_error"].startswith("provider:timeout"), res.get("retry_error")
    assert res["facts_written"] == 2, res["drops"]
    assert res["parsed_candidates"] == 2
    cur = current(env["store"])
    assert ("svc", "port", "8080") in cur and ("svc", "status", "listening") in cur
    assert res["drops"] and res["drops"][0]["reason"] == "unparseable_line", res["drops"]


def test_br_gx542_call_model_sends_at_least_2400_max_tokens(sweep, monkeypatch):
    """The cap is in the request body, not just in a constant's docstring."""
    captured = {}

    class Resp:
        def __init__(self, payload):
            self._body = json.dumps(payload).encode()

        def read(self, *a):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None):
        captured["body"] = json.loads(req.data.decode())
        return Resp({"choices": [{"message": {"content": "svc --port--> 8080"},
                                  "finish_reason": "stop"}],
                     "usage": {"prompt_tokens": 10, "completion_tokens": 5}})

    monkeypatch.setattr(sweep.urllib.request, "urlopen", fake_urlopen)
    text, usage, finish = sweep.call_model(
        {"url": "https://example.invalid/v1/chat/completions", "model": "m", "key": "",
         "headers": {}},
        [{"role": "user", "content": "hi"}], "extract", 5.0)

    assert captured["body"]["max_tokens"] >= 2400
    assert text == "svc --port--> 8080"
    assert finish == "stop"
    assert usage["prompt_tokens"] == 10


# ------------- opencode relay: every request carries a session pin, or it is refused (#105841)
def _pin_capture(sweep, monkeypatch, captured):
    class Resp:
        def __init__(self, payload):
            self._body = json.dumps(payload).encode()

        def read(self, *a):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None):
        captured["headers"] = {k.lower(): v for k, v in req.headers.items()}
        return Resp({"choices": [{"message": {"content": "svc --port--> 8080"},
                                  "finish_reason": "stop"}],
                     "usage": {"prompt_tokens": 10, "completion_tokens": 5}})

    monkeypatch.setattr(sweep.urllib.request, "urlopen", fake_urlopen)


def test_opencode_route_gets_a_session_pin_when_the_caller_sent_none(sweep, monkeypatch):
    """A request without the header is rejected outright: a standalone call pins itself."""
    captured = {}
    _pin_capture(sweep, monkeypatch, captured)
    sweep.call_model({"url": "https://opencode.ai/zen/go/v1/chat/completions", "model": "m",
                      "key": "", "provider": "opencode-go", "headers": {}},
                     [{"role": "user", "content": "hi"}], "extract", 5.0)
    assert captured["headers"]["x-opencode-session"].startswith("oneshot-")


def test_a_caller_supplied_session_pin_reaches_the_wire_unchanged(sweep, monkeypatch):
    """The warm path's key IS the cache hit: rewriting it would silently cool every call."""
    captured = {}
    _pin_capture(sweep, monkeypatch, captured)
    sweep.call_model({"url": "https://opencode.ai/zen/go/v1/chat/completions", "model": "m",
                      "key": "", "provider": "opencode-go",
                      "headers": {"x-opencode-session": "sess-abc"}},
                     [{"role": "user", "content": "hi"}], "extract", 5.0)
    assert captured["headers"]["x-opencode-session"] == "sess-abc"


def test_a_non_opencode_route_gets_no_session_pin(sweep, monkeypatch):
    captured = {}
    _pin_capture(sweep, monkeypatch, captured)
    sweep.call_model({"url": "https://example.invalid/v1/chat/completions", "model": "m",
                      "key": "", "headers": {}},
                     [{"role": "user", "content": "hi"}], "extract", 5.0)
    assert "x-opencode-session" not in captured["headers"]


# ------------------- br-gx5.46: a zero-parse reply must leave evidence behind
def test_br_gx546_zero_parse_reply_keeps_a_bounded_head(sweep, env):
    make_db(env["db"], [base_session()])
    reply = ("I read the transcript and nothing here looks like a durable fact worth recording. " * 20)
    res = sweep.run_sweep("s1", extractor=FakeExtractor(reply), env=env)

    assert res["status"] == "error" and res["reason"] == "no_facts_parsed", res
    assert res["reply_chars"] == len(reply)
    assert res["reply_head"] == reply[: sweep.REPLY_HEAD_CHARS]
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m["reply_head"].startswith("I read the transcript")
    assert m["reply_chars"] == len(reply)


def test_br_gx546_a_normal_reply_carries_no_reply_evidence(sweep, env):
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"), env=env)

    assert res["status"] == "ok", res
    assert "reply_head" not in res or res["reply_head"] is None
    m = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert m.get("reply_head") is None


# ------------- br-gx5.48: the cap is a quota on the store, spent on values before notes
def test_every_value_and_note_lands_without_a_cap(sweep, env):
    """The old ranking existed only to decide which 20 of N survived. With no cap, values and
    notes both land, in the model's own order."""
    make_db(env["db"], [base_session()])
    notes = "\n".join(f"node{i} --status--> droplet active and healthy" for i in range(30))
    values = "\n".join(f"svc{i} --port--> 8080" for i in range(10))
    res = sweep.run_sweep("s1", extractor=FakeExtractor(notes + "\n" + values), env=env)

    assert res["status"] == "ok", res
    assert res["parsed_candidates"] == 40
    assert res["facts_written"] == 40, res["drops"]
    cur = current(env["store"])
    assert len([1 for _s, rel, _o in cur if rel == "port"]) == 10
    assert len([1 for _s, rel, _o in cur if rel == "note"]) == 30
    assert not any(d["reason"] == "cap_exceeded" for d in res["drops"])


def test_a_narrative_status_is_kept_and_counted_when_no_cap_drops_it(sweep, env):
    """Without the cap, a narrative row the ranking used to push out is kept as a note and the
    sanitised counter still describes only rows the store received."""
    make_db(env["db"], [base_session()])
    values = "\n".join(f"svc{i} --port--> 8080" for i in range(20))
    text = ("quadros --status--> checked disk, memory and network usage today\n" + values)
    res = sweep.run_sweep("s1", extractor=FakeExtractor(text), env=env)

    assert res["status"] == "ok", res
    assert res["facts_written"] == 21, res["drops"]
    # now that the row is kept, the comma rescue IS counted — it describes what the store got
    assert res["sanitized_punctuation"] == 1
    assert res["sanitized"]
    assert not any(d["reason"] == "cap_exceeded" for d in res["drops"])
    assert any(rel == "note" for _s, rel, _o in current(env["store"]))
    assert res["rehomed_relation"] == {"status": 1}


def test_a_prose_rehome_is_counted_when_no_cap_drops_it(sweep, env):
    make_db(env["db"], [base_session()])
    values = "\n".join(f"svc{i} --port--> 8080" for i in range(20))
    prose = "quadros --status--> droplet is active and healthy and serving traffic without errors"
    res = sweep.run_sweep("s1", extractor=FakeExtractor(prose + "\n" + values), env=env)

    assert res["status"] == "ok", res
    assert res["facts_written"] == 21, res["drops"]
    assert res["rehomed_prose"] == 1
    assert len(res["rehomed_prose_rows"]) == 1
    assert any(rel == "note_cut" for _s, rel, _o in current(env["store"]))


def test_a_relation_rehome_is_counted_when_no_cap_drops_it(sweep, env):
    make_db(env["db"], [base_session()])
    values = "\n".join(f"svc{i} --port--> 8080" for i in range(20))
    text = "quadros --status--> droplet active and healthy\n" + values
    res = sweep.run_sweep("s1", extractor=FakeExtractor(text), env=env)

    assert res["status"] == "ok", res
    assert res["facts_written"] == 21, res["drops"]
    assert res["rehomed_relation"] == {"status": 1}
    assert any(rel == "note" for _s, rel, _o in current(env["store"]))


def test_br_gx548_under_the_cap_the_model_order_is_untouched(sweep, env):
    """The ranking exists only to choose WHICH rows the cap keeps. A corpus that fits keeps
    the model's own order, note and value interleaved exactly as written."""
    make_db(env["db"], [base_session()])
    lines = [line for i in range(5) for line in (
        f"n{i} --status--> droplet active and healthy",
        f"v{i} --port--> {8000 + i}",
    )]
    text = "\n".join(lines)

    parsed = sweep.parse_facts(text)
    kept, drops = sweep._filter_facts(parsed, sweep.declared_relations(env["store"]),
                                      set(), set())

    assert drops == []
    assert [f["line"] for f in kept] == lines, "under the cap nothing may be reordered"
    assert [f["relation"] for f in kept] == ["note", "port"] * 5


def test_upstream_model_unavailable_is_deterministic(sweep):
    """br-gx5.54: the proxy's own wording must be recognised, or the fallback never fires.

    Measured 2026-11-22 on session 20260802_000646: `provider HTTP 400 {"type":"server_error",
    "message":"Upstream request failed: Model is unavailable."}` — no model name in the text,
    so the hint list above could not see it and the session failed instead of falling back.
    """
    msg = ('SweepError: provider HTTP 400: {"error":{"type":"server_error",'
           '"message":"Upstream request failed: Model is unavailable."}}')
    assert sweep.is_model_unavailable(msg) is True


def test_subject_specificity_rule_is_on_by_default_and_off_keeps_v1(sweep, monkeypatch):
    """br-gx5.52 mode B: the A/B measured 68% -> 3% generic subjects at an equal fact count.

    The rule is appended by default; `LEMMALOG_SUBJECT_RULE=off` restores the v1 subject text.
    Byte-identical v1 needs BOTH rules off: PROCESS_META_RULE (br-gx5.59) has its own switch
    because it answers a different failure, so neither knob can silently disable the other.
    """
    monkeypatch.delenv("LEMMALOG_SUBJECT_RULE", raising=False)
    maybe_meta = sweep.instruction_for("BASE {rels} {date} {turns}", ["port"], "2026-11-22")
    assert "SUBJECT SPECIFICITY" in maybe_meta
    assert maybe_meta.index("SUBJECT SPECIFICITY") > maybe_meta.index("BASE")

    monkeypatch.setenv("LEMMALOG_SUBJECT_RULE", "off")
    monkeypatch.setenv("LEMMALOG_META_RULE", "off")
    off = sweep.instruction_for("BASE {rels} {date} {turns}", ["port"], "2026-11-22")
    assert "SUBJECT SPECIFICITY" not in off and "NOT ABOUT THIS PROCESS" not in off
    assert maybe_meta.startswith(off.split("- NOT ABOUT")[0]), \
        "the subject rule may only be appended, never interleaved"

    monkeypatch.delenv("LEMMALOG_SUBJECT_RULE", raising=False)
    only_meta = sweep.instruction_for("BASE {rels} {date} {turns}", ["port"], "2026-11-22")
    assert "NOT ABOUT THIS PROCESS" in maybe_meta and maybe_meta.startswith(only_meta.split("- SUBJECT")[0])


def test_salvage_trailing_token_recovers_a_path_from_a_spaced_name(sweep):
    """br-gx5.57: the store refuses punctuation plus spaces on purpose (leaked-prose
    signature), so a name ending in a path must yield that path rather than be dropped."""
    assert sweep.salvage_trailing_token("hermes-agent repo at ~/.hermes/hermes-agent") == \
        "~/.hermes/hermes-agent"
    assert sweep.salvage_trailing_token("config lives in ~/.hermes/config.yaml") == \
        "~/.hermes/config.yaml"
    # a tail without punctuation is not a value: sanitising stays the better route
    assert sweep.salvage_trailing_token("usage_pricing.py is 799 lines") is None
    assert sweep.salvage_trailing_token("no spaces here") is None
    # the salvaged token must itself be storable
    assert sweep.entity_problem("~/.hermes/hermes-agent") is None


def test_volatile_counters_are_not_facts(sweep):
    """Measured 2026-11-22: `N unread` counters for mail identities took 8 of the block's 15
    rows, outranking real facts on recency. A value that changes every poll is not memory."""
    for s in ("1 unread", "12 messages", "3 pending", "7 entries", "2 queued", "0 read"):
        assert sweep.is_volatile_counter(s), s
    for s in ("mode 600", "deepseek-v4-flash", "1 unit", "unread", "5 unread items"):
        assert not sweep.is_volatile_counter(s), s


def test_process_meta_rule_is_always_in_the_instruction(sweep):
    """br-gx5.59: a fact that only makes sense to someone reading the extraction is not a fact."""
    text = sweep.instruction_for("pre", ["status"], "2026-11-22")
    assert "NOT ABOUT THIS PROCESS" in text
    assert "component subject" in text  # names the exact failure it prevents


def test_classifier_vocabulary_is_not_a_status(sweep, env):
    """Measured: clew --status--> component subject, from a transcript citing clew as an example."""
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("clew --status--> component subject"), env=env)
    assert res["facts_written"] == 0, res
    assert res["drops"][0]["reason"] == "process_meta", res["drops"]
    # a real status still goes through; --force re-sweeps the paid no-facts verdict above
    res2 = sweep.run_sweep("s1", extractor=FakeExtractor("clew --status--> running"),
                           env=env, force=True)
    assert res2["facts_written"] == 1, res2["drops"]


def test_accented_names_survive_both_layers(sweep):
    """PT text is the user's own language: `café` was storability-dependent on having a space.

    The engine required ASCII for a single token but used Unicode `is_alphanumeric` for a spaced
    name, and this mirror refused all non-ASCII and stripped it during sanitisation (`café` ->
    `caf`, `ação` -> `ao`). Both now follow the store.
    """
    assert sweep.entity_problem("café") is None
    assert sweep.entity_problem("ação") is None
    assert sweep.entity_problem("café com leite") is None
    assert sweep.sanitize_entity("café") == "café"
    assert sweep.sanitize_entity("ação, ok") == "ação ok"
    # visible symbols are text too: these were all refused by the ASCII-only rule, and the
    # four technical ones were measured as real losses (270°, 3012→3002, ±175, ≤200 ms)
    for name in ("smile☺", "270°", "3012→3002", "±175 chars".split()[0], "≤200ms"):
        assert sweep.entity_problem(name) is None, name
    # an invisible character is what actually has to be refused, and the reason says so
    assert sweep.entity_problem("zero​width") == "invisible_character"


def test_two_arrows_on_one_line_is_not_silently_merged(sweep):
    """Measured 2026-11-22: `d --status--> four e --status--> five` stored one fact whose
    OBJECT was `four e --status--> five`. The second arrow could be a separator or part of the
    value, so the line is ambiguous by construction and must not be guessed."""
    facts = sweep.parse_facts("d --status--> four e --status--> five")
    assert facts and facts[0].get("malformed") is True, facts
    # one arrow, with `--` inside the value, still parses
    ok = sweep.parse_facts("cli --note--> use --force and --verbose")
    assert ok[0]["object"] == "use --force and --verbose", ok


# ---------- instrument + entity fixes found by review (2026-11-23) ----------
def test_parse_usage_reads_the_deepseek_native_cache_bucket(sweep):
    """Hermes core reads prompt_cache_hit_tokens; our parser returned 0 for it."""
    out = sweep.parse_usage({"prompt_tokens": 1000, "completion_tokens": 10,
                             "prompt_cache_hit_tokens": 900, "prompt_cache_miss_tokens": 100})
    assert out["cache_read_tokens"] == 900
    assert abs(out["cache_hit_ratio"] - 0.9) < 1e-9


def test_a_spaced_name_sheds_path_punctuation_but_a_single_token_keeps_it(sweep):
    """entity_problem refuses punctuation_in_spaced_name; the sanitizer kept exactly those."""
    phrase = sweep.sanitize_entity("docs/user-guide/tui.md file")
    assert "/" not in phrase and "." not in phrase
    assert sweep.entity_problem(phrase) is None
    assert sweep.sanitize_entity("/usr/bin/x") == "/usr/bin/x"


def test_sanitize_entity_keeps_a_decimal_point(sweep):
    """br-gx5.121: `mean recall 0.019` was stored (and rendered) as `0 019`.

    The punctuation pass rewrote every dot in a spaced phrase, and the block hook then printed
    the mangled value to every session. A dot between two digits is a decimal, not punctuation.
    """
    assert sweep.sanitize_entity("mean recall 0.019") == "mean recall 0.019"
    assert sweep.sanitize_entity("gate 0.25 to 0.5") == "gate 0.25 to 0.5"
    # ...and the punctuation rule still applies everywhere else.
    assert sweep.sanitize_entity("docs/x.md file") == "docs x md file"


def test_ui_chrome_is_not_state(sweep):
    """br-gx5.128: a clock readout or a keystroke under a meta relation is the screen talking."""
    assert sweep.ui_fragment_problem({"relation": "status", "object": "00:5x",
                                      "subject": "pc2-desktop-node2-windows"}) == "ui_fragment"
    assert sweep.ui_fragment_problem({"relation": "value_of", "object": "/new",
                                      "subject": "session"}) == "ui_fragment"
    # ...but a real time under a time relation is the fact itself.
    assert sweep.ui_fragment_problem({"relation": "starts", "object": "10:30",
                                      "subject": "standup"}) == ""
    assert sweep.ui_fragment_problem({"relation": "status", "object": "running",
                                      "subject": "gateway"}) == ""


def test_hard_state_rule_is_appended_and_can_be_switched_off(monkeypatch, sweep):
    """br-gx5.120: the rule is an append, so the pinned v1 preamble stays byte-identical when off."""
    base = "X {rels} {date} {turns}"
    monkeypatch.delenv("LEMMALOG_HARD_STATE_RULE", raising=False)
    assert "HARD STATE" in sweep.instruction_for(base, ["owns"], "2026-11-24")
    monkeypatch.setenv("LEMMALOG_HARD_STATE_RULE", "off")
    assert "HARD STATE" not in sweep.instruction_for(base, ["owns"], "2026-11-24")


def test_compaction_blocks_never_reach_the_extraction_request(sweep):
    """br-gx5.105: a summary of turns is not a turn — facts read from it are second-hand.

    Measured shape: the marker appears in 4 user + 1 assistant rows of the dev store and NONE
    of them start with it, so a prefix test would let every one through.
    """
    session = {"messages": [
        {"role": "user", "content": "the store lives at /home/x/memory.snap", "timestamp": 1},
        {"role": "user", "content": "[CONTEXT COMPACTION — REFERENCE ONLY] earlier turns ...", "timestamp": 2},
        {"role": "assistant", "content": "noted", "timestamp": 3},
    ]}
    window, meta = sweep.session_messages(session)
    assert meta["dropped_compaction"] == 1
    assert all("CONTEXT COMPACTION" not in str(m.get("content")) for m in window)
    assert any("/home/x/memory.snap" in str(m.get("content")) for m in window)
    # the row mapping must survive the gap, or provenance points at the wrong turn
    assert len(meta["row_indices"]) == len(window)


def test_bare_quantities_are_not_facts_but_ports_are(sweep):
    """br-gx5.98: the store held `lemmalog --current_value--> 0.00` — a table cell, not state."""
    for cell in ("0.00", "0", "-1.5", "100%", "3 ms", "1,234"):
        assert sweep.is_bare_quantity(cell), cell
    # the predicate is relation-agnostic on purpose: "8099" IS a bare number, and only the
    # filter may keep it (relation `port`). Putting the exemption in the predicate would let a
    # stray numeric through under ANY relation.
    for value in ("127.0.0.1:8099", "9b22b6f", "v1.2.3", "/home/x/p.patch"):
        assert not sweep.is_bare_quantity(value), value

    # the fixture avoids the ui_fragment rule that fires first on a UI-ish subject: this test
    # is about the QUANTITY reaching the filter, so the subject must be an ordinary one.
    facts = [
        {"subject": "pipeline", "relation": "latency", "object": "3 ms"},
        {"subject": "gateway", "relation": "port", "object": "8099"},
    ]
    kept, drops = sweep._filter_facts(facts, declared={"latency", "port"},
                                      allow=set(), deny=set())
    assert [f["object"] for f in kept] == ["8099"], kept
    assert {d["reason"] for d in drops} == {"bare_quantity"}, drops


def test_a_value_that_only_lives_in_a_table_is_a_cell_not_state(sweep):
    """br-gx5.104: the provenance the reply text lost is still in the transcript."""
    messages = [{"role": "assistant", "content":
                 "| name | value |\n| --- | --- |\n| pipeline | 3 ms |\n"
                 "The gateway port is 8099 and it is up."}]
    cells = sweep.table_cell_objects(messages)
    assert "3 ms" in cells, cells
    assert "8099" not in cells, "a value the prose states is not only a cell"

    # `lemmalog` is a UI-ish subject that the ui_fragment rule drops first; this test is about
    # the CELL reaching the filter, so the subject must be an ordinary one.
    facts = [{"subject": "pipeline", "relation": "current_value", "object": "3 ms"},
             {"subject": "gateway", "relation": "port", "object": "8099"}]
    kept, drops = sweep._filter_facts(facts, declared={"current_value", "port"},
                                      allow=set(), deny=set(), table_cells=cells)
    assert [f["object"] for f in kept] == ["8099"], kept
    assert [d["reason"] for d in drops] == ["table_cell"], drops

def test_the_models_own_confidence_reaches_the_store(sweep, env, monkeypatch):
    """br-gx5.116: `[conf]` was captured by _LINE_RE and then dropped, so every edge landed at
    exactly 0.4 — the block's `conf >= 0.40` filter was a no-op and its 15 rows were recency
    alone. The annotation must survive parse, the observe payload AND the manifest.
    """
    sent = []
    real = sweep._cli

    def spy(e, args, **kw):
        sent.append(list(args))
        return real(e, args, **kw)

    monkeypatch.setattr(sweep, "_cli", spy)
    make_db(env["db"], [base_session()])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --status[0.9]--> running"), env=env)

    assert res["status"] == "ok", res.get("reason")
    assert res["facts_written"] == 1
    observe_payloads = [a[-1] for a in sent if a and a[0] == "observe"]
    assert observe_payloads, sent
    assert "--status[0.90]-->" in observe_payloads[0], observe_payloads[0]
    assert res["facts"][0]["confidence"] == 0.9
    # The MANIFEST keeps reporting the default: the annotation is per fact, never a run-wide
    # floor (the bug this bead names is a constant standing in for the model's own belief).
    manifest = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    assert manifest["confidence"] == 0.4


def test_confidence_defaults_and_is_clamped(sweep):
    """No annotation keeps the old constant; out-of-range values cannot game the floor."""
    assert sweep.parse_facts("a --r--> b")[0]["confidence"] == 0.4
    assert sweep.parse_facts("a --r[1.7]--> b")[0]["confidence"] == 1.0
    assert sweep.parse_facts("a --r[0.25]--> b")[0]["confidence"] == 0.25
    assert sweep._fact_confidence(None) == 0.4
    assert sweep._fact_confidence("nonsense") == 0.4


def test_model_order_is_kept_when_nothing_is_capped(sweep):
    parsed = sweep.parse_facts(
        "svc --port[0.2]--> 1111\n"
        "svc --path[0.9]--> /srv/x\n"
        "svc --sha[0.5]--> 9f2c8e1d4b7a3c5e9f0a1b2c3d4e5f60718293a4")
    kept, _ = sweep._filter_facts(parsed, {"port", "path", "sha"}, set(), set())
    objects = [row["object"] for row in kept]
    assert objects == ["1111", "/srv/x", "9f2c8e1d4b7a3c5e9f0a1b2c3d4e5f60718293a4"], objects


def test_find_quote_prefers_the_sentence_that_names_subject_and_object(sweep):
    """The quote must state the fact, not merely contain the value.

    The anchor row is chosen by object containment, so a row can mention the value in passing
    (a listing, a grep hit). The quote prefers the sentence where the subject appears too, and
    it is a VERBATIM substring of the transcript.
    """
    msgs = [
        {"role": "assistant", "content": "checked the whole tree: cron/jobs.json is tracked elsewhere."},
        {"role": "user", "content": "Note that the backup store lives at /home/agentuser/data/lemmalog/memory.snap and is 0600."},
    ]
    fact = {"subject": "backup store", "object": "/home/agentuser/data/lemmalog/memory.snap"}
    q = sweep.find_quote(fact, msgs)
    assert q.startswith("Note that the backup store lives at"), q
    assert q in msgs[1]["content"]
    assert len(q) <= sweep.QUOTE_MAX_CHARS


def test_find_quote_is_empty_when_no_sentence_states_it(sweep):
    msgs = [{"role": "tool", "content": "SKILL.md\nSKILL.md\nREADME.md\n"}]
    assert sweep.find_quote({"subject": "user", "object": "SKILL.md"}, msgs) == ""
    assert sweep.find_quote({"subject": "user", "object": ""}, msgs) == ""


def test_find_quote_bounds_the_window_around_a_value_in_a_long_line(sweep):
    """Over-long lines get a bounded, verbatim window — never a truncated sentence with "...".

    The cap on the WINDOW is 2*QUOTE_WINDOW_PAD + len(object); that is the evidence budget, and
    the span is still an exact substring of the transcript.
    """
    content = "state: " + "x" * (sweep.QUOTE_MAX_CHARS + 50) + " token abcdef12345"
    q = sweep.find_quote({"subject": "state", "object": "abcdef12345"},
                         [{"role": "assistant", "content": content}])
    assert "abcdef12345" in q
    assert q in content
    assert len(q) <= 2 * sweep.QUOTE_WINDOW_PAD + len("abcdef12345") + 4


def test_find_quote_falls_back_to_a_verbatim_window_on_a_long_row(sweep):
    """Tool rows are often one long JSON-escaped line: no sentence, but the value is there.

    The window must be a verbatim substring (a reader can grep it) and must not span the whole
    row; a short listing that merely repeats the token stays unquoted (next test).
    """
    content = "result: " + "a" * 500 + " host 192.168.111.5 up " + "b" * 500
    q = sweep.find_quote({"subject": "host", "object": "192.168.111.5"}, [{"content": content}])
    assert "192.168.111.5" in q
    assert q in content                      # verbatim
    assert len(q) <= 2 * sweep.QUOTE_WINDOW_PAD + len("192.168.111.5") + 4


# ---------------------------------------------------------------------------- write gates
# br-gx5.5 follow-up: the full-corpus audit measured 69% wrong facts, in three mechanical
# classes: value absent from the transcript (176/414), value present but its relation wrong
# (20), and values a status/version/current_value slot cannot hold (clock times, commit
# subjects, aggregates). Two gates at write time attack exactly those, no model involved.

@pytest.fixture(autouse=True)
def _gates_off_unless_a_test_enables_them(monkeypatch):
    """Most tests exercise parsing/attribution with fixtures whose messages do not contain the
    objects; the gates are a WRITE policy, so they are off unless a test says otherwise. The
    production default (env unset) is pinned by test_gates_default_is_on."""
    if "LEMMALOG_GATES" not in os.environ:
        monkeypatch.setenv("LEMMALOG_GATES", "off")


def test_gates_default_is_on(sweep, monkeypatch):
    monkeypatch.delenv("LEMMALOG_GATES", raising=False)
    assert sweep.gates_enabled() is True


@pytest.fixture
def gates_on(monkeypatch):
    monkeypatch.setenv("LEMMALOG_GATES", "on")


def _msgs(*texts):
    return [{"role": "assistant", "content": t} for t in texts]


def test_gate_rejects_an_object_that_is_nowhere_in_the_transcript(sweep, gates_on):
    fact = {"subject": "local-upkeep.sh", "relation": "value_of",
            "object": "54 lines three repairs no agent spawn", "line": "x"}
    assert sweep.gate_fact(fact, _msgs("ran the upkeep; 54 lines of output, no repairs")) \
        == "gate:object_not_in_transcript"


def test_gate_accepts_a_verbatim_object_and_one_broken_across_a_newline(sweep, gates_on):
    ok = {"subject": "gateway", "relation": "current_value", "object": "8099", "line": "x"}
    assert sweep.gate_fact(ok, _msgs("the gateway listens on 8099")) == ""
    # a value the transcript wraps across a line break is still one value
    wrapped = {"subject": "bu-chrome.service", "relation": "status", "object": "never ran", "line": "x"}
    assert sweep.gate_fact(wrapped, _msgs("driver: never\nran after boot")) == ""


def test_status_slot_rejects_a_clock_time_and_a_kill_sentence(sweep, gates_on):
    for obj in ("13:44:07", "gateway restarts SIGKILL the browser", "dev dri renderD 0666"):
        fact = {"subject": "bu-chrome.service", "relation": "status", "object": obj, "line": "x"}
        assert sweep.gate_fact(fact, _msgs(f"text containing {obj}")) == "gate:shape:status"


def test_status_slot_accepts_a_declarative_state_and_refuses_a_probe_reading(sweep, gates_on):
    # br-gx5.134.27: a declarative state persists; "running"/"ok" is a liveness probe.
    for obj in ("failed", "never ran", "configured", "closed", "deleted", "in_progress"):
        fact = {"subject": "bu-chrome.service", "relation": "status", "object": obj, "line": "x"}
        assert sweep.gate_fact(fact, _msgs(f"it is {obj}")) == "", obj
    for obj in ("running", "ok", "down"):
        fact = {"subject": "bu-chrome.service", "relation": "status", "object": obj, "line": "x"}
        assert sweep.gate_fact(fact, _msgs(f"it is {obj}")) == "gate:shape:status", obj
    # audited 2026-11-29 (br-gx5.143.24): <=3 words is not enough - the open half of the rule
    # admitted paths, identifiers and check results on real data, so a status must name a state
    for obj in ("/srv/token-manager", "provider/model", "all checks passed", "committed and pushed"):
        fact = {"subject": "svc", "relation": "status", "object": obj, "line": "x"}
        assert sweep.gate_fact(fact, _msgs(f"saw {obj}")) == "gate:shape:status", obj


def test_version_slot_accepts_semver_commit_and_date_and_rejects_prose(sweep, gates_on):
    good = ("0.21.0", "v1.2.3", "e4af2a7", "2026-11-25")
    for obj in good:
        fact = {"subject": "hermes", "relation": "version", "object": obj, "line": "x"}
        assert sweep.gate_fact(fact, _msgs(f"version {obj}")) == "", obj
    bad = {"subject": "model", "relation": "version",
           "object": "48 layers 512 experts top-10 smallest quant", "line": "x"}
    assert sweep.gate_fact(bad, _msgs("48 layers 512 experts top-10 smallest quant")) \
        == "gate:shape:version"


def test_current_value_slot_rejects_an_aggregate_phrase_and_accepts_a_path(sweep, gates_on):
    agg = {"subject": "pool_b", "relation": "current_value",
           "object": "300 prompts 129 sessions", "line": "x"}
    assert sweep.gate_fact(agg, _msgs("pool_b: 300 prompts 129 sessions")) == "gate:shape:current_value"
    pth = {"subject": "store", "relation": "current_value",
           "object": "~/.hermes/data/lemmalog/memory.snap", "line": "x"}
    assert sweep.gate_fact(pth, _msgs("store ~/.hermes/data/lemmalog/memory.snap")) == ""


def test_current_value_gate_keeps_config_boolean_and_enum_defaults(sweep, gates_on):
    """br-gx5.134.27: the six config defaults the session was asked to list were dropped 0/6."""
    for obj in ("true", "false", "assert", "off", "post", "full"):
        fact = {"subject": "lemmalog_capture_mode", "relation": "current_value",
                "object": obj, "line": "x"}
        assert sweep.gate_fact(fact, _msgs(f"lemmalog_capture_mode: {obj}")) == "", obj
    # an aggregate phrase is still a summary, not a value
    fact = {"subject": "pool_b", "relation": "current_value",
            "object": "300 prompts 129 sessions", "line": "x"}
    assert sweep.gate_fact(fact, _msgs("pool_b: 300 prompts 129 sessions")) \
        == "gate:shape:current_value"


def test_ui_fragment_keeps_decimals_and_still_refuses_clock_readouts(sweep):
    assert sweep.ui_fragment_problem({"relation": "current_value", "object": "0.0",
                                      "subject": "lemmalog_capture_min_confidence"}) == ""
    assert sweep.ui_fragment_problem({"relation": "current_value", "object": "0.4",
                                      "subject": "llm"}) == ""
    assert sweep.ui_fragment_problem({"relation": "status", "object": "13:44:07",
                                      "subject": "gateway"}) == "ui_fragment"


def test_bare_quantity_keeps_decimal_config_defaults_but_drops_measurements(sweep):
    """br-gx5.134.27: 180.0 / 0.4 / 3600.0 are stated defaults; 0.017 is a measurement."""
    facts = [
        {"subject": "memory.lemmalog_precompress_timeout", "relation": "defaults_to",
         "object": "180.0"},
        {"subject": "lemmalog-memory", "relation": "default_confidence", "object": "0.4"},
        {"subject": "lemmalog_curate.py", "relation": "run_stale_s", "object": "3600.0"},
        {"subject": "lemmalog_capture_min_confidence", "relation": "current_value",
         "object": "0.0"},
        {"subject": "hermes-core-development", "relation": "current_value", "object": "0.017"},
    ]
    kept, drops = sweep._filter_facts(facts, set(), set(), set())
    assert [f["object"] for f in kept] == ["180.0", "0.4", "3600.0", "0.0"], kept
    assert [d["reason"] for d in drops] == ["bare_quantity"], drops
    assert drops[0]["object"] == "0.017"


def test_table_cell_does_not_drop_a_capability_or_command(sweep):
    messages = [{"role": "assistant", "content":
                 "| name | value |\n| --- | --- |\n| pause | pause_it |\n| 3 ms | x |\n"}]
    cells = sweep.table_cell_objects(messages)
    assert "pause" in cells and "3 ms" in cells
    facts = [
        {"subject": "lemmalog_curate", "relation": "supports", "object": "pause"},
        {"subject": "lemmalog_curate.py", "relation": "command",
         "object": "python -m lemmalog_curate status"},
        {"subject": "pipeline", "relation": "current_value", "object": "3 ms"},
    ]
    kept, drops = sweep._filter_facts(facts, set(), set(), set(), table_cells=cells)
    assert [(f["relation"], f["object"]) for f in kept] == [
        ("supports", "pause"), ("command", "python -m lemmalog_curate status")], kept
    assert [d["reason"] for d in drops] == ["table_cell"], drops


def test_apply_gates_counts_rejections_by_reason_and_can_be_switched_off(sweep, monkeypatch):
    facts = [
        {"subject": "a", "relation": "status", "object": "failed", "line": "1"},
        {"subject": "b", "relation": "status", "object": "13:44:07", "line": "2"},
        {"subject": "c", "relation": "value_of", "object": "not in text", "line": "3"},
    ]
    monkeypatch.setenv("LEMMALOG_GATES", "on")
    kept, rejects, rows = sweep.apply_gates(facts, _msgs("a is failed", "restart seen at 13:44:07"))
    assert [f["subject"] for f in kept] == ["a"]
    assert rejects == {"gate:shape:status": 1, "gate:object_not_in_transcript": 1}
    monkeypatch.setenv("LEMMALOG_GATES", "off")
    kept2, rejects2, rows2 = sweep.apply_gates(facts, _msgs("a is running"))
    assert len(kept2) == 3 and rejects2 == {}


def test_review_instruction_refuses_self_hedged_objects(sweep):
    """A value that carries its own hedge is a guess, not a stated value."""
    text = sweep.REVIEW_INSTRUCTION.lower()
    for word in ("unconfirmed", "estimate", "probably", "likely"):
        assert word in text


def test_review_instruction_asks_the_four_quote_questions_in_order(sweep):
    """R1 (br-gx5.134.11): quote-first checklist, then the two new drop routes."""
    text = sweep.REVIEW_INSTRUCTION.lower()
    checks = [
        "1. does the quote contain",
        "2. is the quote's subject",
        "3. is the value durable",
        "4. is this a key-name-only twin",
    ]
    at = [text.index(c) for c in checks]
    assert at == sorted(at), at
    assert "extractor's quote" in text and "quote" in text
    assert "key=value" in text and "code_only" in text
    assert "code default" in text
    assert "drop <the original fact line>" in text and "code_only <the original fact line>" in text


def test_review_verdicts_parse_code_only_as_a_separate_route(sweep):
    v = sweep.parse_review_verdicts(
        "KEEP a --port--> 1\n"
        "DROP b --path--> /x :: not stated\n"
        "CODE_ONLY c --timeout--> 20 :: source default")
    assert v["c --timeout--> 20"][0] is False
    assert v["c --timeout--> 20"][1].startswith("code_only")
    assert "source default" in v["c --timeout--> 20"][1]
    assert v["a --port--> 1"] == (True, "")
    assert v["b --path--> /x"][0] is False


def test_prompt_prune_drops_the_personal_memory_lines(sweep, monkeypatch):
    monkeypatch.delenv("LEMMALOG_PROMPT_PRUNE", raising=False)
    text = sweep.prune_prompt(
        "a\n- Keep preferences, dislikes, counts and negatives (\"never\", \"not anymore\", \"I stopped\").\nb\n")
    assert "Keep preferences" not in text
    assert "a" in text and "b" in text


def test_prompt_prune_off_restores_v1_bytes(sweep, monkeypatch):
    monkeypatch.setenv("LEMMALOG_PROMPT_PRUNE", "off")
    v1 = '- Keep preferences, dislikes, counts and negatives ("never", "not anymore", "I stopped").\n'
    assert sweep.prune_prompt(v1) == v1


def test_instruction_for_uses_the_pruned_prompt(sweep, monkeypatch):
    monkeypatch.delenv("LEMMALOG_PROMPT_PRUNE", raising=False)
    pre = ('- Keep preferences, dislikes, counts and negatives ("never", "not anymore", "I stopped").\n'
           "{rels}\n{date}\n{turns}")
    out = sweep.instruction_for(pre, ("port", "path"), "2026-11-25")
    assert "Keep preferences" not in out
    # open vocabulary by default: guidance and examples, not a closed list
    assert "closed vocabulary" not in out
    assert "snake_case verb phrase you choose" in out
    assert "listens_on" in out

    monkeypatch.setenv("LEMMALOG_CLOSED_VOCAB", "on")
    closed = sweep.instruction_for(pre, ("port", "path"), "2026-11-25")
    assert "closed vocabulary of 2" in closed and "port, path" in closed


def test_the_intake_cap_is_off_by_default_and_restorable(sweep, monkeypatch):
    monkeypatch.delenv("LEMMALOG_CAP", raising=False)
    parsed = [{"subject": f"svc{i}", "relation": "port", "object": str(8000 + i),
               "confidence": 0.4} for i in range(10)]
    kept, drops = sweep._filter_facts(parsed, {"port"}, set(), set())
    assert len(kept) == 10
    assert not any(d["reason"] == "cap_exceeded" for d in drops)

    monkeypatch.setenv("LEMMALOG_CAP", "4")
    kept, drops = sweep._filter_facts(parsed, {"port"}, set(), set())
    assert len(kept) == 4
    assert sum(1 for d in drops if d["reason"] == "cap_exceeded") == 6


def test_review_verdicts_parse_and_fail_open(sweep):
    v = sweep.parse_review_verdicts("KEEP a --port--> 1\nDROP b --path--> /x :: not stated")
    assert v["a --port--> 1"] == (True, "")
    assert v["b --path--> /x"][0] is False and "not stated" in v["b --path--> /x"][1]
    assert sweep.parse_review_verdicts("no verdicts here") == {}


def test_status_gate_keeps_declarative_states_and_refuses_probe_readings():
    from lemmalog_sweep import relation_shape_problem as shape
    for value in ("deleted", "fixed", "configured", "unset", "local", "not_found", "disabled"):
        assert shape("status", value) == "", value
    for value in ("ok", "up", "down", "running", "healthy", "degraded", "passing"):
        assert shape("status", value) == "shape", value
    assert shape("status", "a long aggregate of three things from the log") == "shape"


# ------------------------------------------------- shared write policy (br-as3m)
def home_with_toggles(tmp_path, body: str) -> Path:
    """A home whose plugin copy of the toggles module is importable, as the hook sees it."""
    home = tmp_path / "home"
    target = home / "plugins" / "lemmalog-memory"
    target.mkdir(parents=True)
    for name in ("lemmalog_toggles.py", "lemmalog_memory_provider.py",
                 "lemmalog_factgen_lib.py"):
        shutil.copy(HOME / "Projects" / "lemmalog-memory" / name, target / name)
    (home / "config.yaml").write_text(
        "memory:\n  provider: lemmalog-memory\n" + body, encoding="utf-8")
    return home


def test_write_mode_off_skips_before_billing(sweep, env, tmp_path):
    """The session-close stage must obey the same gate as the mid-session stage."""
    make_db(env["db"], [base_session()])
    home = home_with_toggles(tmp_path, "  lemmalog_factgen_write_mode: off\n")
    ex = FakeExtractor("svc --port--> 8080")
    res = sweep.run_sweep("s1", extractor=ex, env={**env, "hermes_home": str(home)})
    assert res["status"] == "skipped" and res["reason"] == "capture_off"
    assert ex.calls == [], "capture off must not pay for an extraction"
    assert current(env["store"]) == set()


def test_write_mode_propose_writes_candidates_not_edges(sweep, env, tmp_path):
    make_db(env["db"], [base_session()])
    home = home_with_toggles(tmp_path, "  lemmalog_factgen_write_mode: propose\n")
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"),
                          env={**env, "hermes_home": str(home)})
    assert res["status"] == "ok" and res["reason"] == "propose_mode"
    assert res["facts_written"] == 0
    assert current(env["store"]) == set()
    rows = [json.loads(line) for line in
            (env["store"].parent / "curation" / "proposals.jsonl").read_text().splitlines()]
    assert len(rows) == 1 and rows[0]["object"] == "8080" and rows[0]["origin"] == "capture"


def test_min_confidence_filters_before_the_store(sweep, env, tmp_path):
    make_db(env["db"], [base_session()])
    home = home_with_toggles(tmp_path, "  lemmalog_factgen_min_confidence: 0.8\n")
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port[0.2]--> 8080"),
                          env={**env, "hermes_home": str(home)})
    assert res["facts_written"] == 0
    assert [d.get("reason") for d in res["drops"]] == ["below_min_confidence"]


def test_br_gx5175_write_policy_reads_memory_block_without_toggles_module(sweep, env, tmp_path, capsys):
    """No plugin dir must not mean the home's config is ignored (br-gx5.175)."""
    import sys

    home = tmp_path / "home-no-module"
    home.mkdir()
    (home / "config.yaml").write_text(
        "memory:\n"
        "  provider: lemmalog-memory\n"
        "  lemmalog_factgen_write_mode: assert\n"
        "  lemmalog_factgen_min_confidence: 0.6\n", encoding="utf-8")
    monkeypatch_items = sys.modules.pop("lemmalog_toggles", None)
    try:
        policy = sweep.write_policy({"hermes_home": str(home)})
        assert policy["source"] == "config"
        assert policy["enabled"] is True, policy
        assert policy["write_mode"] == "assert" and policy["min_confidence"] == 0.6, policy
        assert policy["provider_selected"] is True

        # write_mode off in the same home is honoured, not silently turned into assert/off-by-accident
        (home / "config.yaml").write_text(
            "memory:\n  provider: lemmalog-memory\n  lemmalog_factgen_write_mode: off\n",
            encoding="utf-8")
        off = sweep.write_policy({"hermes_home": str(home)})
        assert off["enabled"] is True and off["write_mode"] == "off", off

        # assert/assert config actually writes through run_sweep with no plugin module
        (home / "config.yaml").write_text(
            "memory:\n  provider: lemmalog-memory\n  lemmalog_factgen_write_mode: assert\n",
            encoding="utf-8")
        make_db(env["db"], [base_session()])
        res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"),
                              env={**env, "hermes_home": str(home)})
        assert res["status"] == "ok" and res["facts_written"] == 1, res
    finally:
        if monkeypatch_items is not None:
            sys.modules["lemmalog_toggles"] = monkeypatch_items
        else:
            sys.modules.pop("lemmalog_toggles", None)


def test_br_gx5175_provider_missing_vs_config_unreadable_warn_distinctly(sweep, tmp_path, capsys):
    import sys

    home = tmp_path / "home-no-provider"
    home.mkdir()
    (home / "config.yaml").write_text(
        "memory:\n  lemmalog_factgen_write_mode: assert\n", encoding="utf-8")
    old = sys.modules.pop("lemmalog_toggles", None)
    try:
        policy = sweep.write_policy({"hermes_home": str(home)})
        assert policy["enabled"] is False and policy["source"] == "config", policy
        err = capsys.readouterr().err
        assert "no provider key" in err and "capture off" in err, err
    finally:
        if old is not None:
            sys.modules["lemmalog_toggles"] = old

    broken = tmp_path / "home-unreadable"
    broken.mkdir()
    (broken / "config.yaml").write_text(
        "memory:\n  provider: lemmalog-memory\n  not-a-mapping-line\n", encoding="utf-8")
    if old is not None:
        sys.modules.pop("lemmalog_toggles", None)
    try:
        policy = sweep.write_policy({"hermes_home": str(broken)})
        assert policy["source"] == "default-unreadable", policy
        assert policy["enabled"] is True and policy["write_mode"] == "assert", policy
        err = capsys.readouterr().err
        assert "config unreadable" in err, err
        assert "no provider key" not in err
    finally:
        if old is not None:
            sys.modules["lemmalog_toggles"] = old



def test_prune_snapshots_keeps_the_newest_and_leaves_the_rest(sweep, tmp_path):
    """The undo copy is a full store; 112 of them (1.9 GB) accumulated in 11 days.

    Retention: newest `keep` win, everything else that is a *.snap goes; state.json and
    manifests/ are not snapshots and must survive. keep=0 disables pruning.
    """
    d = tmp_path / "sweeps"
    d.mkdir()
    for i in range(15):
        f = d / f"local-{i:02d}.snap"
        f.write_bytes(b"x")
        os.utime(f, (1_000 + i, 1_000 + i))
    (d / "state.json").write_text("{}")
    (d / "manifests").mkdir()
    removed = sweep.prune_snapshots(d, keep=10)
    assert len(removed) == 5
    assert sorted(f.name for f in d.glob("*.snap")) == [
        f"local-{i:02d}.snap" for i in range(5, 15)
    ]
    assert (d / "state.json").read_text() == "{}"
    assert (d / "manifests").is_dir()
    assert sweep.prune_snapshots(d, keep=0) == [], "0 is the explicit off switch"


def test_prune_pre_batch_keeps_the_newest_store_copies(sweep, tmp_path):
    """The mid-session writer copies the store per batch as <store>.pre-batch-<epoch>.

    Same leak as the sweep snapshots (9 copies / 176 MB on dev), so the same retention:
    newest 10, unrelated files untouched, 0 disables.
    """
    store = tmp_path / "memory.snap"
    store.write_text("x")
    for i in range(15):
        f = tmp_path / f"memory.snap.pre-batch-{1_000 + i}"
        f.write_bytes(b"x")
        os.utime(f, (1_000 + i, 1_000 + i))
    (tmp_path / "unrelated.txt").write_text("keep")
    removed = sweep.prune_pre_batch(store, keep=10)
    assert len(removed) == 5
    assert len(list(tmp_path.glob("memory.snap.pre-batch-*"))) == 10
    assert (tmp_path / "unrelated.txt").read_text() == "keep"
    assert sweep.prune_pre_batch(store, keep=0) == []


# ------------------------- br-gx5.134.10 (X1): provenance, config schema, object grammar
def test_x1_instruction_requires_quote_config_schema_and_object_grammar(sweep, monkeypatch):
    """X1: quote @ msg_index, one config key=value fact per key, structured objects whole."""
    for name in ("LEMMALOG_QUOTE_RULE", "LEMMALOG_CONFIG_RULE", "LEMMALOG_OBJECT_RULE"):
        monkeypatch.delenv(name, raising=False)
    text = sweep.instruction_for("BASE {rels} {date} {turns}", ["port"], "2026-12-25")
    assert ":: <verbatim quote> @ <msg_index>" in text
    assert "config --key--> key=value" in text
    assert "never a key-name-only twin" in text
    for shape in ("*/6 * * * *", "34-51d", "journal_mode=WAL", "192.168.121.199/24"):
        assert shape in text, shape

    monkeypatch.setenv("LEMMALOG_QUOTE_RULE", "off")
    assert ":: <verbatim quote> @ <msg_index>" not in sweep.instruction_for(
        "BASE {rels} {date} {turns}", ["port"], "2026-12-25")
    monkeypatch.setenv("LEMMALOG_CONFIG_RULE", "off")
    assert "config --key--> key=value" not in sweep.instruction_for(
        "BASE {rels} {date} {turns}", ["port"], "2026-12-25")
    monkeypatch.setenv("LEMMALOG_OBJECT_RULE", "off")
    assert "OBJECT GRAMMAR" not in sweep.instruction_for(
        "BASE {rels} {date} {turns}", ["port"], "2026-12-25")


def test_x1_parse_facts_parses_quote_and_msg_index_and_flags_no_quote(sweep):
    parsed = sweep.parse_facts(
        "svc --port[0.9]--> 8080 :: the proxy listens on 8080 @ 1\n"
        "svc --status--> listening\n"
        "host --note--> user@host.example :: mail to user@host @ 3")
    assert parsed[0]["object"] == "8080"
    assert parsed[0]["quote"] == "the proxy listens on 8080"
    assert parsed[0]["msg_index"] == 1 and not parsed[0].get("no_quote")
    assert parsed[1]["quote"] == "" and parsed[1]["msg_index"] is None
    assert parsed[1]["no_quote"] is True, "a line without provenance is kept and flagged"
    # the suffix parser must not split at an @ inside the quote
    assert parsed[2]["quote"] == "mail to user@host" and parsed[2]["msg_index"] == 3
    assert parsed[2]["object"] == "user@host.example"


def test_x1_sweep_stores_extractor_quote_and_msg_index_and_counts_gaps(sweep, env, tmp_path):
    # A plain home is not enough after the write-policy tests: `lemmalog_toggles` is cached
    # in sys.modules by them, so give this run an explicit home whose config resolves to the
    # default (assert) write mode.
    home = home_with_toggles(tmp_path, "")
    env = {**env, "hermes_home": str(home)}
    make_db(env["db"], [base_session()])
    line = "svc --port[0.9]--> 8080 :: the proxy listens on 8080 @ 1"
    res = sweep.run_sweep("s1", extractor=FakeExtractor(line), env=env)
    assert res["facts_written"] == 1, (res.get("status"), res.get("reason"), res.get("drops"), res.get("facts"))
    fact = res["facts"][0]
    assert fact["quote"] == "the proxy listens on 8080"
    assert fact["msg_index"] == 1
    assert fact["quote_source"] == "extractor"
    assert not fact.get("no_quote")
    assert res["quoted_facts"] == 1 and res["no_quote"] == 0
    manifest = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    row = manifest["facts"][0]
    assert row["quote"] == "the proxy listens on 8080" and row["msg_index"] == 1
    assert manifest["quoted_facts"] == 1 and manifest["no_quote"] == 0

    env["db"].unlink()
    make_db(env["db"], [base_session("s2", facts_obj="9090", ts=(1700.0, 1800.0))])
    res2 = sweep.run_sweep("s2", extractor=FakeExtractor("svc --port[0.9]--> 9090"), env=env)
    assert res2["facts_written"] == 1, (res2.get("status"), res2.get("reason"), res2.get("drops"), res2.get("facts"))
    assert res2["facts"][0]["no_quote"] is True
    assert res2["no_quote"] == 1 and res2["quoted_facts"] == 0
    assert res2["facts"][0]["msg_index"] is None


def test_x1_config_schema_one_key_value_fact_and_no_key_only_twin(sweep):
    parsed = sweep.parse_facts(
        "config --key--> model.default=deepseek-v4.1-flash\n"
        "config --key--> model.default")
    kept, drops = sweep._filter_facts(parsed, set(), set(), set())
    assert [(f["subject"], f["relation"], f["object"]) for f in kept] == [
        ("config", "key", "model.default=deepseek-v4.1-flash")]
    assert [d["reason"] for d in drops] == ["meta_key"]
    bare, bare_drops = sweep._filter_facts(
        sweep.parse_facts("config --key--> model.default"), set(), set(), set())
    assert bare == [] and bare_drops[0]["reason"] == "meta_key_bare"
    # the value-shaped grammar is protected from the shape gate
    assert sweep.relation_shape_problem("current_value", "model.default=deepseek-v4.1-flash") == ""
    assert sweep.relation_shape_problem("status", "compact=1") == ""


def test_x1_object_grammar_preserves_cron_range_keyvalue_cidr(sweep):
    assert sweep.object_grammar("*/6 * * * *") == "cron"
    assert sweep.object_grammar("34-51d") == "range"
    assert sweep.object_grammar("journal_mode=WAL") == "key_value"
    assert sweep.object_grammar("192.168.121.199/24") == "cidr"
    assert sweep.object_grammar("6") == ""
    assert sweep.parse_loss_reason("schedule", "6") == "parse_loss"
    assert sweep.parse_loss_reason("schedule", "*/6 * * * *") == ""

    parsed = sweep.parse_facts(
        "jobs --schedule--> 0 9 * * *\n"
        "job --schedule--> 6\n"
        "metric --interval--> 34-51d\n"
        "config --key--> journal_mode=WAL\n"
        "host --cidr--> 192.168.121.199/24")
    kept, drops = sweep._filter_facts(parsed, set(), set(), set())
    triples = {(f["subject"], f["relation"], f["object"]) for f in kept}
    assert ("jobs", "schedule", "0 9 * * *") in triples
    assert ("metric", "interval", "34-51d") in triples
    assert ("config", "key", "journal_mode=WAL") in triples
    assert ("host", "cidr", "192.168.121.199/24") in triples
    assert ("job", "schedule", "6") not in triples
    assert [(d["reason"], d.get("object")) for d in drops] == [("parse_loss", "6")]

    # a cron the punctuation sanitiser would have collapsed to `6` must be refused WHOLE
    cron = sweep.parse_facts("cron --schedule--> */6 * * * *")
    kept2, drops2 = sweep._filter_facts(cron, set(), set(), set())
    assert kept2 == []
    assert drops2[0]["object"] == "*/6 * * * *"
    assert drops2[0]["reason"] == "invalid_entity:punctuation_in_spaced_name"


def test_x1_truncated_retry_does_not_beat_a_quote_compliant_reply(sweep, env, tmp_path):
    """A larger retry that ignores the provenance suffix must not outrank a quoted reply."""
    env = {**env, "hermes_home": str(home_with_toggles(tmp_path, ""))}
    make_db(env["db"], [base_session()])
    quoted = ("svc --port--> 8080 :: the proxy listens on 8080 @ 1\n"
              "svc --status--> listening :: the proxy is listening @ 1")
    unquoted = ("svc --port--> 8080\nsvc --status--> listening\nsvc --note--> second attempt")
    ex = ScriptedExtractor([
        (quoted, {"prompt_tokens": 1000, "completion_tokens": 2400}, "length"),
        (unquoted, {"prompt_tokens": 1000, "completion_tokens": 40}, "stop"),
    ])
    res = sweep.run_sweep("s1", extractor=ex, env=env)
    assert res["truncated_retry"] is True
    assert res["quoted_facts"] == 2 and res["no_quote"] == 0, res
    assert res["facts_written"] == 2, res.get("drops")


# ------------------- br-gx5.134.31: gate sees pre-rewrite text for re-homed/sanitised notes
def test_br_gx513431_rehomed_prose_passes_the_presence_gate(sweep, gates_on):
    raw = "filter is answering again: filter-only chain restored, plain resolvers removed"
    parsed = sweep.parse_facts(f"filter --status--> {raw}")
    kept, drops = sweep._filter_facts(parsed, set(), set(), set(), prose_rehomed={})
    assert len(kept) == 1 and kept[0]["relation"] == "note_cut", (kept, drops)
    assert kept[0]["_gate_object"] == raw
    msgs = [{"role": "assistant", "content": raw}]
    gated, rejects, rows = sweep.apply_gates(kept, msgs)
    assert gated and not rejects, (gated, rejects, rows)
    assert gated[0]["object"] == kept[0]["object"]
    assert "_gate_object" not in gated[0], "private pre-rewrite field must not leak"
    assert rows == []


def test_br_gx513431_sanitised_object_gates_on_the_original_text(sweep, gates_on):
    raw = "publickey,password on vps1"
    parsed = sweep.parse_facts(f"svc --note--> {raw}")
    kept, drops = sweep._filter_facts(parsed, set(), set(), set())
    assert len(kept) == 1 and kept[0]["object"] != raw, (kept, drops)
    assert kept[0]["_gate_object"] == raw
    msgs = [{"role": "assistant", "content": f"ssh key: {raw}"}]
    gated, rejects, _ = sweep.apply_gates(kept, msgs)
    assert gated and not rejects and "_gate_object" not in gated[0]


def test_br_gx513431_rewritten_text_absent_from_transcript_still_refused(sweep, gates_on):
    parsed = sweep.parse_facts("svc --note--> publickey,password on vps1")
    kept, _ = sweep._filter_facts(parsed, set(), set(), set())
    gated, rejects, rows = sweep.apply_gates(kept, [{"role": "user", "content": "unrelated"}])
    assert gated == [] and rejects == {"gate:object_not_in_transcript": 1}
    assert rows and "_gate_object" not in rows[0]


# ------------------- br-gx5.134.24: source-format value delimiters
def test_br_gx513424_delimiters_are_recorded_per_source_format(sweep):
    sf = sweep._source_formats()
    assert set(sf.SOURCE_DELIMITERS) == {"bead_dump", "git_log", "table", "systemctl"}
    assert sf.SOURCE_DELIMITERS["bead_dump"]["delimiter"] == "\n"
    assert sf.SOURCE_DELIMITERS["git_log"]["delimiter"] == "\n\n"
    assert sf.SOURCE_DELIMITERS["table"]["delimiter"] == "|"
    assert sf.SOURCE_DELIMITERS["systemctl"]["delimiter"] == "\n"
    assert "end of line" in sf.SOURCE_DELIMITERS["bead_dump"]["ends_at"]
    assert "column separator" in sf.SOURCE_DELIMITERS["table"]["ends_at"]


def test_br_gx513424_value_boundary_rule_is_appended_and_switchable(sweep, monkeypatch):
    monkeypatch.delenv("LEMMALOG_VALUE_BOUNDARY_RULE", raising=False)
    text = sweep.instruction_for("BASE {rels} {date} {turns}", ["port"], "2026-12-25")
    assert "VALUE BOUNDARIES" in text
    for token in ("bead dump", "git log", "table row", "systemctl", "column separator"):
        assert token in text, token
    monkeypatch.setenv("LEMMALOG_VALUE_BOUNDARY_RULE", "off")
    off = sweep.instruction_for("BASE {rels} {date} {turns}", ["port"], "2026-12-25")
    assert "VALUE BOUNDARIES" not in off


def test_br_gx513424_boundary_problem_catches_each_format_without_eating_short_keys(sweep):
    sf = sweep._source_formats()
    lines = [
        "  chk-j3si.70                  open        P1 def=           asg=-              "
        "Rotate AMO API key+secret (leaked into session transcript; scrubbed from DB/exports; values sti",
        '0c9dc949 Revert "soul: feng shui section in nine beats, no lost thoughts"',
        "| alpha beta gamma delta | other cell |",
        "svc.service loaded active running Very long description of the service value",
        "max_hints: 5",
    ]
    fields = sf.source_format_fields([{"content": "\n".join(lines)}])
    assert sf.boundary_problem("Rotate AMO API key+secret", fields) == \
        "value_boundary_truncated:bead_dump"
    assert sf.boundary_problem("Revert soul feng shui section in nine beats", fields) == \
        "value_boundary_truncated:git_log"
    assert sf.boundary_problem("alpha beta gamma", fields) == "value_boundary_truncated:table"
    assert sf.boundary_problem("Very long description", fields) == \
        "value_boundary_truncated:systemctl"
    assert sf.boundary_problem("max_hints: 5", fields) == ""
    assert sf.boundary_problem("alpha | beta gamma", fields) == "value_boundary_crosses:table"


def test_br_gx513424_filter_refuses_a_pre_delimiter_cut_and_keeps_inbounds_rows(sweep):
    sf = sweep._source_formats()
    transcript = [{"content": "\n".join([
        "  chk-j3si.70                  open        P1 def=           asg=-              "
        "Rotate AMO API key+secret (leaked into session transcript; scrubbed from DB/exports; values sti",
        "  chk-zsdmq                    open        P3 def=           asg=-              "
        "storefront DNS record missing",
    ])}]
    fields = sf.source_format_fields(transcript)
    parsed = sweep.parse_facts(
        "chk-j3si.70 --title--> Rotate AMO API key+secret\n"
        "chk-zsdmq --title--> storefront DNS record missing")
    kept, drops = sweep._filter_facts(parsed, set(), set(), set(), source_fields=fields)
    assert [f["object"] for f in kept] == ["storefront DNS record missing"]
    assert [d["reason"] for d in drops] == ["value_boundary_truncated:bead_dump"]


def test_br_gx513424_coverage_and_manifest_report_the_formats_seen(sweep, env, tmp_path):
    sf = sweep._source_formats()
    cov = sf.coverage([{"content": "\n".join([
        "| a | b |",
        "| c | d |",
        "Active: active (running) since now",
        "0c9dc949 Revert something in the transcript",
    ])}])
    assert cov["table"] == 2 and cov["systemctl"] == 1 and cov["git_log"] == 1
    result = {"source_format_coverage": cov}
    assert result["source_format_coverage"]["bead_dump"] == 0


# --------------------------------------------------- br-gx5.168: proposals apply path
def _proposals_file(env):
    return env["store"].parent / "curation" / "proposals.jsonl"


def test_br_gx5168_proposals_apply_validates_and_observes(sweep, env, tmp_path):
    make_db(env["db"], [base_session()])
    home = home_with_toggles(tmp_path, "  lemmalog_factgen_write_mode: propose\n")
    first = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"),
                            env={**env, "hermes_home": str(home)})
    assert first["reason"] == "propose_mode" and first["proposed"] == 1
    assert current(env["store"]) == set()
    out = sweep.apply_proposals({**env, "hermes_home": str(home)})
    assert out["status"] == "ok" and out["applied"] == 1 and out["proposed"] == 1, out
    assert current(env["store"]) == {("svc", "port", "8080")}
    assert _proposals_file(env).read_text().strip() == ""
    again = sweep.apply_proposals({**env, "hermes_home": str(home)})
    assert again["applied"] == 0 and again["read"] == 0, again


def test_br_gx5168_proposals_apply_rejects_gate_failures(sweep, env, tmp_path):
    home = home_with_toggles(tmp_path, "  lemmalog_factgen_write_mode: propose\n")
    path = _proposals_file(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        {"ts": 1500, "subject": "lemmalog-memory", "relation": "history_hint_commit",
         "object": "8020c72", "confidence": 0.4},
        {"ts": int(time.time()) + 3600, "subject": "svc", "relation": "port",
         "object": "8080", "confidence": 0.4},
        {"ts": 1500, "subject": "Alex", "relation": "port", "object": "8080",
         "confidence": 0.4},
    ]
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\nnot-json\n")
    out = sweep.apply_proposals({**env, "hermes_home": str(home)})
    assert out["status"] == "ok" and out["applied"] == 0 and out["rejected"] == 4, out
    reasons = {r["reason"] for r in out["rows"]}
    assert "attribution_commit_elsewhere" in reasons
    assert "future_timestamp" in reasons and "subject_not_allowed" in reasons
    assert "unparseable_line" in reasons
    assert current(env["store"]) == set()
    assert path.read_text().strip() == ""
    rejected = (path.parent / "proposals.rejected.jsonl").read_text().splitlines()
    assert len(rejected) == 4


def test_br_gx5168_proposals_apply_dry_run_writes_nothing(sweep, env, tmp_path):
    home = home_with_toggles(tmp_path, "  lemmalog_factgen_write_mode: propose\n")
    path = _proposals_file(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"ts": 1500, "subject": "svc", "relation": "port",
                                "object": "8080", "confidence": 0.4}) + "\n")
    out = sweep.apply_proposals({**env, "hermes_home": str(home)}, dry_run=True)
    assert out["would_apply"] == 1 and out["applied"] == 0, out
    assert path.read_text().strip()
    assert current(env["store"]) == set()


# --------------------------------------------------- br-gx5.169: write_mode on records
def test_br_gx5169_propose_record_is_pending_and_reswept_after_switch(sweep, env, tmp_path):
    make_db(env["db"], [base_session()])
    home = home_with_toggles(tmp_path, "  lemmalog_factgen_write_mode: propose\n")
    first = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"),
                            env={**env, "hermes_home": str(home)})
    assert first["status"] == "ok" and first["reason"] == "propose_mode"
    state = json.loads((env["dir"] / "state.json").read_text())
    rec = state["sessions"]["s1"]
    assert rec["write_mode"] == "propose" and rec["proposed"] == 1, rec
    assert rec["pending_approval"] is True and rec["paid"] is False and rec["facts"] == 0, rec
    # Same mode and identical transcript: answer already made for propose, no duplicate.
    again = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"),
                            env={**env, "hermes_home": str(home)})
    assert again["status"] == "skipped" and again["reason"] == "already_swept", again
    assert len(_proposals_file(env).read_text().splitlines()) == 1
    # Switch the home to assert: the proposed record is not an answer for this mode.
    (home / "config.yaml").write_text(
        "memory:\n  provider: lemmalog-memory\n  lemmalog_factgen_write_mode: assert\n",
        encoding="utf-8")
    third = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"),
                            env={**env, "hermes_home": str(home)})
    assert third["status"] == "ok" and third["facts_written"] == 1, third
    assert current(env["store"]) == {("svc", "port", "8080")}
    rec = json.loads((env["dir"] / "state.json").read_text())["sessions"]["s1"]
    assert rec["write_mode"] == "assert" and rec["pending_approval"] is False, rec
    assert rec["paid"] is True and rec["facts"] == 1, rec


def test_br_gx5169_already_swept_knows_the_records_write_mode(sweep):
    stamp = "hash-abc"
    rec = {"hash": stamp, "status": "ok", "write_mode": "propose", "proposed": 1,
           "pending_approval": True, "paid": False}
    state = {"sessions": {"s1": rec}}
    assert sweep._already_swept(state, "s1", stamp, write_mode="propose") is True
    assert sweep._already_swept(state, "s1", stamp, write_mode="assert") is False
    legacy = {"sessions": {"s1": {"hash": stamp, "status": "ok"}}}
    assert sweep._already_swept(legacy, "s1", stamp, write_mode="assert") is True


# --------------------------------------------------- br-gx5.180: audit gates
def test_br_gx5180_attribution_and_staleness_gates_drop_the_audit_wrong_rows(sweep):
    """The 8 wrong rows from the 2026-12-21 100-fact audit (seed 20261221)."""
    wrong = [
        ("tmp-guard", "override", "tmp-guard ok why", "placeholder_object"),
        ("lemmalog-memory", "history_hint_commit", "8020c72",
         "attribution_commit_elsewhere"),
        ("swarm-runner", "step_9", "commit and push", "attribution_step_out_of_range"),
        ("curator", "stale_after", "14d unused", "stale_slot_shape"),
        ("skills", "over_50kb", "18", "stale_observation"),
        ("ms", "tracked", "315", "stale_observation"),
        ("hermes prompt-size", "skills_index", "18058 B", "stale_observation"),
        ("Exceen/tempar", "forks", "raing3/TempAR", "stale_external_state"),
    ]
    if not (Path.home() / "Projects" / "lemmalog" / ".git").exists():
        pytest.skip("needs the local lemmalog repo for commit attribution")
    if not (Path.home() / ".hermes" / "skills" / "autonomous-ai-agents"
            / "swarm-runner" / "SKILL.md").exists():
        pytest.skip("needs the swarm-runner skill doc")
    declared = {"status", "version", "current_value", "value_of", "port", "path", "sha",
                "budget", "timeout", "note"}
    for subj, rel, obj, reason in wrong:
        parsed = [{"line": f"{subj} --{rel}--> {obj}", "subject": subj,
                   "relation": rel, "object": obj, "confidence": 0.4}]
        kept, drops = sweep._filter_facts(parsed, declared, set(), set())
        assert kept == [], (subj, rel, obj, kept)
        assert [d["reason"] for d in drops] == [reason], (subj, rel, obj, drops)
    # Durable lookalikes must survive the same gates.
    good = [("curator", "stale_after", "90 days"), ("swarm-runner", "step_8", "Report"),
            ("lemmalog", "history_hint_commit", "8020c72"), ("svc", "port", "8080"),
            ("skills", "note", "why this matters")]
    for subj, rel, obj in good:
        parsed = [{"line": f"{subj} --{rel}--> {obj}", "subject": subj,
                   "relation": rel, "object": obj, "confidence": 0.4}]
        kept, drops = sweep._filter_facts(parsed, declared, set(), set())
        assert len(kept) == 1, (subj, rel, obj, drops)


def test_br_gx5180_stale_observation_is_dropped_in_a_sweep(sweep, env, tmp_path):
    make_db(env["db"], [base_session()])
    home = home_with_toggles(tmp_path, "  lemmalog_factgen_write_mode: assert\n")
    res = sweep.run_sweep("s1", extractor=FakeExtractor(
        "skills --over_50kb--> 18\nsvc --port--> 8080"),
        env={**env, "hermes_home": str(home)})
    assert res["facts_written"] == 1, res
    reasons = [d.get("reason") for d in res["drops"]]
    assert "stale_observation" in reasons, res["drops"]
    assert current(env["store"]) == {("svc", "port", "8080")}


# ------------------------------------------------------------------ br-l48fc
def test_br_l48fc_dry_run_is_a_preview_and_does_not_drain_eligibility(sweep, env, tmp_path):
    """A dry run wrote a paid state record with facts_written=0 and a manifest; the next
    real sweep then answered `already_swept`, so the one eligible session disappeared from
    the queue without a single fact being written. Preview must persist nothing."""
    env = {**env, "hermes_home": str(home_with_toggles(tmp_path, ""))}
    make_db(env["db"], [base_session()])
    ex = FakeExtractor("svc --port--> 8080")
    res = sweep.run_sweep("s1", extractor=ex, env=env, dry_run=True)

    assert res["status"] == "dry_run"
    assert res["facts_written"] == 0, "a preview writes nothing"
    assert res["facts_would_write"] == 1, "but it reports what a real run would write"
    assert [f["result"] for f in res["facts"]] == ["dry_run"]
    assert not (env["dir"] / "state.json").exists(), "preview must not write state.json"
    assert not (env["dir"] / "manifests" / "s1.json").exists(), "preview is not an answer"
    assert sweep.pending_counts(env)["eligible"] == 1, "preview must consume nothing"
    assert current(env["store"]) == set()

    ex2 = FakeExtractor("svc --port--> 8080")
    res2 = sweep.run_sweep("s1", extractor=ex2, env=env)
    assert res2["status"] == "ok" and res2["facts_written"] == 1, res2
    assert len(ex2.calls) == 1, "the real sweep must still run and pay once"
    assert ("svc", "port", "8080") in current(env["store"])


def test_br_l48fc_legacy_dry_run_record_is_not_an_answer(sweep, env):
    """State files poisoned before the fix carry status=dry_run + paid=True: heal instead of
    treating the session as answered forever."""
    state = {"sessions": {"s1": {"hash": "", "status": "dry_run", "paid": True, "facts": 0}}}
    assert sweep._already_swept(state, "s1", "any-hash") is False

    sweep._write_state({"dir": env["dir"]}, {"status": "dry_run",
                                             "facts": [{"subject": "svc"}]}, "s1")
    assert not (env["dir"] / "state.json").exists(), "the writer ignores preview results"


def test_br_l48fc_skipped_empty_transcript_keeps_the_last_real_sweep(sweep, env, tmp_path):
    """A refused hook (empty transcript / disallowed source / already swept) is not the last
    sweep and must not overwrite last_sweep while real sweeps have stopped."""
    env = {**env, "hermes_home": str(home_with_toggles(tmp_path, ""))}
    make_db(env["db"], [
        base_session(),
        {"id": "empty", "source": "cli", "started_at": 1700.0,
         "messages": [("user", "x", 1700.0)]},
    ])
    res = sweep.run_sweep("s1", extractor=FakeExtractor("svc --port--> 8080"), env=env)
    assert res["status"] == "ok"
    st = json.loads((env["dir"] / "state.json").read_text())
    assert st["last_sweep"]["session"] == "s1" and st["last_sweep"]["status"] == "ok"

    # The hook fires on an empty transcript: skipped, but last_sweep stays the real run.
    empty_dir = env["dir"]
    con = sqlite3.connect(env["db"])
    con.execute("delete from messages where session_id='empty'")
    con.commit()
    con.close()
    res2 = sweep.run_sweep("empty", extractor=FakeExtractor(""), env=env)
    assert res2["status"] == "skipped" and res2["reason"] == "empty_transcript", res2
    st2 = json.loads((empty_dir / "state.json").read_text())
    assert st2["last_sweep"]["session"] == "s1" and st2["last_sweep"]["status"] == "ok", st2["last_sweep"]


# --------------------------------------------------------------- br-gx5.134.18 store contract
def test_br_gx513418_write_gate_attaches_mechanical_axes(sweep, gates_on):
    """Every kept fact carries support/binding/durability computed from the transcript."""
    msgs = _msgs("gateway listens on port 8099", "gateway version 1.2.3")
    fact = {"line": "gateway --port--> 8099", "subject": "gateway",
            "relation": "port", "object": "8099", "confidence": 0.4}
    kept, rejects, rows = sweep.apply_gates([fact], msgs)
    assert rejects == {} and rows == []
    assert kept[0]["support"] == "stated"
    assert kept[0]["binding"] == "ok"
    assert kept[0]["durability"] == "durable"

    # The subject is not named in the evidence that carries the object -> generic (recorded).
    kept2, rejects2, _ = sweep.apply_gates([fact], _msgs("the port is 8099"))
    assert rejects2 == {}
    assert kept2[0]["support"] == "stated" and kept2[0]["binding"] == "generic"

    # An absent object fails closed even when the gate's normalizer is exercised directly.
    bad = dict(fact, object="9999", line="gateway --port--> 9999")
    _, rejects3, rows3 = sweep.apply_gates([bad], msgs)
    assert rejects3 == {"gate:object_not_in_transcript": 1}
    assert rows3[0]["reason"] == "gate:object_not_in_transcript"

    # A passing observation is refused by the durability axis even if it reaches gate_fact.
    pid = {"line": "gateway --pid--> 12345", "subject": "gateway",
           "relation": "pid", "object": "12345", "confidence": 0.4}
    assert sweep.gate_fact(pid, _msgs("gateway pid 12345")) == "gate:durability:transient"


def test_br_gx513418_manifest_and_ledger_carry_axes(sweep, env, tmp_path, gates_on):
    make_db(env["db"], [base_session()])
    home = home_with_toggles(tmp_path, "")
    ex = FakeExtractor("proxy --port[0.9]--> 8080")
    runenv = {**env, "hermes_home": str(home)}
    res = sweep.run_sweep("s1", extractor=ex, env=runenv)
    assert res["status"] == "ok" and res["facts_written"] == 1, res
    assert res["axes"]["support"]["stated"] == 1
    assert res["axes"]["durability"]["durable"] == 1
    manifest = json.loads((env["dir"] / "manifests" / "s1.json").read_text())
    row = manifest["facts"][0]
    assert row["support"] == "stated" and row["binding"] == "ok"
    assert row["durability"] == "durable"
    assert manifest["axes"]["support"]["stated"] == 1
    ledger = env["store"].parent / "verdicts.jsonl"
    assert manifest["axes_ledger"] == str(ledger)
    assert manifest["axes_ledger_rows"] == 1
    rows = [json.loads(line) for line in ledger.read_text().splitlines() if line.strip()]
    assert len(rows) == 1
    verdict = rows[0]
    assert verdict["session"] == "s1" and verdict["channel"] == "end_session"
    assert verdict["subject"] == "proxy" and verdict["relation"] == "port"
    assert verdict["object"] == "8080" and verdict["ts"] == 1500
    assert verdict["support"] == "stated" and verdict["binding"] == "ok"
    assert verdict["durability"] == "durable" and verdict["event"] == "verdict"


def test_br_gx513418_review_veto_is_fail_closed(sweep):
    verdicts = sweep.parse_review_verdicts(
        "KEEP a --x--> 1\nDROP b --x--> 2 :: not stated\n"
        "CODE_ONLY c --x--> 3 :: code default\n")
    text = "a --x--> 1\nb --x--> 2\nc --x--> 3\nd --x--> 4"
    kept, info = sweep.apply_review_veto(text, verdicts)
    assert kept == "a --x--> 1", "only an explicit KEEP survives"
    assert info["kept"] == 1 and info["dropped"] == 2
    assert info["code_only"] == 1 and info["no_verdict"] == 1
    assert [d["reason"] for d in info["drops"]] == ["not stated", "no_verdict"]

    # The body-line alias path maps a raw line carrying `:: quote @ idx` to the reviewer key.
    verdicts2 = {"svc --port--> 8080": (True, "")}
    raw = "svc --port--> 8080 :: the port is 8080 @ 2"
    kept2, info2 = sweep.apply_review_veto(raw, verdicts2,
                                           aliases={raw: "svc --port--> 8080"})
    assert kept2 == raw and info2["kept"] == 1 and info2["no_verdict"] == 0


def test_br_gx513418_proposal_rows_carry_the_axes(sweep, env):
    groups = {1700000000: [{"subject": "svc", "relation": "note", "object": "steady",
                            "confidence": 0.4, "support": "stated", "binding": "ok",
                            "durability": "durable"}]}
    assert sweep.propose_groups(env, groups) == 1
    path = env["store"].parent / "curation" / "proposals.jsonl"
    row = json.loads(path.read_text().splitlines()[0])
    assert row["support"] == "stated" and row["binding"] == "ok"
    assert row["durability"] == "durable"


def test_br_gx513418_retraction_plan_and_apply(sweep, env):
    store = env["store"]
    p = run_cli(store, "observe", "--ts", "1700000000", "--facts",
                payload="svc --pid--> 12345\nsvc --version--> 1.2.3\n")
    assert p.returncode == 0, p.stderr
    plan = sweep.retraction_plan(env)
    assert plan["open_edges"] == 2
    assert plan["candidate_count"] == 1, plan
    cand = plan["candidates"][0]
    assert (cand["subject"], cand["relation"], cand["object"]) == ("svc", "pid", "12345")
    assert cand["reason"] == "transient_relation"

    dry = sweep.apply_retraction(env, plan=plan, dry_run=True)
    assert dry["retracted"] == 0 and dry["dry_run"] is True
    assert ("svc", "pid", "12345") in current(store)

    applied = sweep.apply_retraction(env, plan=plan, dry_run=False)
    assert applied["retracted"] == 1, applied
    assert applied["snapshot"] and Path(applied["snapshot"]).exists()
    assert ("svc", "pid", "12345") not in current(store)
    assert ("svc", "version", "1.2.3") in current(store)


def test_br_gx513418_retraction_joins_the_ledger_verdict(sweep, env):
    store = env["store"]
    p = run_cli(store, "observe", "--ts", "1700000100", "--facts",
                payload="svc --note--> stale claim\n")
    assert p.returncode == 0, p.stderr
    sweep.record_axes(env, "s1", "mid_session", [{
        "subject": "svc", "relation": "note", "object": "stale claim", "ts": 1700000100,
        "support": "absent", "binding": "generic", "durability": "durable"}])
    plan = sweep.retraction_plan(env)
    assert plan["axes_ledger_rows"] == 1
    assert plan["candidate_count"] == 1
    assert plan["candidates"][0]["reason"] == "axes:support:absent"


def test_br_gx513418_two_tree_check_reports_drift(sweep, tmp_path):
    a, b = tmp_path / "repo", tmp_path / "deployed"
    a.mkdir(); b.mkdir()
    (a / "lemmalog-factgen-engine.py").write_text("one\n")
    (b / "lemmalog-factgen-engine.py").write_text("one\n")
    ok = sweep.tree_drift(a, b)
    assert ok["match"] is True and ok["files"][0]["match"] is True
    (b / "lemmalog-factgen-engine.py").write_text("two\n")
    drifted = sweep.tree_drift(a, b)
    assert drifted["match"] is False and drifted["files"][0]["match"] is False
    missing = sweep.tree_drift(a, tmp_path / "absent")
    assert missing["match"] is False and missing["files"][0]["deployed_sha"] == ""
