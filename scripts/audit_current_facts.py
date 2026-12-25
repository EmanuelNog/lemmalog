#!/usr/bin/env python3
"""Reproducible 100-fact current-store audit sample (seed 20261221).

The 2026-12-21 audit sampled 100 uniform random current facts from memory.snap
(file-wide `current/3`, seed 20261221). This script repeats the same deterministic
sample on the current store and reports:

  * gate hits for the br-gx5.180 attribution/staleness gates (full store + sample);
  * whether the eight wrong facts named in the original audit still read as current.

It is read-only: the store is never written. Ground-truth T/F/S/U verdicts still need
the manual/transcript review the original audit describes; the gates are mechanical
and name the rows a re-extraction would now refuse.

Usage:
  python3 scripts/audit_current_facts.py --store ~/data/lemmalog/memory.snap \
      --seed 20261221 --n 100 --out docs/current-fact-audit-20261221.json
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import os
import random
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_engine():
    spec = importlib.util.spec_from_file_location(
        "lemmalog_audit_engine", HERE / "lemmalog-factgen-engine.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def current_facts(cli: Path, store: Path) -> list[tuple[str, str, str]]:
    env = {**os.environ, "LEMMALOG_MCP_PATH": str(store)}
    proc = subprocess.run([str(cli), "dump", "--pred", "current"], env=env,
                          capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise SystemExit(f"dump failed: {proc.stderr.strip()[:300]}")
    rows: list[tuple[str, str, str]] = []
    for line in proc.stdout.splitlines():
        if not line.startswith("current(") or not line.endswith(")"):
            continue
        body = line[len("current("):-1]
        parts = body.split(", ", 2)
        if len(parts) == 3:
            rows.append((parts[0], parts[1], parts[2]))
    return rows


KNOWN_WRONG = [
    ("tmp-guard", "override", "tmp-guard ok why"),
    ("lemmalog-memory", "history_hint_commit", "8020c72"),
    ("swarm-runner", "step_9", "commit and push"),
    ("curator", "stale_after", "14d unused"),
    ("skills", "over_50kb", "18"),
    ("ms", "tracked", "315"),
    ("hermes prompt-size", "skills_index", "18058 B"),
    ("Exceen/tempar", "forks", "raing3/TempAR"),
]


def gate_reason(engine, declared, allow, deny, row) -> str:
    subj, rel, obj = row
    parsed = [{"line": f"{subj} --{rel}--> {obj}", "subject": subj, "relation": rel,
               "object": obj, "confidence": 0.4}]
    try:
        kept, drops = engine._filter_facts(parsed, declared, allow, deny)
    except Exception as exc:  # noqa: BLE001 — a probe failure is reported, not hidden
        return f"gate_error:{type(exc).__name__}"
    if kept:
        return ""
    return str(drops[0].get("reason") if drops else "filtered")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="current-store fact audit sample")
    ap.add_argument("--store", default=os.environ.get("LEMMALOG_MCP_PATH")
                    or str(Path.home() / "data/lemmalog/memory.snap"))
    ap.add_argument("--cli", default=str(Path.home() / "Projects/lemmalog"
                                         / "target/release/lemmalog-cli"))
    ap.add_argument("--seed", type=int, default=20261221)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--out", default="")
    ap.add_argument("--md", default="")
    args = ap.parse_args(argv)
    store = Path(args.store).expanduser()
    cli = Path(args.cli).expanduser()
    engine = load_engine()
    env = engine.paths()
    env["store"], env["cli"] = store, cli
    declared = engine.declared_relations(store, env) if store.exists() else set()
    allow = engine.load_word_list(env["allow"])
    deny = engine.load_word_list(env["deny"])
    rows = current_facts(cli, store)
    rng = random.Random(args.seed)
    sample = rng.sample(rows, min(args.n, len(rows)))
    sample_rows, sample_counts = [], collections.Counter()
    for row in sample:
        reason = gate_reason(engine, declared, allow, deny, row)
        if reason:
            sample_counts[reason] += 1
        sample_rows.append({"subject": row[0], "relation": row[1], "object": row[2],
                            "gate": reason or "kept"})
    full_counts = collections.Counter()
    for row in rows:
        reason = gate_reason(engine, declared, allow, deny, row)
        if reason:
            full_counts[reason] += 1
    current_set = set(rows)
    known = [{"fact": f"{s} --{r}--> {o}", "current": (s, r, o) in current_set,
              "gate": gate_reason(engine, declared, allow, deny, (s, r, o))}
             for s, r, o in KNOWN_WRONG]
    report = {
        "audit": "lemmalog current-store fact audit (re-run)",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "store": str(store), "seed": args.seed, "requested": args.n,
        "total_current_facts": len(rows), "sample_size": len(sample),
        "sample_gate_hits": dict(sorted(sample_counts.items())),
        "full_store_gate_hits": dict(sorted(full_counts.items())),
        "known_wrong_20261221": known,
        "known_wrong_still_current": sum(1 for k in known if k["current"]),
        "sample": sample_rows,
    }
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
    md = [
        "# Lemmalog current-store fact audit — re-run (seed %d)" % args.seed,
        "",
        f"- store: `{store}`",
        f"- current facts: **{len(rows)}**; sample: **{len(sample)}** (uniform, seed {args.seed})",
        f"- sample rows refused by the br-gx5.180 gates: **{sum(sample_counts.values())}**"
        + (f" `{dict(sample_counts)}`" if sample_counts else ""),
        f"- full-store rows refused by the gates: **{sum(full_counts.values())}**"
        + (f" `{dict(full_counts)}`" if full_counts else ""),
        f"- original 8 wrong facts still current: **{report['known_wrong_still_current']}**",
        "",
        "| original wrong fact | still current | gate reason |",
        "|---|---|---|",
    ]
    for k in known:
        md.append(f"| `{k['fact']}` | {'YES' if k['current'] else 'no'} | {k['gate'] or '—'} |")
    if args.md:
        Path(args.md).write_text("\n".join(md) + "\n")
    print(json.dumps({k: report[k] for k in (
        "store", "seed", "total_current_facts", "sample_size", "sample_gate_hits",
        "full_store_gate_hits", "known_wrong_still_current")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
