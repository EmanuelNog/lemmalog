#!/usr/bin/env python3
"""br-gx5.134.18 — store-contract operator surface: retraction plan/apply + two-tree check.

Two jobs the store-interface review named for the write contract:

  retract   Read open edges from a snapshot, mark the non-serving ones (mechanical
            transient/staleness predicate, or an out-of-band verdict row recording
            support=absent / durability=transient), and retract them. DRY-RUN BY DEFAULT:
            pass --apply to copy <store>.pre-retract-<epoch> and call `lemmalog-cli retract`.
            The live store is never written by --dry-run.

  two-tree  Compare the script trees by sha256 (repo checkout vs ~/.hermes vs ~/.hermes-dev;
            engine + its test suite). The review found two trees one generation apart; a
            contract claim is only valid for the tree that is actually deployed.

Usage:
  python3 scripts/lemmalog-store-contract.py retract --store ~/data/lemmalog/memory.snap
  python3 scripts/lemmalog-store-contract.py retract --store PATH --apply
  python3 scripts/lemmalog-store-contract.py two-tree
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_NAMES = ("lemmalog-factgen-engine.py", "tests/test_lemmalog_sweep.py")


def load_engine():
    spec = importlib.util.spec_from_file_location(
        "lemmalog_store_contract_engine", HERE / "lemmalog-factgen-engine.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def cmd_retract(args) -> int:
    engine = load_engine()
    env = engine.paths()
    if args.store:
        env["store"] = Path(args.store).expanduser()
    if args.cli:
        env["cli"] = Path(args.cli).expanduser()
    if args.ledger:
        env["axes_ledger"] = Path(args.ledger).expanduser()
    plan = engine.retraction_plan(env)
    out = engine.apply_retraction(env, plan=plan, dry_run=not args.apply)
    report = {**plan, "apply": out} if args.json else out
    if args.json:
        print(json.dumps(report, indent=1, sort_keys=True))
    else:
        print(f"store: {plan['store']}")
        print(f"open edges: {plan['open_edges']}  candidates: {plan['candidate_count']}  "
              f"reasons: {plan['by_reason']}")
        for row in plan["candidates"][:args.limit]:
            print(f"  {row['subject']} --{row['relation']}--> {row['object']}  "
                  f"(vf {row['valid_from']}, {row['reason']})")
        if args.apply:
            print(f"retracted: {out['retracted']}  snapshot: {out['snapshot'] or '-'}")
        else:
            print("dry-run: rerun with --apply to snapshot and retract these facts")
    return 0 if not out.get("error") else 1


def cmd_two_tree(args) -> int:
    engine = load_engine()
    repo = Path(args.repo).expanduser() if args.repo else HERE
    deployed = [Path(p).expanduser() for p in (args.deployed or [
        str(Path.home() / ".hermes" / "scripts"),
        str(Path.home() / ".hermes-dev" / "scripts"),
    ])]
    reports = []
    ok = True
    for root in deployed:
        status = engine.tree_drift(repo, root, names=tuple(args.names or DEFAULT_NAMES))
        reports.append(status)
        ok = ok and status["match"]
    print(json.dumps({"repo": str(repo), "trees": reports, "all_match": ok},
                     indent=1, sort_keys=True))
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="lemmalog store-contract operator surface")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("retract", help="plan/apply retraction of non-serving open edges")
    r.add_argument("--store", default="")
    r.add_argument("--cli", default="")
    r.add_argument("--ledger", default="", help="override the verdict ledger path")
    r.add_argument("--apply", action="store_true", help="snapshot and retract (default dry-run)")
    r.add_argument("--limit", type=int, default=20)
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_retract)

    t = sub.add_parser("two-tree", help="diff the script trees by sha256")
    t.add_argument("--repo", default="")
    t.add_argument("--deployed", action="append", default=[])
    t.add_argument("--names", action="append", default=[])
    t.set_defaults(func=cmd_two_tree)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
