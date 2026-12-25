# Store contract at write time — axes + fail-closed reviewer veto

**Bead:** br-gx5.134.18 (parent br-gx5.134 Judge v2) · **Date:** 2026-12-25
**Code:** `~/Projects/lemmalog/scripts/lemmalog-factgen-engine.py`,
`~/Projects/lemmalog-memory/{lemmalog_factgen_lib.py,factgen/mid_session.py}`,
`~/Projects/lemmalog/scripts/lemmalog-store-contract.py`

---

## 0. What the store-interface review found (2026-11-28), restated against today's code

The review (`lemmalog-eval/docs/judge-precision-first-reviews.md`, round 2) said T8 is a
schema change, not a policy switch:

| finding then | state before this change |
|---|---|
| axes (`support`/`binding`/`durability`) do not exist at write time | kept facts carried `subject/relation/object/confidence/quote/source` only; the Rust store's 6-field edge row has no axis column |
| reviewer is fail-open (`verdicts.get(line, (True, ""))`) | mid-session `_review_candidates` kept an unverdicted line (`if verdict is not None and not verdict[0]`); unparsed/refused/timeout replies returned the original text unchanged |
| reviewer covers only post-summary (0 manifests vs 494 hook facts) | the old post-summary path was deleted (commit `1d6ed99`; the reviewer now lives in the **mid-session hook**). The hook still called `_filter_facts` only and **never called `gate_fact`/`apply_gates`** |
| insertion point is the sweep `gate_fact`, not `agent/lemmalog_post_summary.py` | `gate_fact` is the single insert point; the hook now calls the same `apply_gates` |
| no retraction/join key (4049 open edges, 1878 non-serving on the review-era snapshot) | no ledger or join key existed; a store edge could not be tied back to a verdict |
| two sweep trees one generation apart | `~/Projects/lemmalog`, `~/.hermes/scripts`, `~/.hermes-dev/scripts` had different engine/test hashes; the hook tests resolved `DEFAULT_SWEEP` to the deployed copy |

---

## 1. Schema: the three axes at write time

`engine.fact_axes(fact, messages)` computes them mechanically from the fact and the
transcript the extractor read — never from a model's self-report:

| axis | values | mechanical rule |
|---|---|---|
| `support` | `stated` \| `absent` | `object_in_transcript(_gate_object or object, messages)` under the shared `object_norm` normalizer (same predicate the judge/gold gate uses). `absent` is refused by `gate_fact` (`gate:object_not_in_transcript`). |
| `binding` | `ok` \| `generic` | the fact's subject token occurs in evidence that also carries the object: the extractor's `quote` (when it carries both) or any transcript message that contains both. `generic` is **recorded, not gated yet** — prose co-occurrence has the judge's known same-message cross-subject limit; ownership verifiers (br-gx5.134.22) are the gate that will make it hard. |
| `durability` | `durable` \| `transient` | `relation in TRANSIENT_RELATIONS` **or** `staleness_reason(fact)` fires (counts/sizes/external list state) **or** `is_volatile_counter(object)` (count-shaped measurement). `transient` is refused by `gate_fact` (`gate:durability:transient`). |

Both channels attach them in `apply_gates()` before anything reaches the writer. With
`LEMMALOG_GATES=off` the gate rejections are disabled (the A/B escape hatch) but the axes
are still computed and recorded, so an ungated write is still auditable and can be
retracted.

### Where the schema lives

1. **In-band on every kept fact row:** top-level `support`, `binding`, `durability` fields
   travel on the fact dict, therefore into
   * the end-session manifest `facts[]` rows, plus manifest-level `axes` histogram,
     `axes_ledger` path and `axes_ledger_rows` count;
   * the mid-session hook's `kept_facts` diagnostic rows and log row (`axes`,
     `axes_ledger`, `axes_ledger_rows`, `gate_rejects`);
   * `curation/proposals.jsonl` rows (a staged fact carries the axes; `apply_proposals`
     rejects a row whose present `support != stated` or `durability != durable` with
     `contract:<axis>:<value>`; legacy rows without axes remain readable until drained).
2. **Out-of-band ledger beside the store** (because the Rust edge schema is 6 positional
   fields and this bead does not migrate Rust): `engine.axes_ledger_path(env)` =
   `LEMMALOG_AXES_LEDGER` override, else `<store_dir>/verdicts.jsonl` (same directory as
   `memory.snap`). One JSONL row per admitted fact, O_APPEND:

   ```json
   {"at": 1798200000, "binding": "ok", "channel": "mid_session", "durability": "durable",
    "event": "verdict", "key": "9f1c2d3e4a5b6c7d", "object": "9.9.9", "relation": "version",
    "result": "admitted", "session": "review-session", "subject": "review-svc",
    "support": "stated", "ts": 1700000100, "v": 1}
   ```

   **Join key to the store's open edge:** `(subject, relation, object, ts == valid_from)`.
   `key` is a sha256 prefix of that tuple; `session`/`channel` say who admitted it.
   The ledger is written **before** the store write in both channels; a ledger write
   failure fails the run closed (`axes_ledger_failed`) rather than leaving an unverdictable
   fact in the store.

Ledger reading helpers: `record_axes(...)`, `read_axes_ledger(env)`. The ledger is not
rotated automatically; it is append-only audit data (the same lifecycle as manifests).

---

## 2. Two channels, one gate

| channel | entry point | write seam | gate now applied |
|---|---|---|---|
| end-session factgen (session-close hook) | `run_sweep()` | `_filter_facts` → `apply_gates` → timestamp groups → `observe_batch` | already did |
| mid-session factgen / backfill | `lemmalog_factgen_lib._finish_facts()` (called by `factgen/mid_session.py` and `extract_messages`) | `_filter_facts` → **`apply_gates`** → attribute → `_observe_groups` | **new** |

`gate_fact()` itself is fail-closed on the axes (`support != stated` or
`durability != durable` → refuse) and carries a third explicit value check
(`gate:axes:unknown`). The hook and the end-session sweep now execute the same function,
so a fact cannot be refused at session close and accepted by the turn writer (the review's
"0 manifests vs 494 hook facts" split).

`lemmalog_factgen_lib.DEFAULT_SWEEP` now resolves the sibling source checkout first
(`../lemmalog/scripts/lemmalog-factgen-engine.py`), then `$HERMES_HOME/scripts/`, with
`LEMMALOG_SWEEP_PY` override, mirroring `tests/sweep_locator.py`. Tests exercise the code
being edited; deployment still has to pass the two-tree check (§4).

---

## 3. Fail-closed reviewer veto (both channels)

Old default: `verdicts.get(line, (True, ""))` — a missing verdict from a partial/unparsed
review kept the line. New rule: **only an explicit `KEEP` keeps a line**.

`engine.apply_review_veto(text, verdicts, aliases=None)` is the single decision:

* `KEEP <line>` → kept;
* `DROP <line> :: reason` → dropped with that reason;
* `CODE_ONLY <line> :: reason` → routed out of the write, counted in `code_only`
  (store policy for code-only facts is still the pending owner decision, D7);
* **no verdict for a line → dropped (`no_verdict`)**;
* `aliases` maps the raw extractor line (with `:: quote @ idx`) to the body line the
  reviewer saw, so the two spellings match without loosening the default.

Mid-session `_review_candidates()` fails closed at every stage once the reviewer is active
(`t.reviewer` true or a token was requested):

| stage outcome | before | now |
|---|---|---|
| reviewer off (no token requested) | pass-through | pass-through (no veto channel to fail) |
| no token / token mint failed, reviewer on | pass-through | `no_token`, **all candidates dropped** |
| missing review instruction | pass-through | `no_instruction`, all dropped |
| no room to send candidates | pass-through | `no_room`, all dropped |
| fork error / refused / wait timeout / non-ok outcome | pass-through | all dropped |
| unparseable/empty verdict reply / parser raised | pass-through | all dropped |
| reply parsed, individual line missing | kept | dropped (`no_verdict`) |
| lines omitted from the prompt (`_fit_lines`) | kept | dropped (`no_verdict`) |

Log row additions: `reviewer_fail_closed`, `reviewer_no_verdict`; `reviewer_kept` and
`reviewer_dropped` count only explicit verdict outcomes (code_only is separate). The old
end-session post-summary review channel is deleted; its fail-open application
(`run_post_summary`, `verdicts.get(line, (True, ""))`) is gone from the tree (commit
`1d6ed99`), and the shared veto helper now lives in the engine for any future/replayed
reply channel.

**Operational consequence:** turning the reviewer on means a provider/reviewer outage
drops the turn's candidate facts for that cadence rather than writing them unreviewed.
That is the contract; if the owner wants outage tolerance it must be an explicit switch,
not a silent default.

---

## 4. Retraction pass + two-tree check

### 4.1 Retraction pass

Open edges written before this change carry no axes. The planner
(`engine.retraction_plan(env)`) reads open edges (`valid_to == i64::MAX`) and marks an edge
non-serving when:

* `engine.contract_retraction_reason(subject, relation, object)` fires — a mechanical
  transient/staleness predicate (`transient_relation`, `stale_external_state`,
  `stale_observation`, `stale_slot_shape`, `volatile_counter`), **or**
* the ledger has a verdict for `(subject, relation, object, ts == valid_from)` with
  `support != stated` or `durability != durable` (`axes:support:absent`,
  `axes:durability:transient`).

`binding=generic` is copied into the candidate row as a note but is **not** a retraction
reason by itself.

Operator surface (`scripts/lemmalog-store-contract.py`):

```bash
# read-only plan; prints open edges, candidates, reasons and sample rows
python3 scripts/lemmalog-store-contract.py retract --store ~/data/lemmalog/memory.snap
# snapshot + retract (writes <store>.pre-retract-<epoch> first; retract cannot reopen a closed predecessor)
python3 scripts/lemmalog-store-contract.py retract --store ~/data/lemmalog/memory.snap --apply
```

`apply_retraction()` defaults to `dry_run=True`; `--apply` is the only mutating path and it
never touches the live store on the default invocation.

**Measured 2026-12-25 read-only on the live snapshot**
(`/home/agentuser/.hermes/lemmalog/memory.snap`, 30,289,784 bytes): **28,021 open edges**,
**572 candidates** — `stale_observation` 499, `transient_relation` 36,
`stale_external_state` 25, `stale_slot_shape` 12; ledger rows 0 (the ledger does not exist
until the updated engine is deployed and writes its first fact). The review's 4049 / 1878
figures were from the 2026-11-28 snapshot; re-run the plan before quoting any number.

### 4.2 Two-tree check

`engine.tree_drift(repo_scripts, deployed_scripts, names=...)` compares files by sha256;
`scripts/lemmalog-store-contract.py two-tree` compares the repo checkout against
`~/.hermes/scripts` and `~/.hermes-dev/scripts` for the engine and its test suite, exiting
non-zero on drift.

Measured while implementing (2026-12-25): repo engine was `270,907 B`; `~/.hermes/scripts`
still held the pre-change `253,109 B` copy; `~/.hermes-dev/scripts` held a one-generation-
older `203,521 B` copy; test-suite hashes differed across all three (`201,122` /
`179,886` / `154,400`). Deployment must sync the engine (and tests) to `~/.hermes/scripts`
before the live hook can produce axes/ledger rows; until then the live hook runs the old
fail-open/ungated code. The acceptance test loads the repo copy via the sibling-first
resolution above.

---

## 5. Tests

Engine (`~/Projects/lemmalog`, 198 passed):
`PYTHONPATH=/home/agentuser/.cache/pytest-site python3 -m pytest scripts/tests/test_lemmalog_sweep.py -q`
New br-gx5.134.18 cases: `test_br_gx513418_write_gate_attaches_mechanical_axes`,
`..._manifest_and_ledger_carry_axes`, `..._review_veto_is_fail_closed`,
`..._proposal_rows_carry_the_axes`, `..._retraction_plan_and_apply`,
`..._retraction_joins_the_ledger_verdict`, `..._two_tree_check_reports_drift`.

Plugin / hook path (`~/Projects/lemmalog-memory`, full suite 131 passed + 1 pre-existing
failure `test_provider_not_selected_writes_nothing` — `ruamel` missing when the toggles
module is not cached; unrelated to this change, present before; `scripts/check.sh` ruff
clean):
new/updated cases in `tests/test_mid_session.py`:
`test_the_hook_path_writes_axes_and_the_verdict_ledger` (end-to-end from `post_llm_call`
through reviewer + finish_facts + observe + ledger read-back),
`test_hook_path_gate_refuses_an_absent_object`,
`test_an_unparsed_review_drops_every_line_fail_closed`,
`test_a_refused_reviewer_drops_every_line_fail_closed`,
`test_a_missing_line_verdict_drops_only_that_line_fail_closed`; reviewer tests use
gate-passing facts (`status active`, not a liveness probe token).

---

## 6. Limits / open follow-ups

1. **Axis quality is mechanical.** `support` is substring-normalized presence; `binding` is
   co-occurrence in one message; `durability` is the existing transient/staleness/volatile
   predicates. The judge's three-axis kappa work is separate; this contract makes the
   write-time values present and auditable, not omniscient. `binding=generic` is recorded
   only until the ownership verifiers land.
2. **Store schema unchanged.** The Rust snapshot still has no axis columns; the axes are
   in-band on manifests/proposals/hook diagnostics and out-of-band in `verdicts.jsonl`.
   A future store migration can absorb the ledger rows by join key without re-extracting.
3. **Retraction predicate is conservative.** Only mechanical transient/staleness +
   recorded verdicts are retracted; no semantic/misbinding rollback is attempted here.
   `--apply` snapshots first, but a snapshot file is a whole-store copy (keep the prune
   policy in mind).
4. **Deployment drift.** The live `~/.hermes/scripts` engine and `~/.hermes-dev` tree must
   be synced by the normal deploy/sync path; run `two-tree` before and after. This bead
   did not touch the live deployment, commit, push, or the bead state.
5. **Legacy proposals without axes** are still accepted by `apply_proposals` (present-and-
   bad axes are refused). If the owner wants strict "no axes → no apply", add a migration
   sweep after all pending proposals are drained.
