"""br-gx5.134.32 / chk-bsn7f: dedupe identity tests, collected by pytest.

The old file was `scripts/lemmalog-sweep-dedupe.test.py` — pytest only collects
`test_*.py`, so its assertions never ran. Identity mirrors the store: whitespace
collapses, case and punctuation stay significant.
"""
import importlib.util
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent / "lemmalog-factgen-engine.py"


def _sweep():
    spec = importlib.util.spec_from_file_location("sweep_dedupe", ENGINE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fact(s, r, o):
    return {"subject": s, "relation": r, "object": o, "line": f"{s} --{r}--> {o}"}


def test_identical_triple_collapses():
    sw = _sweep()
    kept, dups = sw.dedupe_kept([_fact("a", "r", "x"), _fact("a", "r", "x")])
    assert len(kept) == 1 and len(dups) == 1, (kept, dups)


def test_case_is_significant():
    sw = _sweep()
    kept, dups = sw.dedupe_kept([_fact("A", "r", "x"), _fact("a", "r", "X")])
    assert len(kept) == 2 and not dups, (kept, dups)


def test_whitespace_only_difference_collapses():
    sw = _sweep()
    kept, dups = sw.dedupe_kept([_fact("a", "r", "x y"), _fact("a", "r", "x  y")])
    assert len(kept) == 1 and len(dups) == 1, (kept, dups)


def test_different_relation_is_not_a_duplicate():
    sw = _sweep()
    kept, dups = sw.dedupe_kept([_fact("a", "r1", "x"), _fact("a", "r2", "x")])
    assert len(kept) == 2 and not dups, kept
