import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("sweep", pathlib.Path(__file__).with_name("lemmalog-sweep.py"))
sw = importlib.util.module_from_spec(spec); spec.loader.exec_module(sw)

def fact(s, r, o):
    return {"subject": s, "relation": r, "object": o, "line": f"{s} --{r}--> {o}"}

kept, drops = sw._filter_facts([fact("a", "r", "x"), fact("a", "r", "x")], set(), set(), set())
assert len(kept) == 1, kept
assert [d["reason"] for d in drops] == ["duplicate"], drops

# subject case folds (store canonicalises it), object case does not (paths and IDs are case-sensitive)
kept, drops = sw._filter_facts([fact("A", "r", "x"), fact("a", "r", "X")], set(), set(), set())
assert len(kept) == 2, kept
kept, drops = sw._filter_facts([fact("A", "r", "x"), fact("a", "r", "x")], set(), set(), set())
assert len(kept) == 1 and drops[0]["reason"] == "duplicate", (kept, drops)
print("dedupe ok")
