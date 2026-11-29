import importlib.util, pathlib
spec = importlib.util.spec_from_file_location("sweep", pathlib.Path(__file__).with_name("lemmalog-end-session-factgen.py"))
sw = importlib.util.module_from_spec(spec); spec.loader.exec_module(sw)

def fact(s, r, o):
    return {"subject": s, "relation": r, "object": o, "line": f"{s} --{r}--> {o}"}

kept, dups = sw.dedupe_kept([fact("a", "r", "x"), fact("a", "r", "x")])
assert len(kept) == 1 and len(dups) == 1, (kept, dups)
# identity matches the store: case is significant, so A/a and x/X are different entities
kept, dups = sw.dedupe_kept([fact("A", "r", "x"), fact("a", "r", "X")])
assert len(kept) == 2 and not dups, (kept, dups)
# whitespace-only difference collapses
kept, dups = sw.dedupe_kept([fact("a", "r", "x y"), fact("a", "r", "x  y")])
assert len(kept) == 1 and len(dups) == 1, (kept, dups)
kept, dups = sw.dedupe_kept([fact("a", "r1", "x"), fact("a", "r2", "x")])
assert len(kept) == 2, kept
print("dedupe ok")
