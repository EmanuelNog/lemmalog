"""One normalization for object presence, shared by the gold gate and the judge.

The same value is written many ways in a session: `~/x` and `/home/agentuser/x`,
`$HOME/x` or `<HOME>/x`, a path with a `:line` suffix and the same path without
one, a reference whose punctuation the extractor replaced with spaces, and a
repo-relative path inside a composed absolute one. Comparing literal strings
calls those "absent", which manufactured false unsupported labels in both the
gold gate and the judge (br-gx5.134.19).

`line_has_object` is the single predicate: gold_kit.check_rows and
judge_v2.object_in_line / mechanical_support both call it. Matching stays on
token boundaries: a short object never matches a longer token, and a value that
only appears inside a *different* path component is not a match.
"""
from __future__ import annotations

import os
import re

#: The host's home, read from the environment rather than baked in: this module is shared by the
#: gold gate and the judge and must run on any machine (portability-lint: no literal host home in
#: scripts/). USER and HERMES_HOME stay derived from HOME so the spellings cannot drift apart.
HOME = os.environ.get("HOME") or os.path.expanduser("~")
USER = os.path.basename(HOME)

#: Values we actually know on this host. An unresolved placeholder (`<tree>`) is
#: not a value: it stays literal and matches only another identical placeholder.
KNOWN_VARS = {"HOME": HOME, "USER": USER, "HERMES_HOME": HOME + "/.hermes"}

#: The spellings that compose a path from the profile home. Only these can be
#: completed from a repo-relative mention: the extractor wrote them relative.
HOME_ROOTS = ("~/", "$HOME/", "${HOME}/", "<HOME>/", "$HERMES_HOME/", "${HERMES_HOME}/",
              "<HERMES_HOME>/")

_FILE_EXT = re.compile(r"\.[A-Za-z][A-Za-z0-9]{0,5}$")
_CODE_EXT = re.compile(
    r"\.(?:py|pyi|sh|bash|ts|tsx|js|jsx|json|jsonl|md|txt|ya?ml|toml|cfg|ini|conf|"
    r"html|css|sql|db|log|lock|rs|go|c|h|cc|cpp|java|rb|php|svg|png)$", re.I)
_LOCATOR = re.compile(r":(\d+)(?::\d+)?$")
_TILDE = re.compile(r"(?<![\w/])~(?=/|$)")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_PATH_CHARS = r"[\w.@%+=~$<>-]+"
#: A line that pins files to line numbers ("x.py:12: ...") is a location listing:
#: a bare mention there does not anchor a claim about a specific line.
_LOCATOR_LISTING = re.compile(r"\w\.\w{1,8}:\d+(?::\d+)?")

#: Object grammars the extractor must copy WHOLE (judge-v2 J6.6 / br-gx5.134.6).
#: The same six patterns live in lemmalog-eval/recompact/measure/gates.py; the sweep
#: consumes them from here (one module, loaded by path) so a cron is never trimmed to
#: a single number by the punctuation sanitiser.
CRON_RE = re.compile(r"^(?:[0-9*/,\-]+\s+){4}[0-9*/,\-]+$")
RANGE_RE = re.compile(r"^\d+(?:\.\d+)?-\d+(?:\.\d+)?\s?[a-zA-Z%]*$")
CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")
KV_RE = re.compile(r"^[A-Za-z_][\w.-]*\s*=\s*\S+$")
PATH_RE = re.compile(r"^(?:~|\.{1,2})?/[\w.@+-]+(?:/[\w.@+-]+)*$")
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$")


def object_grammar(obj: str) -> str:
    """Which structured grammar the object belongs to, or '' (J6.6)."""
    t = (obj or "").strip()
    if CRON_RE.match(t):
        return "cron"
    if KV_RE.match(t):
        return "key_value"
    if CIDR_RE.match(t):
        return "cidr"
    if RANGE_RE.match(t):
        return "range"
    if PATH_RE.match(t):
        return "path"
    if IP_RE.match(t):
        return "ip"
    return ""


def parse_loss_reason(relation: str, obj: str) -> str:
    """A cron cut to a bare integer is a parse loss, not an extractor lie (J6.6)."""
    rel = (relation or "").strip()
    o = (obj or "").strip()
    if rel in ("schedule", "cron", "interval") and re.fullmatch(r"\d{1,2}", o):
        return "parse_loss"
    return ""


#: Bare-quantity policy shared by the extraction sweep and the judge-side gates
#: (br-gx5.134.28). Before this module owned it, the sweep kept bare integers
#: (except transcript table cells) and dropped decimal/unit quantities, while
#: judge-side `degenerate_reason` did the opposite: it dropped bare integers under
#: non-numeric relations and kept decimals. One predicate now decides for both.
NUMERIC_RELATIONS = frozenset({
    "port", "budget", "timeout", "size_bytes", "limit", "threshold",
    "schedule", "interval", "max_min",
})
#: The numeric noun may live in the relation or the subject: config defaults name
#: it in the subject (`memory.lemmalog_precompress_timeout`) or relation
#: (`default_confidence`, `run_stale_s`). A decimal with no such noun is still a
#: measurement (`current_value 0.017`).
_NUMERIC_SLOT_RE = re.compile(
    r"(timeout|threshold|confidence|budget|ttl|max_age|stale|default)", re.I
)
_BARE_INTEGER_RE = re.compile(r"^\s*[-+]?\d+\s*$")
_QUANTITY_RES = (
    re.compile(r"^\s*[-+]?\d+[.,]\d+\s*(%|ms|us|kb|mb|gb|tb)?\s*$", re.I),
    re.compile(r"^\s*[-+]?\d+\s*(%|ms|us|kb|mb|gb|tb)\s*$", re.I),
    _BARE_INTEGER_RE,
)


def is_bare_integer(text: str) -> bool:
    """A number with no unit and no noun (`8080`, `131072`)."""
    return bool(_BARE_INTEGER_RE.match((text or "").strip()))


def is_bare_quantity(text: str) -> bool:
    """True for a measurement with no noun: `0.00`, `-1.5`, `100%`, `3 ms`, `1,234`."""
    t = (text or "").strip()
    return any(p.match(t) for p in _QUANTITY_RES)


def is_numeric_slot(relation: str, subject: str = "") -> bool:
    """True when the relation or subject names a numeric slot/config default."""
    rel = (relation or "").strip().lower()
    subj = (subject or "").strip().lower()
    return (rel in NUMERIC_RELATIONS
            or bool(_NUMERIC_SLOT_RE.search(rel) or _NUMERIC_SLOT_RE.search(subj)))


def bare_quantity_reason(relation: str, obj: str, subject: str = "") -> str:
    """Single quantity policy for both the sweep and the judge gates.

    - a numeric slot keeps integers, decimals and unit quantities (config defaults
      like `180.0`, `0.4`, `3600.0` are stated values, not bare measurements);
    - a bare integer elsewhere is kept as a value (`current_value 8080`); whether it
      was only a table cell is a provenance question, handled by the sweep's
      transcript table_cell gate;
    - a decimal/unit quantity with no numeric noun is a measurement: `bare_quantity`.
    """
    t = (obj or "").strip()
    if not t or not is_bare_quantity(t):
        return ""
    if is_numeric_slot(relation, subject) or is_bare_integer(t):
        return ""
    return "bare_quantity"


def expand(text: str) -> str:
    """Expand known variables and `~`; unknown placeholders stay put."""
    out = text or ""
    for name, value in KNOWN_VARS.items():
        out = re.sub(r"\$\{" + name + r"\}|\$" + name + r"\b|<\s*" + name + r"\s*>",
                     value, out, flags=re.I)
    return _TILDE.sub(HOME, out)


def variants(obj: str) -> list[str]:
    """The literal spellings of one object: raw, expanded, and home-vs-tilde."""
    raw = (obj or "").strip().lower()
    expanded = expand(raw)
    out = [raw, expanded]
    if expanded.startswith(HOME + "/"):
        out.append("~" + expanded[len(HOME):])
    return [x for i, x in enumerate(out) if x and x not in out[:i]]


def tokens(text: str) -> list[str]:
    """Punctuation- and whitespace-collapsed tokens, lowercased."""
    return [t for t in _NON_ALNUM.split((text or "").lower()) if t]


def split_locator(text: str) -> tuple[str, str]:
    """Split a trailing `:line` / `:line:col` from a path; a host:port is not a locator."""
    m = _LOCATOR.search(text or "")
    if not m:
        return text or "", ""
    base = text[:m.start()]
    if "/" in base or _CODE_EXT.search(base):
        return base, m.group(1)
    return text or "", ""


def _literal(want: str, line_low: str) -> bool:
    """The object occurs as a token, not inside a longer token ('6' is not '41641')."""
    if not want:
        return False
    if len(want) <= 4 or want.isdigit():
        return re.search(r"(?<![\w.])" + re.escape(want) + r"(?![\w.])", line_low) is not None
    return re.search(r"(?<![\w-])" + re.escape(want) + r"(?![\w-]|\.[A-Za-z0-9])",
                     line_low) is not None


def _path_boundary(path: str, line_low: str) -> bool:
    if not path:
        return False
    return re.search(r"(?<![\w.@-])" + re.escape(path) + r"(?![\w.@-])", line_low) is not None


def _locator_hit(base: str, loc: str, line_low: str) -> bool:
    """The base path is present and not pinned to a different line number."""
    pat = re.compile(r"(?<![\w.@-])" + re.escape(base) + r"(?![\w.@-])")
    bare = False
    for m in pat.finditer(line_low):
        if re.search(r"(?:---|\+\+\+) [ab]/$", line_low[max(0, m.start() - 8):m.start()]):
            continue                    # a diff header edits the file, it does not state a line
        after = re.match(r":(\d+)", line_low[m.end():m.end() + 12])
        if after is None:
            bare = True
        elif after.group(1) == loc:
            return True
    return bare and not _LOCATOR_LISTING.search(line_low)


def _home_tail(raw_obj: str, base: str, line_low: str) -> bool:
    """A home-composed path matches when its repo-relative tail is in the line."""
    if not raw_obj.lower().startswith(HOME_ROOTS):
        return False
    for root in HOME_ROOTS:
        root = expand(root).lower()
        if base.startswith(root) and len(base) > len(root):
            tail = base[len(root):]
            comps = [c for c in tail.split("/") if c]
            if len(comps) >= 2 and _path_boundary("/".join(comps), line_low):
                return True
    return False


def _path_fragment(base: str, line_low: str) -> bool:
    """A path written inside a larger value (a command, a sentence) still names it."""
    for m in re.finditer(_PATH_CHARS + r"(?:/" + _PATH_CHARS + r"){2,}", base):
        if _path_boundary(m.group(0), line_low):
            return True
    return False


def _collapsed_run(base: str, line_low: str) -> bool:
    """Punctuation/whitespace-stripped references, only for structured objects.

    Prose is deliberately excluded: joining its words across punctuation would
    turn a paraphrase into "presence". A destructured reference keeps at least
    three parts, one of which carries a structural mark, and usually a number.
    """
    obj_toks = tokens(base)
    if len(base.split()) < 3 or len(obj_toks) < 3:
        return False
    marked = any(c in base for c in "_/\\:=") or _FILE_EXT.search(base) is not None
    if not marked or not any(t.isdigit() for t in obj_toks):
        return False
    spans = [(m.group(0), m.start(), m.end()) for m in re.finditer(r"[a-z0-9]+", line_low)]
    n = len(obj_toks)
    for i in range(len(spans) - n + 1):
        if [s[0] for s in spans[i:i + n]] != obj_toks:
            continue
        end = spans[i + n - 1][2]
        if re.match(r"\.[A-Za-z0-9]", line_low[end:end + 2]):
            continue                    # 'usage.json' is not '.usage.json.lock'
        return True
    return False


def _whitespace_hit(obj: str, line_low: str) -> bool:
    """Only whitespace runs differ: the same words in the same order."""
    want = " ".join((obj or "").split()).lower()
    return len(want) > 4 and _literal(want, " ".join(line_low.split()))


def _line_forms(line: str) -> list[str]:
    """A line as matched: JSON-escaped whitespace (`\\n`) is whitespace, not a letter."""
    low = re.sub(r"\\[nrt]", " ", line or "").lower()
    forms = [low]
    expanded = expand(low)
    if expanded != low:
        forms.append(expanded)
    return forms


def _parts(text: str) -> list[str]:
    return tokens(text) or [(text or "").lower()]


def line_has_object(obj: str, line: str) -> bool:
    """Does this line carry this object, under the shared normalization?"""
    if not obj or not line:
        return False
    raw = (obj or "").strip()
    expanded = expand(raw)
    # cheap necessary condition: some part of the object must occur in the line
    low = line.lower()
    if not any(p in low for p in _parts(expanded)):
        return False
    base, loc = split_locator(expanded)
    for form in _line_forms(line):
        for want in variants(raw):
            if _literal(want, form):
                return True
        if _whitespace_hit(expanded, form):
            return True
        if base != expanded and _locator_hit(base, loc, form):
            return True
        # a path pinned to a different line number is a different location
        if loc and not _locator_hit(base, loc, form):
            continue
        if _home_tail(raw, base, form) or _path_fragment(base, form):
            return True
        if _collapsed_run(base, form):
            return True
    return False
