"""Source-format value boundaries (br-gx5.134.24).

The extractor does not know where a value ends unless the source format tells it.  Every
format the sweeps read already delimits its value; this module records the delimiter per
format and refuses a value that is only a strict prefix of a detected field (the model cut
the prose short) or that itself crosses the delimiter (merged fields/lines).

Delimiters recorded here:
  bead_dump  - the bead title/description field ends at end of line (``\\n``)
  git_log    - the commit subject ends at the blank line / next commit header
  table      - a row cell ends at the column separator (``|``)
  systemctl  - a unit/status line or property ends at end of line (``\\n``)

Only prose-shaped values (at least three words / twelve normalised chars) are checked:
short identifiers, config keys and numeric values are not prose cuts and must not be
refused by a boundary heuristic.
"""
from __future__ import annotations

import re

SOURCE_DELIMITERS = {
    "bead_dump": {"delimiter": "\n", "ends_at": "end of line (bead title/description)"},
    "git_log": {"delimiter": "\n\n", "ends_at": "blank line or next commit header"},
    "table": {"delimiter": "|", "ends_at": "column separator"},
    "systemctl": {"delimiter": "\n", "ends_at": "end of line"},
}

#: `br list` dump rows: id, state, Pn, def=, asg=, then the title to EOL.
_BEAD_LIST_RE = re.compile(
    r"^\s{2,}(?P<id>[A-Za-z][\w.-]*)\s+"
    r"(?:open|closed|in_progress|in-progress|deferred|blocked|done|paused)\s+"
    r"(?:P\d\s+)?def=\S*\s+asg=\S*\s+(?P<title>.+)$"
)
#: `br list --defer ...` style rows with a pipe before the title.
_BEAD_PIPE_RE = re.compile(
    r"^\s{2,}(?P<id>[A-Za-z][\w.-]*)\s+"
    r"(?:open|closed|in_progress|in-progress|deferred|blocked|done|paused)\s+"
    r"P\d\s+[^|]+\|\s+(?P<title>.+)$"
)
_BEAD_MARK_RE = re.compile(
    r"^\s*[○●❄✓]\s*(?P<id>[A-Za-z][\w.-]*)\s+\[[^\]]+\]\s+\[[^\]]+\]\s+[-–—]\s*(?P<title>.+)$"
)
_BEAD_TREE_RE = re.compile(
    r"^\s*[├└│─\s]*[○●❄✓]\s*(?P<id>[A-Za-z][\w.-]*)\s+.*?[-–—]\s+(?P<title>.+)$"
)
#: `git log --oneline` / `git log --format='%h %s'` rows.  A table row can start with a
#: hex-like cron id, so a pipe row is never treated as git log here.
_GIT_ONELINE_RE = re.compile(
    r"^\s*(?P<sha>[0-9a-f]{7,40})\s+(?:\d{1,2}:\d{2}(?::\d{2})?\s+)?(?P<subj>\S.*)$"
)
_SYSTEMD_UNIT_RE = re.compile(
    r"^\s*[●○*]?\s*(?P<unit>[\w@.-]+\.(?:service|socket|timer|target|mount|device|slice|scope|path))"
    r"\s+(?:loaded|not-found|masked|error|bad-setting)\s+\S+\s+\S+\s*(?P<desc>.*)$", re.I
)
_SYSTEMD_STATUS_RE = re.compile(r"^\s*[●○*]\s*(?P<unit>[\w@.-]+)\s+-\s+(?P<desc>.+)$")
_SYSTEMD_PROP_RE = re.compile(r"^\s*(?:Active|Loaded|Main PID|Status|Tasks|Memory|CPU|CGroup|"
                              r"FragmentPath|UnitFileState|ExecMainStatus|ExecStart|SubState|"
                              r"ActiveState|UnitFilePreset|TriggeredBy|Docs|Listen|Process):\s*(?P<value>.+)$")
_SYSTEMD_SHOW_RE = re.compile(r"^\s*[A-Z][A-Za-z0-9]+=(?P<value>.*)$")
_LABEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 /_-]{0,30}:\s+(?P<rest>.*)$")
_NORM_RE = re.compile(r"[^a-z0-9]+")


def iter_lines(content: str):
    """Split a transcript row, including tool output stored with literal ``\\n`` escapes."""
    return re.split(r"\\n|\n|\r\n?", content or "")


def detect_source_format(line: str) -> str | None:
    if _BEAD_LIST_RE.match(line) or _BEAD_PIPE_RE.match(line) or \
            _BEAD_MARK_RE.match(line) or _BEAD_TREE_RE.match(line):
        return "bead_dump"
    if "|" in line and line.count("|") >= 2:
        return "table"
    if _GIT_ONELINE_RE.match(line) and "|" not in line:
        return "git_log"
    if _SYSTEMD_UNIT_RE.match(line) or _SYSTEMD_STATUS_RE.match(line) or \
            _SYSTEMD_PROP_RE.match(line) or _SYSTEMD_SHOW_RE.match(line):
        return "systemctl"
    return None


def format_fields(line: str) -> list[tuple[str, str]]:
    """Return [(format, value_field), ...] for one source line. Empty when none detected."""
    out: list[tuple[str, str]] = []
    for rx in (_BEAD_LIST_RE, _BEAD_PIPE_RE):
        m = rx.match(line)
        if m:
            out.append(("bead_dump", m.group("title").strip()))
            break
    for rx in (_BEAD_MARK_RE, _BEAD_TREE_RE):
        m = rx.match(line)
        if m and not out:
            out.append(("bead_dump", m.group("title").strip()))
    if not out and "|" in line and line.count("|") >= 2:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        for cell in cells:
            if cell and not re.fullmatch(r":?-{2,}:?", cell):
                out.append(("table", cell))
    if not out and "|" not in line:
        m = _GIT_ONELINE_RE.match(line)
        if m:
            out.append(("git_log", m.group("subj").strip()))
    if not out:
        m = _SYSTEMD_UNIT_RE.match(line)
        if m:
            out.append(("systemctl", line.strip()))
            if m.group("desc").strip():
                out.append(("systemctl", m.group("desc").strip()))
        m = _SYSTEMD_STATUS_RE.match(line)
        if m:
            out.append(("systemctl", m.group("desc").strip()))
        m = _SYSTEMD_PROP_RE.match(line)
        if m:
            out.append(("systemctl", m.group("value").strip()))
        m = _SYSTEMD_SHOW_RE.match(line)
        if m:
            out.append(("systemctl", m.group("value").strip()))
    return out


def source_format_fields(messages) -> list[tuple[str, str]]:
    """Pre-extract every (format, raw field) from a transcript once."""
    fields: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    in_git = False
    for msg in messages or []:
        content = str((msg or {}).get("content") or "")
        for line in iter_lines(content):
            if re.match(r"^\s*commit [0-9a-f]{7,40}\s*$", line):
                in_git = True
                continue
            if in_git:
                if not line.strip():
                    continue
                if line.startswith("    "):
                    # git log body: the paragraph ends at the blank line / next commit
                    field = line.strip()
                    key = ("git_log", normalise(field))
                    if key[1] and key not in seen:
                        seen.add(key)
                        fields.append(("git_log", field))
                    continue
                in_git = False
            for fmt, field in format_fields(line):
                norm = normalise(field)
                if not norm:
                    continue
                key = (fmt, norm)
                if key not in seen:
                    seen.add(key)
                    fields.append((fmt, field))
    return fields


def normalise(text: str) -> str:
    return _NORM_RE.sub(" ", (text or "").lower()).strip()


def cut_value_at_delimiter(value: str, fmt: str) -> str:
    """The value truncated at the delimiter recorded for `fmt` (for merged values)."""
    text = value or ""
    delimiter = SOURCE_DELIMITERS.get(fmt, {}).get("delimiter", "\n")
    if fmt == "table" or delimiter == "|":
        return text.split("|", 1)[0].strip()
    if delimiter == "\n\n":
        return re.split(r"\\n|\n", text, maxsplit=1)[0].strip()
    return re.split(r"\\n|\n", text, maxsplit=1)[0].strip()


def boundary_problem(obj: str, fields) -> str:
    """Reason string when `obj` is a prose cut or crosses a source-format delimiter.

    `fields` is either a precomputed list from source_format_fields(messages) or the
    messages list itself. Returns '' when the object is in bounds or too short/config-like
    to be a prose-boundary candidate.
    """
    raw = (obj or "").strip()
    words = raw.split()
    norm = normalise(raw)
    if len(norm) < 12 or len(words) < 3:
        return ""
    # A value that still carries the column separator is a merged cell, not a value.
    if "|" in raw and "|" in str(SOURCE_DELIMITERS["table"]["delimiter"]):
        return "value_boundary_crosses:table"
    if "\n" in raw or "\r" in raw or "\\n" in raw:
        return "value_boundary_crosses:line"
    if fields and isinstance(fields[0], dict):
        fields = source_format_fields(fields)
    for item in fields or []:
        if not (isinstance(item, (tuple, list)) and len(item) == 2):
            continue
        fmt, field = item
        f = field if field == normalise(field) else normalise(field)
        if len(f) <= len(norm):
            continue
        if f.startswith(norm) and f[len(norm):len(norm) + 1] == " ":
            return f"value_boundary_truncated:{fmt}"
        # bead titles sometimes carry a leading `USER ACTION:` label the model dropped.
        m = _LABEL_RE.match(str(field))
        if m:
            rest = normalise(m.group("rest"))
            if len(rest) > len(norm) and rest.startswith(norm) \
                    and rest[len(norm):len(norm) + 1] == " ":
                return f"value_boundary_truncated:{fmt}"
    return ""


def coverage(messages) -> dict[str, int]:
    """Per-format count of detected source lines in the transcript (delimiter coverage)."""
    counts = {name: 0 for name in SOURCE_DELIMITERS}
    for msg in messages or []:
        for line in iter_lines(str((msg or {}).get("content") or "")):
            fmt = detect_source_format(line)
            if fmt:
                counts[fmt] += 1
    return counts
