"""Trust hints: tell the owner once when their own instruction file was read as outside content.

An agent that follows a project's `AGENTS.md` (or `CLAUDE.md`, a job's instruction file) reads it with `read_file` or
in the shell. Unless the owner trusts the folder (`grant folder <dir>`), Sentrook reads that file as outside content,
and when it reads like instructions the session counts as exposed from then on. Nothing tells the owner that a trusted
folder would change that.

So when a scan's reasons include `exposure.instructions` and one of the inputs it sent is a read of an instruction file
(`NAMES`) that no folder grant vouched for, the plugin notes the file's folder (`note`), once per session. `status`
lists the noted folders the owner could trust (`status_lines`), and `why <hold id>` adds the line for the hold's own
session (`session_line`). The hint is text only: nothing sets a grant from it, and a folder the grant command would
refuse (home, `/`, the host's own folders) is never suggested. The rules are shared with the OpenClaw plugin in
`integrations/fixtures/folders/trust-hints.json`.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import folders

#: The instruction files agents follow by convention (any letter case).
NAMES = frozenset(
    n.lower()
    for n in (
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "SOUL.md",
        "TOOLS.md",
        "IDENTITY.md",
        "HEARTBEAT.md",
        "SYSTEM.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
    )
)
#: How long a noted folder is shown, and how many are shown at most.
DAYS = 14
MAX_LINES = 3
#: How many folders are kept, and how many sessions each remembers (for `why <hold id>` and the run count).
KEEP = 10
SESSIONS = 50
LINE = (
    "instruction file read as outside content: {file} ({runs}, last {date}); "
    "if {folder} is yours, trust it: {grant} folder {folder}"
)
FILE = "trust-hints.json"
#: A reason code the scanner gives when new content reads like instructions to the agent.
REASON = "exposure.instructions"

_SPLIT = re.compile(r"[\s;&|()<>]+")
_GLOB = re.compile(r"[*?\[\]{}]")


def _is_name(path: str) -> bool:
    return posixpath.basename(path).lower() in NAMES


def _place(word: str, home: str, base: str | None) -> str | None:
    """`word` as an absolute path (normalised), or None: a wildcard, a quoted `~` or `$`, or a relative path without a
    `cd` before it."""
    quoted = len(word) >= 2 and word[0] == word[-1] and word[0] in "'\""
    if quoted:
        if word[0] == '"' and "$" in word:
            return None
        word = word[1:-1]
    if not word or "'" in word or '"' in word or _GLOB.search(word):
        return None
    if not quoted and home:
        if word.startswith("~/"):
            word = home.rstrip("/") + word[1:]
        elif word.startswith("$HOME/"):
            word = home.rstrip("/") + word[len("$HOME") :]
    if word.startswith(("~", "$")):
        return None
    if not word.startswith("/"):
        if base is None:
            return None
        word = f"{base.rstrip('/')}/{word}"
    return posixpath.normpath(word)


def instruction_read(kind: str, arg: Any, home: str) -> str | None:
    """The instruction file (absolute, normalised) a call read, or None. `kind` is `read` (the host's file-read tool,
    `arg` its path) or `shell` (`arg` the command, which need not be a plain read)."""
    if not isinstance(arg, str) or not arg.strip():
        return None
    if kind == "read":
        p = _place(arg.strip(), home, None)
        return p if p and _is_name(p) else None
    if kind != "shell":
        return None
    plain = folders.shell_read_path(arg, home)
    if plain is not None:
        return plain if _is_name(plain) else None
    words = [w for w in _SPLIT.split(arg.strip()) if w]
    base = _place(words[1], home, None) if len(words) >= 2 and words[0] == "cd" else None
    for w in words[2 if base else 0 :]:
        p = _place(w, home, base)
        if p and _is_name(p):
            return p
    return None


# ---- the record -------------------------------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _when(v: Any) -> datetime | None:
    try:
        return datetime.strptime(str(v), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def load(state_dir: Path) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads((state_dir / FILE).read_text())
    except (OSError, ValueError):
        return {}
    got = data.get("folders") if isinstance(data, dict) else None
    return {k: v for k, v in got.items() if isinstance(v, dict)} if isinstance(got, dict) else {}


def _save(state_dir: Path, entries: dict[str, dict[str, Any]]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=state_dir, prefix=".trust-hints-")
    with os.fdopen(fd, "w") as f:
        json.dump({"v": 1, "folders": entries}, f)
    os.replace(tmp, state_dir / FILE)


def note(state_dir: Path, path: str, session: str, now: datetime) -> None:
    """Note that `path` (an instruction file) was read as outside content in `session`: one run per session."""
    folder = posixpath.dirname(path)
    entries = load(state_dir)
    e = entries.get(folder) or {"runs": 0}
    seen = [x for x in e.get("sessions") or [] if isinstance(x, str)]
    if session not in seen:
        e["runs"] = int(e.get("runs") or 0) + 1
        seen.append(session)
    e.update(file=path, last=_iso(now), sessions=seen[-SESSIONS:])
    entries[folder] = e
    keep = sorted(entries.items(), key=lambda kv: str(kv[1].get("last")), reverse=True)[:KEEP]
    _save(state_dir, dict(keep))


def noted_reads(items: list[dict[str, Any]], resp: Any, sent: Any = None) -> list[str]:
    """The instruction files among the buffered inputs (`_instruction_read`) when the scan found instructions in what
    it was sent. With `sent` (the request's `new_inputs`), only the inputs the request carried: one left out of it (an
    older one outside the history window) was not judged."""
    reasons = resp.get("reasons") if isinstance(resp, dict) else None
    codes = {r.get("code") for r in reasons or [] if isinstance(r, dict)}
    if REASON not in codes:
        return []
    seqs = (
        {i.get("input_seq") for i in sent if isinstance(i, dict)}
        if isinstance(sent, list)
        else None
    )
    return [
        i["_instruction_read"]
        for i in items
        if isinstance(i.get("_instruction_read"), str)
        and (seqs is None or i.get("input_seq") in seqs)
    ]


# ---- what the owner sees ----------------------------------------------------------------------------------------


def _show(path: str, home: str) -> str:
    h = home.rstrip("/")
    return "~" + path[len(h) :] if h and (path == h or path.startswith(h + "/")) else path


def line(entry: dict[str, Any], home: str, grant: str) -> str:
    """One hint as the owner reads it (`LINE`)."""
    file = str(entry.get("file") or "")
    runs = int(entry.get("runs") or 1)
    when = _when(entry.get("last"))
    return LINE.format(
        file=_show(file, home),
        runs=f"{runs} run" + ("" if runs == 1 else "s"),
        date=when.strftime("%Y-%m-%d") if when else "?",
        folder=_show(posixpath.dirname(file), home),
        grant=grant,
    )


def _open(folder: str, live: list[str], home: str, state_dir: Path) -> bool:
    """`folder` is one the owner could trust and no live folder grant covers yet."""
    try:
        real = folders.resolve(folder, home=home, state_dir=state_dir)
    except folders.FolderError:
        return False
    except OSError:
        return False
    return not any(folders._under(real, os.path.realpath(p.rstrip("/") or "/")) for p in live)


def status_lines(
    state_dir: Path, live: list[str], home: str, grant: str, now: datetime
) -> list[str]:
    """The hints `status` shows: noted folders seen in the last `DAYS` days that the owner could trust and has not,
    newest first, at most `MAX_LINES`."""
    since = now - timedelta(days=DAYS)
    out = []
    for folder, e in sorted(
        load(state_dir).items(), key=lambda kv: str(kv[1].get("last")), reverse=True
    ):
        when = _when(e.get("last"))
        if when is None or when < since or not _open(folder, live, home, state_dir):
            continue
        out.append(line(e, home, grant))
        if len(out) == MAX_LINES:
            break
    return out


def session_line(
    state_dir: Path, session: str, live: list[str], home: str, grant: str
) -> str | None:
    """The hint for one session (`why <hold id>`), or None."""
    for folder, e in load(state_dir).items():
        if session in (e.get("sessions") or []) and _open(folder, live, home, state_dir):
            return line(e, home, grant)
    return None
