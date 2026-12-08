"""Setup window: for the first hour after a new install's first successful scan, the owner's own reviews are snoozed.

A new owner often goes from install straight to a chat app where approval prompts are not set up yet, so every review
there waits for an answer nobody can give, and the setup conversation that would fix it is made of reviewed calls.
The window lets that conversation through without turning protection off:

- It starts on the first successful scan in a mode that can block (`begin`), not at install: before sign-in nothing
  is scanned, so nothing would stop a block either, and in observe mode nothing asks. Once per install:
  `setup-window.json` in the state folder records it, so signing in again never starts another. An install that shows
  earlier use when it first scans (`used_before`: a scored call in a session, a scored scan in the traffic log, grants
  or bindings, an Always answer, the setup list applied, a notice target) is an upgrade, not a new install: it gets
  no window.
- It is a snooze entry with scope `setup` in `snooze.json`, covering every session for `WINDOW`, so status, the setup
  report and `snooze off` see it. It relaxes only what a snooze relaxes on the owner's own message turn: a review the
  scanner did not enforce, under the block line, is allowed and logged (`snoozed: true`, `snooze_scope: "setup"`).
  It never turns a block into a question: blocks, floors, enforced reviews, anyone else's turn, a platform whose
  senders anyone can claim to be, a `guardrail_tampering` floor, an action the session was already asked about with
  the strong warning, unattended runs, sub-agents and background saves are as without it.
- It ends at its expiry, with `snooze off` (`mark_off`), or as soon as setup is complete (`complete`, `end`).

The owner is told when it starts and when it ends, in a line added to the agent's next reply to them (`line_for`): in
their direct chat with what it does and how to end it, or, at the end, what is still missing for the chat they use,
once each; in a room only that Sentrook is connected or that setup mode ended, once each and only until the detailed
line was shown. A window whose state cannot be read (`unknown`) shows nothing and marks nothing.
`SENTROOK_SETUP_WINDOW=off` starts none. The OpenClaw plugin keeps the same file, rule and text.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import snooze
from .store import Store, file_lock, read_time

WINDOW = timedelta(hours=1)
FILE = "setup-window.json"
#: Who set the window's snooze entry.
SET_BY = {"basis": ["setup_window"], "platform": "", "sender_ref": None}
ENV = "SENTROOK_SETUP_WINDOW"
_MAX_ENTRIES = 200
#: How much of the traffic log `used_before` reads for a scan record.
_LOG_READ_BYTES = 4 * 1024 * 1024
_ABSENT = object()


def enabled(env: Mapping[str, str]) -> bool:
    """`SENTROOK_SETUP_WINDOW=off` (or 0, false, no): a new install starts no setup window."""
    return str(env.get(ENV) or "").strip().lower() not in ("off", "0", "false", "no")


def load(state_dir: Path) -> dict[str, Any] | None:
    try:
        data = json.loads((Path(state_dir) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _save(state_dir: Path, m: dict[str, Any]) -> None:
    path = Path(state_dir) / FILE
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(m, f)
    tmp.replace(path)


def _update(state_dir: Path, fn: Callable[[dict[str, Any]], bool]) -> bool:
    path = Path(state_dir) / FILE
    if not path.exists():
        return False
    with file_lock(path):
        m = load(state_dir)
        if m is None or not fn(m):
            return False
        _save(state_dir, m)
        return True


def _read_json(path: Path) -> Any:
    """A file's JSON: `_ABSENT` when it is absent, None when it cannot be read."""
    if not path.exists():
        return _ABSENT
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _listed(data: Any, key: str) -> bool:
    v = data.get(key) if isinstance(data, dict) else None
    return isinstance(v, list) and len(v) > 0


def _scored_scan_in(traffic_log: Path) -> bool:
    try:
        with open(traffic_log, "rb") as f:
            head = f.read(_LOG_READ_BYTES)
    except OSError:
        return False
    for line in head.decode("utf-8", errors="replace").splitlines():
        if '"scan"' not in line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue  # a torn line says nothing
        # a scored scan: a failed one (not signed in yet, the service down) is no sign of earlier use
        resp = rec.get("response") if isinstance(rec, dict) else None
        if rec.get("kind") == "scan" and isinstance(resp, dict) and _number(resp.get("risk")):
            return True
    return False


def used_before(state_dir: Path, traffic_log: Path | None = None) -> bool:
    """This install was used before this version first scanned: a session holds a scored call, the traffic log holds a
    scored scan, or the owner set grants or bindings, an Always answer, the setup list or a notice target. Sessions
    are pruned after a week and the traffic log can be off, so each counts alone. A file that exists but cannot be read
    counts too: it was not this install's first scan that wrote it."""
    state_dir = Path(state_dir)
    try:
        files = [p for p in (state_dir / "sessions").iterdir() if p.suffix == ".json"]
    except OSError:
        files = []
    for p in files:
        s = _read_json(p)
        history = s.get("history") if isinstance(s, dict) else None
        if isinstance(history, list) and any(
            isinstance(e, dict) and _number(e.get("risk")) for e in history
        ):
            return True
    grants = _read_json(state_dir / "grants.json")
    if grants is None or _listed(grants, "grants") or _listed(grants, "bindings"):
        return True
    allows = _read_json(state_dir / "always-allows.json")
    if allows is None or _listed(allows, "allows"):
        return True
    kept = _read_json(state_dir / "setup.json")
    if isinstance(kept, dict) and (kept.get("applied_at") or kept.get("last_apply")):
        return True
    settings = _read_json(state_dir / "settings.json")
    if isinstance(settings, dict) and settings.get("notify"):
        return True
    return traffic_log is not None and _scored_scan_in(Path(traffic_log))


def until(data: dict[str, Any] | None, now: datetime) -> datetime | None:
    """The window's live snooze entry's expiry, or None."""
    out = None
    for e in (data or {}).get("snoozes") or []:
        if not isinstance(e, dict) or e.get("scope") != "setup":
            continue
        at = read_time(e.get("expires_at"))
        if at is not None and now < at <= now + WINDOW and (out is None or at > out):
            out = at
    return out


def _started(now: datetime, ends: datetime) -> dict[str, Any]:
    return {
        "version": 1,
        "started_at": snooze.iso(now),
        "expires_at": snooze.iso(ends),
        "start_shown": False,
        "end_shown": False,
        "start_room_shown": False,
        "end_room_shown": False,
    }


def begin(
    state_dir: Path, now: datetime, *, observe: bool = False, traffic_log: Path | None = None
) -> datetime | None:
    """On a successful scan: start the window if this install never had one. Returns its expiry when it started now.
    The first scan decides, once, whether this is a new install (`used_before`); in observe mode a new install only
    waits for its first scan that can block. The marker is created exclusively, and a waiting one changed under its
    lock, so of two processes scanning at once only one starts it."""
    state_dir = Path(state_dir)
    path = state_dir / FILE
    ends = now + WINDOW
    if path.exists():
        if observe or (load(state_dir) or {}).get("waiting") != "observe":
            return None

        def claim(m: dict[str, Any]) -> bool:
            if m.get("waiting") != "observe" or m.get("started_at"):
                return False
            m.pop("waiting", None)
            m.update(_started(now, ends))
            return True

        return _add_entry(state_dir, now, ends) if _update(state_dir, claim) else None
    if used_before(state_dir, traffic_log):
        marker: dict[str, Any] = {"version": 1, "skipped": "used_before"}
    elif observe:
        marker = {"version": 1, "waiting": "observe"}
    else:
        marker = _started(now, ends)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(marker, f)
    return _add_entry(state_dir, now, ends) if marker.get("started_at") else None


def _add_entry(state_dir: Path, now: datetime, ends: datetime) -> datetime | None:
    """The window's snooze entry, which is what relaxes the owner's reviews."""
    store = Store(state_dir)
    with snooze._LOCK, file_lock(state_dir / "snooze.json"):
        data = store.load_snooze()
        if data is None:
            return None
        entry = {
            "scope": "setup",
            "set_at": snooze.iso(now),
            "expires_at": snooze.iso(ends),
            "set_by": SET_BY,
        }
        kept = [
            e for e in data["snoozes"] if not (isinstance(e, dict) and e.get("scope") == "setup")
        ]
        data["snoozes"] = [*kept, entry][-_MAX_ENTRIES:]
        store.save_snooze(data)
    return ends


def phase(m: dict[str, Any] | None, data: dict[str, Any] | None, now: datetime) -> str:
    """Where the window stands: `none` (never started), `live`, or ended: `complete`, `off` (the owner turned it off
    with `snooze off`) or `expired`. `unknown`: before its expiry the entry cannot be read or is gone with no reason
    recorded, so it relaxes nothing, but nothing about it is told or marked either."""
    if not m or not m.get("started_at"):
        return "none"
    if m.get("end_reason") in ("complete", "off"):
        return str(m["end_reason"])
    if until(data, now) is not None:
        return "live"
    ends = read_time(m.get("expires_at"))
    return "unknown" if ends is not None and now < ends else "expired"


def complete(s: dict[str, Any], no_approver: Callable[[str], bool] = lambda app: False) -> bool:
    """Setup is complete: signed in with valid scan settings, not in observe mode, a notice target set, and approval
    prompts known to reach the owner on every chat platform on (one Sentrook cannot check, Feishu before its card
    callback included, keeps the window to its hour). `no_approver`: a platform where nobody is expected to approve
    (`setup_report.nobody_approves`: webhooks, the API server, unattended runs), whose route is left out."""
    routes = s.get("approval_routes")
    return (
        bool(s.get("scan_ok"))
        and not s.get("credentials_missing")
        and s.get("mode") != "observe"
        and bool((s.get("notice") or {}).get("target"))
        and isinstance(routes, list)
        and all(r.get("ok") is True or no_approver(str(r.get("app") or "")) for r in routes)
    )


def end(state_dir: Path, now: datetime) -> bool:
    """End a live window because setup is complete: its snooze entry goes and the marker says why."""
    state_dir = Path(state_dir)
    store = Store(state_dir)
    with snooze._LOCK, file_lock(state_dir / "snooze.json"):
        data = store.load_snooze()
        if data is None or until(data, now) is None:
            return False
        data["snoozes"] = [
            e for e in data["snoozes"] if not (isinstance(e, dict) and e.get("scope") == "setup")
        ]
        store.save_snooze(data)

    def mark(m: dict[str, Any]) -> bool:
        m["ended_at"] = snooze.iso(now)
        m["end_reason"] = "complete"
        return True

    _update(state_dir, mark)
    return True


def mark_off(state_dir: Path, now: datetime) -> None:
    """`snooze off` ended the window's entry: it ended because the owner said so, and they were told there."""

    def mark(m: dict[str, Any]) -> bool:
        if not m.get("started_at") or m.get("end_reason"):
            return False
        m["ended_at"] = snooze.iso(now)
        m["end_reason"] = "off"
        return True

    _update(Path(state_dir), mark)


def mark_shown(state_dir: Path, which: str) -> None:
    """Record that a line was shown: `start`, `start_room`, `end` or `end_room`."""
    key = f"{which}_shown"

    def mark(m: dict[str, Any]) -> bool:
        if m.get(key):
            return False
        m[key] = True
        return True

    _update(Path(state_dir), mark)


def due(m: dict[str, Any] | None, data: dict[str, Any] | None, now: datetime) -> bool:
    """A line may be due in some chat: the window is on and its detailed start line was not shown, or it ended
    unshown."""
    p = phase(m, data, now)
    if p == "live":
        return not (m or {}).get("start_shown")
    return p in ("complete", "expired") and not (m or {}).get("end_shown")


def clock(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%H:%M UTC")


def line_for(
    m: dict[str, Any] | None,
    data: dict[str, Any] | None,
    now: datetime,
    direct: bool,
    cmd: Callable[[str], str],
    route: dict[str, Any] | None = None,
    notice_missing: bool = False,
) -> tuple[str, str] | None:
    """The line to add to the owner's reply now, and which one it is (`start`, `start_room`, `end` or `end_room`);
    None when there is none. `direct`: the owner's own direct chat (details); otherwise a room or a chat the plugin
    cannot tell, where the line says no more than that Sentrook is connected or that setup mode ended. `route`: whether
    approval prompts reach the owner in the chat app in use (`setup_report.approval_routes`' entry for it)."""
    if not m or not due(m, data, now):
        return None
    p = phase(m, data, now)
    if p == "live":
        if not direct:
            return None if m.get("start_room_shown") else ("start_room", "Sentrook is connected.")
        ends = until(data, now)
        assert ends is not None
        return "start", (
            f"Sentrook is connected. Setup mode until {clock(ends)}: actions you ask for that would need your "
            f"approval are allowed and logged; blocks still stop. End it now: {cmd('snooze')} off."
        )
    if not direct:
        return None if m.get("end_room_shown") else ("end_room", "Sentrook setup mode has ended.")
    parts = [
        "Setup mode ended: setup is complete, so actions that need your approval ask you again."
        if p == "complete"
        else "Setup mode ended: actions that need your approval ask you again."
    ]
    if route and route.get("ok") is False:
        parts.append(
            f"Approval cards do not reach you in {route.get('app')} yet: {route.get('text')}"
        )
    if notice_missing:
        parts.append(f"No notice target is set: send {cmd('notify')} here in this chat.")
    return "end", " ".join(parts)


def status_text(data: dict[str, Any] | None, now: datetime) -> str | None:
    """`status` and the setup report: the window while it is on, or None."""
    ends = until(data, now)
    return f"on until {ends.astimezone(UTC).strftime('%Y-%m-%d %H:%M UTC')}" if ends else None


def with_line(content: str, line: str) -> str:
    """The reply with the line added, as the owner's other notices are marked."""
    return f"{content}\n\n🪶 {line}"


#: How long after the owner's turn a reply still counts as the reply to it.
TURN = timedelta(minutes=15)
