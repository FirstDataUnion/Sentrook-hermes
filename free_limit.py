"""The scanner's free daily limit on checks with the AI model, as the owner sees it.

Each signed-in user may run a number of scans a UTC day with the AI model. Over it, scans still run, with Sentrook's
rules only: nothing is sent to the model provider and the scan is degraded. The scanner says so in the response's
`ai_model` block (`off: limit_reached`) and gives the day's count on every scan from a limited user.

- The owner is told once per UTC day, at the notice target, the first time a scan is over the limit (`NOTICE`).
- `why` adds a line saying the model was off and why (`why_line`).
- The full status shows the day's count from the last response that carried one (`status_line`).
- A paid member has no limit: the scanner says `unlimited: true` (with `resets_at`) instead of a count, that is kept
  the same way, and the status says so until `resets_at`. No notice is ever sent for it.

Only counts and times are kept (`free-limit.json`). The texts are shared with the OpenClaw plugin's tests
(`integrations/fixtures/free-limit`).
"""

from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from .store import file_lock

FILE = "free-limit.json"
#: Shared with the OpenClaw plugin's `freeLimit.ts`; the text is `integrations/fixtures/free-limit/cases.json`.
NOTICE = (
    "Sentrook's free daily limit of {limit} checks with the AI model is used up. Until 00:00 UTC, tool calls are "
    "checked with Sentrook's rules only and nothing is sent to OpenRouter or TypeSafe, so protection is weaker."
)
LIMIT_REACHED = "limit_reached"
NO_KEY = "no_key"

_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_LOCK = threading.Lock()


def _count(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _time(v: Any) -> datetime | None:
    if not isinstance(v, str) or not _STAMP.fullmatch(v):
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def _block(resp: Any) -> dict[str, Any] | None:
    b = resp.get("ai_model") if isinstance(resp, dict) else None
    return b if isinstance(b, dict) else None


def off_reason(resp: Any) -> str | None:
    """Why the AI model was off for this scan (`limit_reached`, `no_key`, or another the scanner adds), or None."""
    off = (_block(resp) or {}).get("off")
    return off if isinstance(off, str) and off else None


def usage_of(resp: Any) -> dict[str, Any] | None:
    """The day's count from a response, when the scanner gave a whole one, or `{off, unlimited: True, resets_at}` for
    a paid member; None otherwise."""
    b = _block(resp)
    if b is None:
        return None
    off = b.get("off")
    off = off if isinstance(off, str) and off else None
    if b.get("unlimited") is True:
        if _time(b.get("resets_at")) is None:
            return None
        return {"off": off, "unlimited": True, "resets_at": b["resets_at"]}
    scans, limit = _count(b.get("scans_today")), _count(b.get("daily_limit"))
    if scans is None or limit is None or limit < 1 or _time(b.get("resets_at")) is None:
        return None
    return {
        "off": off,
        "scans_today": scans,
        "daily_limit": limit,
        "resets_at": b["resets_at"],
    }


def notice_text(usage: dict[str, Any]) -> str:
    """The owner's notice for a scan over the limit."""
    return NOTICE.replace("{limit}", str(usage["daily_limit"]))


def why_line(resp: Any) -> str | None:
    """`why`'s line for a scan that ran without the AI model; None when the model ran."""
    off = off_reason(resp)
    if off is None:
        return None
    if off == LIMIT_REACHED:
        usage = usage_of(resp)
        limit = f" of {usage['daily_limit']} checks" if usage and "daily_limit" in usage else ""
        return f"AI model: off, the free daily limit{limit} is used up (resets 00:00 UTC)"
    if off == NO_KEY:
        return "AI model: off, the scan service has no key for it"
    return "AI model: off"


def status_line(kept: dict[str, Any] | None, now: datetime) -> str:
    """The full status's line: the day's count from the last response kept, while it is still that day, or that a
    paid member has no limit."""
    resets = _time(kept.get("resets_at")) if kept else None
    if kept is None or resets is None or now >= resets:
        return "AI checks today: none yet"
    if kept.get("unlimited") is True:
        return "AI checks today: no limit (paid member)"
    head = f"AI checks today: {kept['scans_today']} of {kept['daily_limit']}"
    if kept.get("off") == LIMIT_REACHED:
        return f"{head}, limit reached: rules only until 00:00 UTC"
    return f"{head} (resets 00:00 UTC)"


def _read(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"version": 1, **value}, f)
    tmp.replace(path)


def load(state_dir: Path) -> dict[str, Any] | None:
    """The count kept from the last response that carried one; None when there is none."""
    return usage_of({"ai_model": _read(Path(state_dir) / FILE).get("usage")})


def keep(state_dir: Path, resp: Any, can_tell: bool = True) -> bool:
    """Keeps the response's count, if it carries one, and returns whether the owner should be told about the limit
    now: True for the first scan over the limit in each UTC day while `can_tell` (recorded as told; `release` undoes
    it), so a notice with nowhere to go is announced once a target is set. Raises `LockTimeout` when the file stays
    locked."""
    usage = usage_of(resp)
    if usage is None:
        return False
    path = Path(state_dir) / FILE
    with _LOCK, file_lock(path):
        data = _read(path)
        tell = (
            can_tell
            and not usage.get("unlimited")
            and usage["off"] == LIMIT_REACHED
            and data.get("told_until") != usage["resets_at"]
        )
        told = usage["resets_at"] if tell else data.get("told_until")
        _write(path, {"usage": usage, "told_until": told})
        return tell


def release(state_dir: Path, resets_at: str) -> None:
    """Undoes `keep`'s record of a notice that could not be delivered, so the next scan over the limit announces
    it."""
    path = Path(state_dir) / FILE
    with _LOCK, file_lock(path):
        data = _read(path)
        if data.get("told_until") != resets_at:
            return
        _write(path, {"usage": data.get("usage"), "told_until": None})
