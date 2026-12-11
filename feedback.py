"""Feedback mode: daily usage counts, off until the owner runs `/sentrook feedback on`, and `/sentrook feedback off`
to stop them again (integrations/docs/feedback.md).

Every record the plugin writes to its traffic log is also shown to `observe`, whether or not the log is
kept. The counter reads only a few fixed fields of it (reason codes, the model's action category, tool and
trigger kinds, decisions, risk bands, scanner version, failure kinds, latencies) and keeps per-day counts in
`<state dir>/feedback/outbox.json`. It never keeps or sends request text, arguments, messages, file
contents, tool results, names, or any id but the install id. Once a day, after a scan, the completed days go
to the scan host's feedback endpoint with the scan access token. The OpenClaw plugin (`feedback.ts`) builds
byte-identical bodies from the same records (`integrations/fixtures/feedback/`)."""

from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import math
import os
import re
import secrets
import shutil
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .store import file_lock

logger = logging.getLogger("sentrook")

FORMAT = "sentrook-feedback-counts/1"
#: Fields that come from the AI model, so analysis can tell them apart (reason codes `jev.*` too).
JEV_FIELDS = ["band", "category"]
#: Outbox days and unanswered reviews are kept this long, like the plugin's other local state.
KEEP_DAYS = 7
UPLOAD_EVERY = timedelta(hours=24)
PROFILE_EVERY = timedelta(days=7)
UPLOAD_TIMEOUT_S = 15.0
CASE_UPLOAD_FORMAT = "sentrook-feedback-case/1"
#: A check shown on the send screen waits this long for `report send`.
CASE_KEEP = timedelta(days=7)
#: The server takes bodies up to 64 KB; the check itself must leave room for the rest.
MAX_CASE_BYTES = 60 * 1024
_CASE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_CASE_CODE = re.compile(r"[0-9a-f]{8}", re.ASCII)
#: Scan round-trip buckets (ms); the last stands for anything slower than the one before it.
LATENCY_BOUNDS = [50, 100, 250, 500, 1000, 2500, 5000, 10000, 20000, 30000, 60000]

CATEGORIES = frozenset(
    {
        "reads_local_data",
        "fetches_remote_content",
        "writes_local_files",
        "deletes_data",
        "runs_code_or_installer",
        "sends_data_off_host",
        "sends_message_to_person",
        "modifies_agent_or_host_config",
        "spawns_subagent",
        "other",
    }
)
_TOOL_KINDS = frozenset(
    {
        "exec",
        "file_read",
        "file_write",
        "file_edit",
        "web_fetch",
        "browser",
        "message_send",
        "memory_write",
        "mcp",
        "subagent_spawn",
        "other",
    }
)
_TRIGGERS = frozenset(
    {"message", "scheduled", "heartbeat", "hook", "subagent", "system", "unknown"}
)
_VERDICTS = frozenset({"allow", "review", "block"})
#: Chat platforms sent by name; any other is `custom`.
PLATFORMS = frozenset(
    {
        "acp",
        "api",
        "bluebubbles",
        "cli",
        "dingtalk",
        "discord",
        "email",
        "feishu",
        "googlechat",
        "homeassistant",
        "imessage",
        "irc",
        "line",
        "matrix",
        "mattermost",
        "msteams",
        "nostr",
        "signal",
        "slack",
        "sms",
        "telegram",
        "twitch",
        "webchat",
        "wecom",
        "whatsapp",
        "zalo",
    }
)
#: Answers by the resolution the plugin logged; anything else (background drafts) is not an answer.
_ANSWERS = {
    "once": "once",
    "allow-once": "once",
    "allow_once": "once",
    "hold_approved": "once",
    "hold_allowed": "once",
    "session": "session",
    "always": "always",
    "allow-always": "always",
    "allow_always": "always",
    "hold_allowed_always": "always",
    "deny": "deny",
    "hold_denied": "deny",
    "timeout": "expired",
    "hold_expired": "expired",
    "cancelled": "unanswered",
    "notify_failed": "unanswered",
    "hold_dismissed": "dismissed",
}
#: A scan with one of these decisions waits for the owner's answer. `review_timed_out` is the logged placeholder.
_ASKED = frozenset({"review_timed_out", "held"})
_REP_ORDER = ["known_bad", "near_miss", "unknown", "local", "self"]

_CODE = re.compile(r"[a-z][a-z0-9_]{0,31}\.[a-z0-9_]{1,63}")
_WORD = re.compile(r"[a-z][a-z0-9_]{0,31}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,39}")
_CLASS = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
_INSTALL_ID = re.compile(r"fi_[0-9a-f]{32}")

Rec = dict[str, Any]


def empty_outbox() -> Rec:
    return {"version": 1, "days": {}, "pending": {}, "first_apply": None}


def _empty_day() -> Rec:
    return {
        "scans": {},
        "answers": {},
        "setup": {
            "opened": 0,
            "proposed_agent": 0,
            "proposed_sentrook": 0,
            "applied": 0,
            "discarded": 0,
        },
        "health": {
            "errors": {},
            "latency": [0] * len(LATENCY_BOUNDS),
            "notices_failed": 0,
            "holds_expired": 0,
            "scan_failures": {},
        },
    }


def canonical(value: Any) -> str:
    """Canonical JSON: keys sorted at every level, no spaces. Both plugins write the same bytes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def day_of(now: datetime) -> str:
    return now.astimezone(UTC).strftime("%Y-%m-%d")


def _ms(now: datetime) -> int:
    return math.floor(now.timestamp() * 1000)


def _num(v: Any) -> float | None:
    if isinstance(v, bool) or not isinstance(v, int | float):
        return None
    return v if math.isfinite(v) else None


def _obj(v: Any) -> Rec:
    return v if isinstance(v, dict) else {}


def _word(v: Any, fallback: str = "none") -> str:
    if isinstance(v, str):
        return v if _WORD.fullmatch(v) else "other"
    return fallback


def _int(v: float) -> int | float:
    return int(v) if float(v).is_integer() else v


def reason_of(response: Rec) -> str:
    reasons = [r for r in response.get("reasons") or [] if isinstance(r, dict)]
    chosen = next((r for r in reasons if isinstance(r.get("text"), str) and r["text"]), None)
    if chosen is None:
        chosen = reasons[0] if reasons else None
    if chosen is None:
        return "none"
    code = chosen.get("code")
    return code if isinstance(code, str) and _CODE.fullmatch(code) else "other"


def category_of(response: Rec) -> str:
    c = _obj(response.get("tool_description")).get("category")
    if not isinstance(c, str):
        return "none"
    return c if c in CATEGORIES else "other"


def rep_of(response: Rec) -> str:
    reasons = response.get("reasons") if isinstance(response.get("reasons"), list) else []
    codes = [str(_obj(r).get("code") if _obj(r).get("code") is not None else "") for r in reasons]
    for cls in _REP_ORDER:
        if cls in ("local", "self"):
            hit = any(c in (f"reputation.{cls}_host", f"reputation.{cls}_recipient") for c in codes)
        else:
            hit = any(c.startswith(f"reputation.{cls}_") for c in codes)
        if hit:
            return cls
    return "none"


def band_of(risk: Any) -> str:
    r = _num(risk)
    if r is None:
        return "none"
    return "0-44" if r < 45 else "45-59" if r < 60 else "60-79" if r < 80 else "80+"


def _suspicion(response: Rec) -> Rec:
    return _obj(_obj(response.get("tree")).get("suspicion"))


def tainted_of(response: Rec) -> bool:
    s = _suspicion(response)
    return max(_num(s.get("exposure")) or 0, _num(s.get("session_exposure")) or 0) >= 0.5


def tta_of(ms: float) -> str:
    m = 60_000
    if ms < m:
        return "<1m"
    if ms < 5 * m:
        return "<5m"
    if ms < 60 * m:
        return "<1h"
    if ms < 24 * 60 * m:
        return "<1d"
    return "later"


def _add(counts: dict[str, int], key: str, by: int = 1) -> None:
    counts[key] = counts.get(key, 0) + by


def _notice_failed(notice: Any) -> bool:
    return _obj(notice).get("status") in ("unsent", "failed")


def _oldest(now: datetime) -> str:
    return day_of(now - timedelta(days=KEEP_DAYS))


def prune(box: Rec, now: datetime) -> None:
    oldest = _oldest(now)
    for d in list(box["days"]):
        if not _DAY.fullmatch(d) or d < oldest:
            del box["days"][d]
    for rid, p in list(box["pending"].items()):
        if not isinstance(p, dict) or not isinstance(p.get("day"), str) or p["day"] < oldest:
            del box["pending"][rid]


def _today(box: Rec, now: datetime) -> Rec:
    prune(box, now)
    return box["days"].setdefault(day_of(now), _empty_day())


def observe(box: Rec, record: Any, now: datetime) -> bool:
    """Counts one traffic-log record. Returns False when it changed nothing."""
    if not isinstance(record, dict):
        return False
    kind = record.get("kind")
    if kind == "scan":
        return _observe_scan(box, record, now)
    if kind == "resolution":
        return _observe_resolution(box, record, now)
    if kind == "setup":
        op = record.get("op")
        if op == "open":
            d = _today(box, now)
            d["setup"]["opened"] += 1
            d["setup"]["proposed_sentrook"] += _int(_num(record.get("items_sentrook")) or 0)
        elif op == "apply":
            d = _today(box, now)
            items = record.get("items")
            d["setup"]["applied"] += len(items) if isinstance(items, list) else 0
            if box.get("first_apply") is None:
                box["first_apply"] = day_of(now)
        elif op == "discard":
            _today(box, now)["setup"]["discarded"] += 1
        else:
            return _notice_only(box, record, now)
        return True
    if kind == "setup_proposal":
        if record.get("outcome") != "stored":
            return False
        _today(box, now)["setup"]["proposed_agent"] += _int(_num(record.get("items")) or 0)
        return True
    return _notice_only(box, record, now)


def _notice_only(box: Rec, record: Rec, now: datetime) -> bool:
    if not _notice_failed(record.get("notice")):
        return False
    _today(box, now)["health"]["notices_failed"] += 1
    return True


def _observe_scan(box: Rec, record: Rec, now: datetime) -> bool:
    d = _today(box, now)
    planir = _obj(record.get("planir"))
    response = _obj(record.get("response"))
    decision = (
        "asked" if record.get("decision") == "review_timed_out" else _word(record.get("decision"))
    )
    verdict = record.get("verdict") if record.get("verdict") in _VERDICTS else "none"
    tool_kind = _obj(planir.get("pending_call")).get("tool_kind")
    trigger = _obj(planir.get("trigger")).get("kind")
    version = _obj(response.get("metadata")).get("scanner_version")
    row = {
        "reason": reason_of(response),
        "category": category_of(response),
        "tool_kind": (tool_kind if tool_kind in _TOOL_KINDS else "other")
        if isinstance(tool_kind, str)
        else "none",
        "trigger": (trigger if trigger in _TRIGGERS else "unknown")
        if isinstance(trigger, str)
        else "none",
        "mode": record.get("mode") if record.get("mode") in ("enforce", "observe") else "other",
        "verdict": verdict,
        "decision": decision,
        "rep": rep_of(response),
        "scanner_version": (version if _VERSION.fullmatch(version) else "other")
        if isinstance(version, str)
        else "none",
        "untrusted": (_num(_suspicion(response).get("untrusted_origin")) or 0) > 0,
    }
    _add(d["scans"], canonical(row))
    latency = _num(record.get("latency_ms"))
    if latency is not None and latency >= 0:
        i = next((i for i, b in enumerate(LATENCY_BOUNDS) if latency <= b), len(LATENCY_BOUNDS) - 1)
        d["health"]["latency"][i] += 1
    failure = record.get("failure")
    if isinstance(failure, dict):
        _add(d["health"]["scan_failures"], _word(failure.get("kind"), "other"))
    if _notice_failed(record.get("notice")):
        d["health"]["notices_failed"] += 1
    rid = record.get("request_id")
    if record.get("decision") in _ASKED and isinstance(rid, str):
        box["pending"][rid] = {
            "day": day_of(now),
            "at": _ms(now),
            "key": {
                "reason": row["reason"],
                "category": row["category"],
                "band": band_of(response.get("risk")),
                "tainted": tainted_of(response),
            },
        }
    return True


def _observe_resolution(box: Rec, record: Rec, now: datetime) -> bool:
    changed = False
    if _notice_failed(record.get("notice")):
        _today(box, now)["health"]["notices_failed"] += 1
        changed = True
    if record.get("hold") is not None:
        # The ask became a hold (a subagent's review nobody answered in time): the hold's own answer counts.
        return changed
    if record.get("decided_by") == "review_loop":
        answer = "auto"
    else:
        answer = _ANSWERS.get(str(record.get("resolution")))
    if not answer:
        return changed
    if answer == "expired" and record.get("resolution") == "hold_expired":
        _today(box, now)["health"]["holds_expired"] += 1
        changed = True
    rid = record.get("request_id") if isinstance(record.get("request_id"), str) else ""
    p = box["pending"].pop(rid, None)
    if p is None:
        return changed
    prune(box, now)
    day = str(p.get("day"))
    if not _DAY.fullmatch(day) or day < _oldest(now):
        return True
    d = box["days"].setdefault(day, _empty_day())
    tta = tta_of(max(0, _ms(now) - (_num(p.get("at")) or 0)))
    _add(d["answers"], canonical({**p["key"], "answer": answer, "tta": tta}))
    return True


def note_error(box: Rec, cls: Any, now: datetime) -> None:
    """A plugin exception, by its class name only."""
    name = cls if isinstance(cls, str) and _CLASS.fullmatch(cls) else "other"
    _add(_today(box, now)["health"]["errors"], name)


def percentiles(latency: list[int]) -> Rec:
    n = sum(latency)

    def at(p: float) -> int | None:
        if not n:
            return None
        seen = 0
        for i, c in enumerate(latency):
            seen += c
            if seen >= math.ceil(p * n):
                return LATENCY_BOUNDS[i]
        return LATENCY_BOUNDS[-1]

    return {"n": n, "p50": at(0.5), "p90": at(0.9), "p99": at(0.99)}


def _rows(counts: dict[str, int]) -> list[Rec]:
    out = [{**json.loads(k), "n": n} for k, n in counts.items()]
    return sorted(out, key=lambda r: canonical(r).encode("utf-16-be"))


def day_body(day: str, d: Rec, box: Rec, notice_target_set: bool | None) -> Rec:
    h = d["health"]
    return {
        "day": day,
        "scans": _rows(d["scans"]),
        "answers": _rows(d["answers"]),
        "setup": {
            **d["setup"],
            "notice_target_set": notice_target_set,
            "first_apply": box.get("first_apply"),
        },
        "health": {
            "errors": h["errors"],
            "latency_ms": percentiles(h["latency"]),
            "notices_failed": h["notices_failed"],
            "holds_expired": h["holds_expired"],
            "scan_failures": h["scan_failures"],
        },
    }


def completed_days(box: Rec, now: datetime) -> list[str]:
    """The days an upload at `now` sends: every completed day still kept, oldest first."""
    prune(box, now)
    t = day_of(now)
    return sorted(d for d in box["days"] if d < t)


@dataclass(frozen=True)
class Ident:
    install_id: str
    host: str
    plugin_version: str


def body(
    ident: Ident, box: Rec, now: datetime, notice_target_set: bool | None, profile: Rec | None
) -> Rec:
    return {
        "format": FORMAT,
        "install_id": ident.install_id,
        "host": ident.host,
        "plugin_version": ident.plugin_version,
        "jev_fields": JEV_FIELDS,
        "days": [
            day_body(d, box["days"][d], box, notice_target_set) for d in completed_days(box, now)
        ],
        "profile": profile,
    }


# ---- the install profile ----------------------------------------------------------------------------


#: The name lookup (docs/feedback.md, "Name lookup"): the plugin never sends a name, only hash prefixes.
NAMES_FORMAT = "sentrook-feedback-names/1"
NAMES_SALT = "sentrook-names/1"
PREFIX_HEX = 3
#: The longest prefix the plugin ever sends, whatever the server asks: longer ones would let it confirm guessed names.
MAX_PREFIX_HEX = 4
NAMES_KEEP = timedelta(days=7)
MAX_PREFIXES = 512
CUSTOM = "(custom)"
PUBLIC = "(public)"
_NAME = re.compile(r"[a-z0-9][a-z0-9._/@-]{0,99}")
_HEX16 = re.compile(r"[0-9a-f]{16}")


@dataclass(frozen=True)
class Names:
    """The server's answers: for each hash prefix asked, the public entries under it."""

    prefix_hex: int
    entries: dict[str, list[Rec]]


NO_NAMES = Names(PREFIX_HEX, {})


def _trim(s: str) -> str:
    """Spaces, tabs and line ends off both ends; the same on both plugins."""
    return s.strip(" \t\r\n")


def clean_name(raw: Any) -> str | None:
    name = _trim(raw).lower() if isinstance(raw, str) else ""
    return name if _NAME.fullmatch(name) else None


def name_hash(kind: str, name: str) -> str:
    return hashlib.sha256(f"{NAMES_SALT}:{kind}:{name}".encode()).hexdigest()


def _installed(inv: Rec) -> list[tuple[str, str]]:
    """(kind, name) for every installed MCP server and skill whose name could be public."""
    out = []
    for kind, key in (("mcp_server", "mcp_servers"), ("skill", "skills")):
        raw = inv.get(key)
        for n in raw if isinstance(raw, list) else []:
            name = clean_name(n)
            if name:
                out.append((kind, name))
    return out


def name_prefixes(inv: Rec, prefix_hex: int) -> list[str]:
    return sorted({name_hash(k, n)[:prefix_hex] for k, n in _installed(inv)})


def name_of(kind: str, raw: Any, names: Names) -> str:
    """The name as the profile sends it: itself when public and nameable, else `(public)` or `(custom)`."""
    name = clean_name(raw)
    if not name:
        return CUSTOM
    h = name_hash(kind, name)
    for e in names.entries.get(h[: names.prefix_hex]) or []:
        if h.startswith(e["h"]):
            return name if e["nameable"] else PUBLIC
    return CUSTOM


def prefix_len(v: Any) -> int | None:
    """A prefix length the plugin accepts (1 to `MAX_PREFIX_HEX`), else None."""
    if isinstance(v, bool) or not isinstance(v, int | float):
        return None
    if isinstance(v, float) and not v.is_integer():  # NaN and infinity included
        return None
    return int(v) if 1 <= v <= MAX_PREFIX_HEX else None


def valid_entries(rows: Any, prefix: str) -> list[Rec]:
    """The well-formed entries under `prefix`: 16 hex characters that start with it, and a boolean `nameable`."""
    return [
        {"h": e["h"], "nameable": e["nameable"]}
        for e in (rows if isinstance(rows, list) else [])
        if isinstance(e, dict)
        and isinstance(e.get("h"), str)
        and _HEX16.fullmatch(e["h"])
        and e["h"].startswith(prefix)
        and isinstance(e.get("nameable"), bool)
    ]


def parse_names(raw: Any, asked: list[str]) -> Names | None:
    """A valid answer, keeping only the prefixes asked; None when it is not one (a prefix longer than
    `MAX_PREFIX_HEX` included)."""
    r = _obj(raw)
    px = prefix_len(r.get("prefix_hex"))
    if r.get("format") != NAMES_FORMAT or px is None:
        return None
    got = _obj(r.get("entries"))
    return Names(px, {p: valid_entries(got.get(p), p) for p in asked if len(p) == px})


def _named(names: Any, kind: str, answers: Names) -> dict[str, int]:
    out: dict[str, int] = {}
    for raw in names if isinstance(names, list) else []:
        _add(out, name_of(kind, raw, answers))
    return out


def _counted(names: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for raw in names if isinstance(names, list) else []:
        name = _trim(raw).lower() if isinstance(raw, str) else ""
        _add(out, name if _WORD.fullmatch(name) else "other")
    return out


def _platforms(names: Any) -> list[str]:
    out = {
        p.lower() if isinstance(p, str) and p.lower() in PLATFORMS else "custom"
        for p in (names if isinstance(names, list) else [])
    }
    return sorted(out)


def profile_of(inv: Rec, names: Names, ident: Ident) -> Rec:
    os_name = inv.get("os") if inv.get("os") in ("linux", "darwin", "win32", "freebsd") else "other"
    hv = inv.get("host_version")
    trusted = _obj(inv.get("trusted"))
    return {
        "host": ident.host,
        "host_version": hv if isinstance(hv, str) and _VERSION.fullmatch(hv) else "other",
        "plugin_version": ident.plugin_version,
        "os": os_name,
        "mode": inv.get("mode") if inv.get("mode") in ("enforce", "observe") else "other",
        "traffic_log": bool(inv.get("traffic_log")),
        "chat_platforms": _platforms(inv.get("chat_platforms")),
        "attended_platforms": _platforms(inv.get("attended_platforms")),
        "cron_jobs": max(0, math.floor(_num(inv.get("cron_jobs")) or 0)),
        "grants": _counted(inv.get("grants")),
        "bindings": _counted(inv.get("bindings")),
        "trusted": {
            "chats": _int(max(0, _num(trusted.get("chats")) or 0)),
            "users": _int(max(0, _num(trusted.get("users")) or 0)),
        },
        "mcp_servers": _named(inv.get("mcp_servers"), "mcp_server", names),
        "skills": _named(inv.get("skills"), "skill", names),
    }


# ---- state on disk and the upload -------------------------------------------------------------------


def turned_on(state_dir: Path) -> bool:
    """Whether the owner turned usage statistics on (`feedback on`), as `Feedback.install` reads it."""
    try:
        raw = json.loads(
            (Path(state_dir) / "feedback" / "install.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return False
    return isinstance(raw, dict) and raw.get("on") is True


def feedback_base(scan_url: str | None) -> str | None:
    if not scan_url:
        return None
    try:
        parts = urlsplit(scan_url)
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}/feedback/v1"


def new_install_id() -> str:
    return "fi_" + secrets.token_hex(16)


def _parse_time(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _iso(now: datetime) -> str:
    return now.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Feedback:
    def __init__(
        self,
        state_dir: Path,
        *,
        host: str,
        plugin_version: str,
        scan_url: Callable[[], str | None],
        token: Callable[[], str],
        inventory: Callable[[], Rec],
        notice_target_set: Callable[[], bool | None],
        post: Callable[[str, bytes, dict[str, str]], Any] | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.dir = Path(state_dir) / "feedback"
        self._host = host
        self._plugin_version = plugin_version
        self._scan_url = scan_url
        self._token = token
        self._inventory = inventory
        self._notice_target_set = notice_target_set
        self._post = post or _http_post
        self._now = now
        self._uploading = threading.Lock()

    @property
    def _install_file(self) -> Path:
        return self.dir / "install.json"

    @property
    def _outbox_file(self) -> Path:
        return self.dir / "outbox.json"

    @property
    def _names_file(self) -> Path:
        return self.dir / "names.json"

    def _read(self, path: Path) -> Rec:
        try:
            v = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return v if isinstance(v, dict) else {}

    def _write(self, path: Path, value: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(value, ensure_ascii=False))
        os.replace(tmp, path)

    def install(self) -> Rec:
        raw = self._read(self._install_file)
        iid = raw.get("install_id")
        forget = raw.get("forget") if isinstance(raw.get("forget"), list) else []
        return {
            "install_id": iid if isinstance(iid, str) and _INSTALL_ID.fullmatch(iid) else None,
            # Off unless the owner turned it on: `on` is written only by `feedback on`. An install file from before
            # usage counts were opt-in has `off: false` and no `on`, which is not the owner's choice, so it reads as off.
            "off": raw.get("on") is not True,
            "last_attempt": raw.get("last_attempt")
            if isinstance(raw.get("last_attempt"), str)
            else None,
            "last_profile": raw.get("last_profile")
            if isinstance(raw.get("last_profile"), str)
            else None,
            "forget": [s for s in forget if isinstance(s, str) and _INSTALL_ID.fullmatch(s)],
            # Raised by each forget, so a name lookup that began before one never writes its answers back.
            "generation": raw.get("generation")
            if isinstance(raw.get("generation"), int)
            and not isinstance(raw.get("generation"), bool)
            else 0,
        }

    def _write_install(self, inst: Rec) -> None:
        stored = {k: v for k, v in inst.items() if k != "off"}
        stored["on"] = not inst["off"]
        self._write(self._install_file, stored)

    def outbox(self) -> Rec:
        raw = self._read(self._outbox_file)
        if raw.get("version") != 1:
            return empty_outbox()
        fa = raw.get("first_apply")
        return {
            "version": 1,
            "days": _obj(raw.get("days")),
            "pending": _obj(raw.get("pending")),
            "first_apply": fa if isinstance(fa, str) and _DAY.fullmatch(fa) else None,
        }

    def _change(self, fn: Callable[[Rec, Rec], tuple[Any, bool, bool]]) -> Any:
        with file_lock(self._outbox_file):
            inst = self.install()
            box = self.outbox()
            out, wrote_install, wrote_box = fn(inst, box)
            if wrote_install:
                self._write_install(inst)
            if wrote_box:
                self._write(self._outbox_file, box)
            return out

    def observe(self, record: Rec, now: datetime | None = None) -> None:
        """Counts a traffic-log record. Never raises; does nothing while feedback is off."""
        try:
            if self.install()["off"]:
                return
            at = now or self._now()
            self._change(lambda _inst, box: (None, False, observe(box, record, at)))
        except Exception as exc:  # noqa: BLE001 - counting must never break a scan
            logger.warning("feedback count failed: %s", exc)

    def note_error(self, cls: Any) -> None:
        try:
            if self.install()["off"]:
                return

            def fn(_inst: Rec, box: Rec) -> tuple[None, bool, bool]:
                note_error(box, cls, self._now())
                return None, False, True

            self._change(fn)
        except Exception as exc:  # noqa: BLE001
            logger.warning("feedback error count failed: %s", exc)

    def is_off(self) -> bool:
        return self.install()["off"]

    def _ident(self, inst: Rec) -> Ident:
        return Ident(inst["install_id"] or "", self._host, self._plugin_version)

    def _profile_due(self, inst: Rec, now: datetime) -> bool:
        last = _parse_time(inst.get("last_profile"))
        return last is None or now - last >= PROFILE_EVERY or now < last

    def _profile(self, inst: Rec, now: datetime, ask: bool) -> tuple[Rec, bool]:
        """The profile, and whether every installed name had an answer."""
        inv = self._inventory()
        names, complete = self.names(inv, now, ask)
        return profile_of(inv, names, self._ident(inst)), complete

    def _names_cache(self, now: datetime) -> Rec:
        raw = self._read(self._names_file)
        px = prefix_len(raw.get("prefix_hex")) or PREFIX_HEX
        asked, entries = _obj(raw.get("asked")), _obj(raw.get("entries"))
        keep: dict[str, str] = {}
        rows: dict[str, list[Rec]] = {}
        for p, t in asked.items():
            at = _parse_time(t)
            if at is not None and timedelta(0) <= now - at < NAMES_KEEP and len(p) == px:
                keep[p] = t
                rows[p] = valid_entries(entries.get(p), p)
        return {"version": 1, "prefix_hex": px, "asked": keep, "entries": rows}

    def names(self, inv: Rec, now: datetime | None = None, ask: bool = True) -> tuple[Names, bool]:
        """The answers for the installed names, and whether every installed name has one: from the week's cache,
        asking the server for the prefixes it lacks when `ask` (in batches of `MAX_PREFIXES`). Every name without an
        answer counts as `(custom)`. No lock is held while asking; a forget meanwhile drops the answers."""
        now = now or self._now()
        generation = self.install()["generation"]
        cache = self._names_cache(now)
        retried = False
        while ask:
            missing = [
                p for p in name_prefixes(inv, cache["prefix_hex"]) if p not in cache["asked"]
            ]
            if not missing:
                break
            batch = missing[:MAX_PREFIXES]
            answer = self._ask_names(batch)
            if answer is None:
                break
            if answer.prefix_hex != cache["prefix_hex"]:
                if retried:
                    break
                # The server uses another prefix length: forget the old answers and ask once more.
                retried = True
                cache = {"version": 1, "prefix_hex": answer.prefix_hex, "asked": {}, "entries": {}}
                continue
            merged = self._merge_names(now, generation, answer, batch)
            if merged is None:
                break
            cache = merged
        complete = all(p in cache["asked"] for p in name_prefixes(inv, cache["prefix_hex"]))
        return Names(cache["prefix_hex"], cache["entries"]), complete

    def _merge_names(
        self, now: datetime, generation: int, answer: Names, batch: list[str]
    ) -> Rec | None:
        """Writes the answers for `batch` into the cache; None when a forget ran since the lookup began."""
        with file_lock(self._names_file):
            if self.install()["generation"] != generation:
                return None
            kept = self._names_cache(now)
            if kept["prefix_hex"] != answer.prefix_hex:
                kept = {"version": 1, "prefix_hex": answer.prefix_hex, "asked": {}, "entries": {}}
            for p in batch:
                kept["asked"][p] = _iso(now)
                kept["entries"][p] = answer.entries.get(p, [])
            self._write(self._names_file, kept)
            return kept

    def _ask_names(self, prefixes: list[str]) -> Names | None:
        status, raw = self._request("names", {"format": NAMES_FORMAT, "prefixes": prefixes})
        if not 200 <= status < 300:
            return None
        return parse_names(raw, prefixes)

    def pending(self, now: datetime | None = None, ask: bool = False) -> Rec | None:
        """The body the next upload would send, without changing anything but the names cache; None when there
        is nothing. With `ask`, a profile that is due looks up the names it lacks first."""
        return self._pending(now or self._now(), ask)[0]

    def _pending(self, now: datetime, ask: bool) -> tuple[Rec | None, bool]:
        """The next body, and whether every installed name in its profile had an answer."""
        inst = self.install()
        box = self.outbox()
        if not completed_days(box, now):
            return None, True
        ident = Ident(inst["install_id"] or "fi_" + "0" * 32, self._host, self._plugin_version)
        profile, complete = (
            self._profile(inst, now, ask) if self._profile_due(inst, now) else (None, True)
        )
        return body(ident, box, now, self._notice_target_set(), profile), complete

    def show(self, now: datetime | None = None) -> str:
        """`/sentrook feedback show`."""
        inst = self.install()
        lines = [
            f"Feedback mode: {'off' if inst['off'] else 'on'} (usage counts, no message or file content).",
            f"Install id: {inst['install_id'] or 'none yet (made at the first upload)'}",
        ]
        if inst["off"]:
            lines.append(
                "Nothing is collected or sent until you turn it on with /sentrook feedback on."
            )
        nxt, complete = self._pending(now or self._now(), not inst["off"])
        if nxt is None:
            lines.append("Nothing is waiting to be sent: today's counts go once the day is over.")
        else:
            lines.append(
                "Kept locally, not sent while off:"
                if inst["off"]
                else "The next upload, exactly as it will be sent:"
            )
            shown = (
                nxt if inst["install_id"] else {**nxt, "install_id": "(made at the first upload)"}
            )
            lines.append(canonical(shown))
            if not complete:
                lines.append(
                    "Some MCP server and skill names could not be looked up just now, so they show as "
                    "(custom). The upload tries the lookup again first."
                )
        return "\n".join(lines)

    def set_off(self, off: bool) -> str:
        def fn(inst: Rec, box: Rec) -> tuple[None, bool, bool]:
            # Turning it on starts afresh: counts an earlier version kept while on by default were never chosen.
            fresh = inst["off"] and not off
            inst["off"] = off
            if fresh:
                box.clear()
                box.update(empty_outbox())
            return None, True, fresh

        self._change(fn)
        if off:
            return (
                "Feedback mode is off: no usage counts are collected or sent. What was sent before is "
                "kept on our server until you run /sentrook feedback forget."
            )
        return (
            "Feedback mode is on: once a day the plugin sends usage counts, without message or file "
            "content. /sentrook feedback show shows the next upload."
        )

    def forget(self) -> str:
        """Empties the outbox, drops the install id, and asks the server to delete that id's records."""

        had_checks = False

        def fn(inst: Rec, _box: Rec) -> tuple[str | None, bool, bool]:
            nonlocal had_checks
            had_checks = any(self._cases_dir.glob("*.json")) if self._cases_dir.is_dir() else False
            iid = inst["install_id"]
            if iid and iid not in inst["forget"]:
                inst["forget"].append(iid)
            inst["install_id"] = None
            inst["last_profile"] = None
            # A name lookup in flight sees the new generation and drops its answers.
            inst["generation"] = inst["generation"] + 1
            self._outbox_file.unlink(missing_ok=True)
            shutil.rmtree(self._cases_dir, ignore_errors=True)
            return iid, True, False

        old = self._change(fn)
        # Under the names lock, after the generation is raised: a merge that checked the old generation has
        # finished writing, and any later one sees the new generation.
        with file_lock(self._names_file):
            self._names_file.unlink(missing_ok=True)
        left = self._send_forgets()
        if not old and not left:
            if had_checks:
                return "Deleted the checks waiting to be sent. Nothing else was stored for this install."
            return "Nothing was stored for this install. The local outbox is empty."
        if left:
            return (
                "Deleted the local outbox. The server could not be reached, so the request to delete "
                "what it holds for this install will be sent again with the next upload."
            )
        return (
            "Deleted the local outbox and what our server held for this install. A new install id is "
            "made at the next upload."
        )

    # ---- checks the owner sends (`/sentrook report`) ----------------------------------------------------------

    @property
    def _cases_dir(self) -> Path:
        return self.dir / "cases"

    def hold_case(self, text: str, now: datetime | None = None) -> str:
        """Keeps a check shown on the send screen for `report send <code>`; the code is its hash's start, so the
        bytes sent are the bytes shown."""
        now = now or self._now()
        code = hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]
        self._purge_cases(now)
        self._write(self._cases_dir / f"{code}.json", {"case": text, "at": _iso(now)})
        return code

    def held_case(self, code: str, now: datetime | None = None) -> str | None:
        if not _CASE_CODE.fullmatch(code):
            return None
        now = now or self._now()
        self._purge_cases(now)
        raw = self._read(self._cases_dir / f"{code}.json")
        text = raw.get("case")
        if (
            not isinstance(text, str)
            or hashlib.sha256(text.encode("utf-8")).hexdigest()[:8] != code
        ):
            return None
        return text

    def release_case(self, code: str) -> None:
        if _CASE_CODE.fullmatch(code):
            (self._cases_dir / f"{code}.json").unlink(missing_ok=True)

    def _purge_cases(self, now: datetime) -> None:
        try:
            files = list(self._cases_dir.glob("*.json"))
        except OSError:
            return
        for f in files:
            at = _parse_time(self._read(f).get("at"))
            if at is None or not timedelta(0) <= now - at < CASE_KEEP:
                f.unlink(missing_ok=True)
        # A write cut short leaves its temporary file; it holds a check too.
        for f in self._cases_dir.glob("*.tmp"):
            try:
                if now.timestamp() - f.stat().st_mtime >= CASE_KEEP.total_seconds():
                    f.unlink(missing_ok=True)
            except OSError:
                pass

    def send_case(self, text: str, now: datetime, notice_version: str) -> tuple[str | None, str]:
        """Uploads one check the owner agreed to send: (the server's case id, or "" when it gave none, "") or
        (None, why). Works with feedback off too: the owner asked for this one."""
        if len(text.encode("utf-8")) > MAX_CASE_BYTES:
            return None, "too_large"

        def fn(inst: Rec, _box: Rec) -> tuple[str, bool, bool]:
            if inst["install_id"] is None:
                inst["install_id"] = new_install_id()
                return inst["install_id"], True, False
            return inst["install_id"], False, False

        iid = self._change(fn)
        status, raw = self._request(
            "cases",
            {
                "format": CASE_UPLOAD_FORMAT,
                "install_id": iid,
                "consent": {"at": _iso(now), "notice_version": notice_version},
                "case": text,
            },
        )
        if not 200 <= status < 300:
            return (
                None,
                "the service could not be reached"
                if status == 0
                else f"the service answered {status}",
            )
        cid = _obj(raw).get("case_id")
        return (cid if isinstance(cid, str) and _CASE_ID.fullmatch(cid) else ""), ""

    def _request(self, path_part: str, payload: Rec) -> tuple[int, Any]:
        """(status, parsed body); (0, None) when nothing could be sent."""
        base = feedback_base(self._scan_url())
        if base is None:
            return 0, None
        try:
            headers = {
                "content-type": "application/json",
                "authorization": f"Bearer {self._token()}",
            }
            got = self._post(f"{base}/{path_part}", canonical(payload).encode("utf-8"), headers)
        except Exception as exc:  # noqa: BLE001 - an upload failure is retried the next day
            logger.warning("feedback %s failed: %s", path_part, exc)
            return 0, None
        return got if isinstance(got, tuple) else (got, None)

    def _send(self, path_part: str, payload: Rec) -> bool:
        status, _ = self._request(path_part, payload)
        return 200 <= status < 300

    def _send_forgets(self) -> int:
        owed = self.install()["forget"]
        done = [iid for iid in owed if self._send("forget", {"install_id": iid})]
        if done:

            def fn(inst: Rec, _box: Rec) -> tuple[None, bool, bool]:
                inst["forget"] = [i for i in inst["forget"] if i not in done]
                return None, True, False

            self._change(fn)
        return len(owed) - len(done)

    def upload(self, now: datetime | None = None) -> None:
        """Uploads if a day has passed since the last try. Never raises; one upload at a time."""
        if not self._uploading.acquire(blocking=False):
            return
        try:
            self._upload(now or self._now())
        except Exception as exc:  # noqa: BLE001
            logger.warning("feedback upload failed: %s", exc)
        finally:
            self._uploading.release()

    def maybe_upload(self) -> None:
        """Starts `upload` on a daemon thread, so a scan never waits for it. The thread runs in a copy of the caller's
        context, so it reads the host as the turn it was started from sees it (on Hermes, that turn's profile)."""
        context = contextvars.copy_context()
        threading.Thread(
            target=context.run, args=(self.upload,), name="sentrook-feedback", daemon=True
        ).start()

    def _upload(self, now: datetime) -> None:
        # Checks shown and never sent go after 7 days even if `report` is not run again.
        self._purge_cases(now)

        def due(inst: Rec, box: Rec) -> tuple[Rec | None, bool, bool]:
            last = _parse_time(inst["last_attempt"])
            if last is not None and now - last < UPLOAD_EVERY and now >= last:
                return None, False, False
            counts = not inst["off"] and bool(completed_days(box, now))
            # A forget still owed is sent with feedback off too: off stops counts, never a delete.
            if not counts and not inst["forget"]:
                return None, False, False
            inst["last_attempt"] = _iso(now)
            if counts and inst["install_id"] is None:
                inst["install_id"] = new_install_id()
            return dict(inst), True, False

        inst = self._change(due)
        if inst is None:
            return
        if inst["forget"]:
            self._send_forgets()
        if inst["off"]:
            return
        box = self.outbox()
        if not completed_days(box, now):
            return
        with_profile = self._profile_due(inst, now)
        profile, complete = self._profile(inst, now, True) if with_profile else (None, True)
        payload = body(self._ident(inst), box, now, self._notice_target_set(), profile)
        # A forget or off run from a command (another process, or another counter) since this upload began wins.
        current = self.install()
        if current["off"] or current["install_id"] != inst["install_id"]:
            return
        sent = self._send("counts", payload)

        def after(i: Rec, _box: Rec) -> tuple[bool, bool, bool]:
            if i["install_id"] != inst["install_id"]:
                # Forgotten while these counts were on the way: delete them again.
                if inst["install_id"] not in i["forget"]:
                    i["forget"].append(inst["install_id"])
                return True, True, False
            if sent and with_profile and complete:
                # A profile sent with names still unanswered is sent again with the next upload.
                i["last_profile"] = _iso(now)
                return False, True, False
            return False, False, False

        if self._change(after):
            self._send_forgets()


def _http_post(url: str, data: bytes, headers: dict[str, str]) -> tuple[int, Any]:
    from .auth import http_json

    status, parsed, _ = http_json(url, data=data, headers=headers, timeout=UPLOAD_TIMEOUT_S)
    return status, parsed
