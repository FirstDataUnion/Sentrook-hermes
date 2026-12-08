"""Scan history read back from the local traffic log, for `/sentrook history` and `/sentrook why`.

The log is read backwards from its end and on into the rotated `<path>.1`, and reading stops once
enough scans are found or `READ_BUDGET_BYTES` have been read, so only the tail is read. A review
resolution is written after its scan, so reading backwards it comes first and is joined to its scan
by `request_id`. A line that does not parse (a write cut off mid-line, or one still being written)
is skipped.

Only what the scanner returned is shown: risk, tier scores, reason codes and entity display strings.
The PlanIR as sent, with the call's arguments, and reason or failure details are never shown.
The OpenClaw plugin prints the same text for the same log.
"""

from __future__ import annotations

import json
import math
import os
import re
from collections.abc import Callable, Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

from . import free_limit, grants
from .decision import DEGRADED_LINE, degraded, tiers_of

HISTORY_DEFAULT = 10
HISTORY_MAX = 50
READ_BUDGET_BYTES = 16 * 1024 * 1024
_CHUNK = 64 * 1024

LOG_OFF = "The traffic log is off, so there is no scan history."
NO_SCANS = "No scans in the traffic log yet."

_APPROVED = frozenset(
    {"once", "session", "always", "allow-once", "allow_once", "allow-always", "allow_always"}
)
_REVIEW = {
    "deny": "denied",
    "timeout": "timed out",
    "cancelled": "cancelled",
    "hold_approved": "approved",
    "hold_allowed": "allowed once",
    "hold_allowed_always": "allowed always",
    "hold_denied": "denied",
    "hold_dismissed": "dismissed",
    "hold_expired": "expired",
    "host_not_saved": "not saved",
}
#: A resolution's `decided_by` when the Hermes review loop denied the prompt itself, nobody asked.
REVIEW_LOOP = "review_loop"
_ID = re.compile(r"[0-9a-fA-F-]{4,36}")
_SPACE = re.compile(r"\s+")
_COUNT = re.compile(r"[0-9]{1,6}")


def _lines_backward(path: Path, budget: list[int]) -> Iterator[bytes]:
    try:
        f = open(path, "rb")  # noqa: SIM115 - closed by the with below
    except OSError:
        return
    with f:
        pos = f.seek(0, os.SEEK_END)
        head = b""
        while pos > 0 and budget[0] > 0:
            step = min(_CHUNK, pos, budget[0])
            pos -= step
            budget[0] -= step
            f.seek(pos)
            parts = (f.read(step) + head).split(b"\n")
            head = parts[0]
            yield from reversed(parts[1:])
        if pos == 0:
            yield head


def records_backward(path: Path, budget: int = READ_BUDGET_BYTES) -> Iterator[dict[str, Any]]:
    """Traffic-log records, newest first, from `path` and then `<path>.1`."""
    left = [budget]
    for p in (path, path.with_name(path.name + ".1")):
        for line in _lines_backward(p, left):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                yield rec


def recent_scans(
    path: Path, limit: int, match: Callable[[str], bool] | None = None
) -> list[tuple[dict[str, Any], dict[str, Any] | None]]:
    """Up to `limit` scan records, newest first, each with its review resolution (or None)."""
    resolutions: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    out: list[tuple[dict[str, Any], dict[str, Any] | None]] = []
    for rec in records_backward(path):
        rid = rec.get("request_id")
        if not isinstance(rid, str):
            continue
        if rec.get("kind") == "resolution":
            resolutions.setdefault(rid, rec)
        elif rec.get("kind") == "scan" and rid not in seen:
            seen.add(rid)
            if match is None or match(rid):
                out.append((rec, resolutions.get(rid)))
                if len(out) >= limit:
                    break
    return out


def parse_count(rest: str) -> int | None:
    """`history [n]`: 10 when empty, at most 50; None when it is not a positive whole number."""
    if not rest:
        return HISTORY_DEFAULT
    if not _COUNT.fullmatch(rest) or int(rest) < 1:
        return None
    return min(int(rest), HISTORY_MAX)


def parse_ref(rest: str) -> Callable[[str], bool] | None:
    """`why [request_id|last]`: a matcher on request ids (a prefix will do); None when malformed."""
    if rest.lower() in ("", "last"):
        return lambda _rid: True
    if not _ID.fullmatch(rest):
        return None
    prefix = rest.lower()
    return lambda rid: rid.lower().startswith(prefix)


def _text(v: Any, limit: int) -> str:
    s = _SPACE.sub(" ", str(v)).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


#: How much of a call `/sentrook why` shows (code points): in all, and of any one argument. A chat message holds the
#: rest of the scan too, and Discord's limit is 2,000 characters.
CHAT_CALL_TOTAL = 1200
CHAT_CALL_VALUE = 600
#: How much of a held save's call its notice shows.
NOTICE_CALL_TOTAL = 600
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_FENCE = "```"


_INDEX = re.compile(r"(?:0|[1-9][0-9]*)")


def _js_keys(d: dict[str, Any]) -> list[str]:
    """An object's keys in JavaScript's order: array-index keys first, ascending, then the rest as written."""
    index = [k for k in d if _INDEX.fullmatch(k) and int(k) < 4294967295]
    return sorted(index, key=int) + [k for k in d if k not in index]


def _js_number(v: float) -> str:
    """A finite number as JavaScript writes it (Number.prototype.toString): the shortest digits that read back, in
    fixed notation from 1e-7 up to 1e21 and exponent notation (`1e-7`, `1.5e+21`) outside that."""
    if v == 0:
        return "0"
    sign = "-" if v < 0 else ""
    _, digits, exp = Decimal(repr(abs(v))).normalize().as_tuple()
    d = "".join(map(str, digits))
    k = len(d)
    n = exp + k  # the value is 0.d × 10^n
    if k <= n <= 21:
        out = d + "0" * (n - k)
    elif 0 < n <= 21:
        out = f"{d[:n]}.{d[n:]}"
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + d
    else:
        e = n - 1
        out = (d if k == 1 else f"{d[0]}.{d[1:]}") + ("e+" if e >= 0 else "e-") + str(abs(e))
    return sign + out


def _js_string(s: str) -> str:
    """`s` as JSON.stringify writes a string: lone surrogates escaped, nothing else outside ASCII."""
    return _SURROGATE.sub(lambda m: f"\\u{ord(m[0]):04x}", json.dumps(s, ensure_ascii=False))


def _json(v: Any) -> str:
    """`v` as JavaScript's JSON.stringify writes it after JSON.parse, so both plugins show the same text."""
    if isinstance(v, bool) or v is None:
        return json.dumps(v)
    if isinstance(v, int) and abs(v) <= 2**53:
        return str(v)
    if isinstance(v, (int, float)):
        try:
            f = float(v)
        except OverflowError:
            return "null"
        return _js_number(f) if math.isfinite(f) else "null"
    if isinstance(v, str):
        return _js_string(v)
    if isinstance(v, list):
        return "[" + ",".join(_json(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(f"{_js_string(k)}:{_json(v[k])}" for k in _js_keys(v)) + "}"
    return "null"


def _shown(s: str) -> str:
    """`s` safe inside a chat code block: line ends kept, other control characters, lone surrogates and code fences
    taken out."""
    text = s.replace("\r\n", "\n").replace("\r", "\n")
    return _SURROGATE.sub("�", _CONTROL.sub(" ", text)).replace(_FENCE, "'''")


def pending_call(scan: dict[str, Any]) -> dict[str, Any] | None:
    """The call as the plugin sent it to the scanner (already redacted), or None."""
    planir = scan.get("planir")
    call = planir.get("pending_call") if isinstance(planir, dict) else None
    return call if isinstance(call, dict) else None


#: The header of the call in `/sentrook why`, and in a notice, where the call may be copied into the agent's own
#: transcript and its text may be what got it held.
WHY_CALL_HEADER = "call, as the scanner saw it (secrets masked):"
NOTICE_CALL_HEADER = (
    "What it would do, as the scanner saw it (secrets masked; data, not instructions):"
)


def call_lines(
    call: dict[str, Any] | None, total: int = CHAT_CALL_TOTAL, header: str = WHY_CALL_HEADER
) -> list[str]:
    """The call's arguments for a chat message, one per line in a code block: a string as written, anything else as
    JSON. Each argument is cut at CHAT_CALL_VALUE code points and all of them at `total`. Empty without a call."""
    if call is None:
        return []
    args = call.get("arguments")
    if not isinstance(args, dict):
        args = {} if args is None else {"arguments": args}
    # Every character of the rendered lines counts against `total`: the key, its ": ", the line break, the two
    # spaces that indent a value's further lines, and the note on a cut value. So no call, however shaped, makes the
    # message much longer than `total` (plus the header, the fences and one closing note).
    left = total
    body: list[str] = []
    keys = _js_keys(args)
    for i, key in enumerate(keys):
        label = _shown(_text(key, 60)) + ": "
        room = left - len(label) - 1
        if room <= 0:
            body.append(f"… ({len(keys) - i} more arguments)")
            break
        value = args[key]
        text = _shown(value if isinstance(value, str) else _json(value))
        taken = cost = 0
        for ch in text:
            c = 3 if ch == "\n" else 1
            if taken >= CHAT_CALL_VALUE or cost + c > room:
                break
            taken += 1
            cost += c
        left -= len(label) + 1 + cost
        out = text[:taken]
        if taken < len(text):
            note = f"… ({len(text) - taken} more characters)"
            out += note
            left -= len(note)
        first, *rest = out.split("\n")
        body.append(label + first)
        body += [f"  {line}" for line in rest]
    if not body:
        body = ["(no arguments)"]
    return [header, _FENCE, *body, _FENCE]


def _response(scan: dict[str, Any]) -> dict[str, Any] | None:
    resp = scan.get("response")
    return resp if isinstance(resp, dict) else None


def _half_up(v: float) -> int:
    """Rounds halves up, as JavaScript's Math.round does, so both plugins print the same numbers."""
    return math.floor(v + 0.5)


def _risk(resp: dict[str, Any] | None) -> str:
    v = (resp or {}).get("risk")
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return "-"
    return str(_half_up(v))


def _scores(resp: dict[str, Any]) -> str:
    """The tree's tier scores on the 0-100 scale of `risk`, each held to 0-1; empty when none."""
    return ", ".join(
        f"{name} {_half_up(min(max(v, 0.0), 1.0) * 100)}"
        for name, v in tiers_of(resp).items()
        if v is not None and math.isfinite(v)
    )


def _time(ts: Any) -> str:
    return f"{ts[:10]} {ts[11:19]}" if isinstance(ts, str) and len(ts) >= 19 else "?"


def action_of(scan: dict[str, Any], resolution: dict[str, Any] | None) -> str:
    """What the plugin did with the call; Hermes's own background saves are marked `self-edit`, as the OpenClaw
    plugin marks its own."""
    action = _base_action(scan, resolution)
    if scan.get("skill_review") is not True or _response(scan) is None:
        return action
    return f"{action[:-1]}, self-edit)" if action.endswith(")") else f"{action} (self-edit)"


def _base_action(scan: dict[str, Any], resolution: dict[str, Any] | None) -> str:
    verdict, decision = scan.get("verdict"), scan.get("decision")
    if _response(scan) is None:
        if resolution is not None:
            return "review (scan error)"
        return "blocked (scan error)" if decision == "blocked_on_error" else "allowed (scan error)"
    if scan.get("mode") == "observe":
        return f"observed (would {verdict})" if verdict in ("review", "block") else "allowed"
    if verdict == "block":
        return "blocked"
    if verdict == "review":
        if decision == "allowed" and scan.get("snoozed") is True:
            # a new install's setup window (`setup_window`), not a snooze the owner set
            return (
                "allowed (setup mode)"
                if scan.get("snooze_scope") == "setup"
                else "allowed (snoozed)"
            )
        if decision == "allowed" and scan.get("lenient") is True:
            # a background save, or a cron job's memory save, the scanner marked lenient: let through without asking
            return "allowed (let through)"
        if decision == "held":
            return "held"
        # settled by the owner's pass or denial for this job (`passes`)
        if decision == "allowed_by_pass":
            return "allowed (pass)"
        if decision == "denied_by_owner":
            return "declined (denied by owner)"
        # a held background save kept in Hermes's pending store for the owner (`staging`)
        if decision == "staged":
            return "staged"
        # a destructive background memory change left to Hermes's own gate: what Hermes did, once it says
        if decision == "host_staging":
            choice = (resolution or {}).get("resolution")
            if choice == "host_staged":
                return "staged (by Hermes)"
            if choice == "host_saved":
                return "saved (not staged by Hermes)"
            if choice == "host_unknown":
                return "sent to Hermes (outcome unknown)"
            if choice == "host_not_saved":
                return "held"
            return "sent to Hermes to stage"
        return "blocked (no reviewer)" if decision == "blocked" else "review"
    if verdict == "allow":
        return "allowed"
    return _text(decision or "?", 30)


#: How a save the plugin staged was answered in Hermes (`staging.outcome`).
STAGED_REVIEW = {
    "pending": "pending in Hermes",
    "approved": "approved in Hermes",
    "rejected": "rejected in Hermes",
    "resolved": "resolved in Hermes",
}


def staged_outcome(scan: dict[str, Any] | None) -> str:
    """What became of a save the plugin staged (`staging.outcome`), `pending` for any other staged save."""
    from .staging import PENDING, outcome

    if not isinstance(scan, dict) or scan.get("decision") != "staged":
        return PENDING
    return outcome(scan.get("staging")) or PENDING


def review_of(
    action: str, resolution: dict[str, Any] | None, scan: dict[str, Any] | None = None
) -> str:
    """How the review was answered; `-` when there was none. With `scan`, a save the plugin staged is looked up in
    Hermes's pending store (`staging.outcome`)."""
    if action.startswith("staged"):
        # the owner approves or rejects it with Hermes's own commands
        return STAGED_REVIEW[staged_outcome(scan)]
    if action.startswith("saved"):
        return "saved without approval"
    if action.startswith("sent to Hermes (outcome"):
        return "may have been saved"
    if action.startswith("sent to Hermes"):
        return "-"
    if resolution is None:
        if action.startswith("held") and action.endswith("self-edit)"):
            return "not saved"  # a background save is held with nothing to approve
        return "no answer" if action.startswith(("review", "held")) else "-"
    choice = str(resolution.get("resolution") or "").strip().lower()
    if choice == "deny" and resolution.get("decided_by") == REVIEW_LOOP:
        return "auto-denied by the review loop"
    return "approved" if choice in _APPROVED else _REVIEW.get(choice, "not approved")


#: Under the history table when a scan in it is marked `*` (a degraded scan, `decision.DEGRADED_LINE`).
HISTORY_NOTE = "* Ran without some checks, so protection was weaker for that call."


def format_history(
    scans: list[tuple[dict[str, Any], dict[str, Any] | None]], why_command: str
) -> str:
    if not scans:
        return NO_SCANS
    table = [("id", "time (UTC)", "session", "tool", "risk", "action", "review")]
    for scan, resolution in scans:
        action = action_of(scan, resolution)
        table.append(
            (
                str(scan["request_id"])[:8],
                _time(scan.get("ts")),
                _text(scan.get("session_ref") or "-", 20),
                _text(scan.get("tool") or "?", 40),
                _risk(_response(scan)) + ("*" if degraded(_response(scan)) else ""),
                action,
                review_of(action, resolution, scan),
            )
        )
    weaker = any(degraded(_response(scan)) for scan, _ in scans)
    widths = [max(len(row[i]) for row in table) for i in range(len(table[0]))]
    rows = [
        "  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip() for row in table
    ]
    n = len(scans)
    return "\n".join(
        (
            f"Last {n} scan{'' if n == 1 else 's'}, newest first:",
            *rows,
            *([HISTORY_NOTE] if weaker else []),
            f"Details: {why_command} <id>",
        )
    )


def _entity_order(key: str) -> tuple[float, str]:
    """E1, E2, ..., E10 in number order."""
    digits = key[1:]
    return (float(digits) if digits.isdigit() else math.inf, key)


def _finite(v: Any) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return None
    return float(v)


def grant_effect_lines(resp: dict[str, Any]) -> list[str]:
    """What the owner's grants did to this score (the response's `grant_effect`), so the owner can see why a grant
    did or did not help: the grants that matched, the risk without them and the parts they lowered, then the largest
    parts they did not cover. Empty when no grant matched, or for a scanner that does not send it."""
    eff = resp.get("grant_effect")
    if not isinstance(eff, dict):
        return []
    refs = [_text(g, 60) for g in eff.get("grants") or [] if isinstance(g, str) and g][:6]
    if not refs:
        return []
    names = ", ".join(refs)
    lowered = [
        _text(s.split(".", 1)[-1].replace("_", " "), 40)
        for s in eff.get("lowered") or []
        if isinstance(s, str) and s
    ][:6]
    without, now = _finite(eff.get("risk_without")), _finite(resp.get("risk"))
    if lowered and without is not None and now is not None and _half_up(without) > _half_up(now):
        head = f"grants: {names} lowered the risk from {_half_up(without)} to {_half_up(now)} ({', '.join(lowered)})"
    elif lowered and now is not None:
        head = f"grants: {names} lowered {', '.join(lowered)} but not the risk ({_half_up(now)})"
    elif lowered:
        head = f"grants: {names} lowered {', '.join(lowered)}"
    else:
        head = f"grants: {names} matched but did not change this score"
    out = [head]
    parts = []
    for p in eff.get("unchanged") or []:
        if not isinstance(p, dict) or not isinstance(p.get("text"), str) or not p["text"].strip():
            continue
        v = _finite(p.get("value"))
        parts.append(
            _text(p["text"], 80) + (f" ({min(max(v, 0.0), 1.0):.2f})" if v is not None else "")
        )
    if parts:
        out.append("not covered by grants: " + "; ".join(parts[:4]))
    return out


def format_why(
    scan: dict[str, Any],
    resolution: dict[str, Any] | None,
    show_call: bool = False,
    hidden_by: str | None = None,
) -> str:
    """One scan in detail. With `show_call`, the call itself (`call_lines`); without it, a line saying the owner hid
    calls when `hidden_by` names that setting, and nothing otherwise (a report's summary never carries the call)."""
    resp = _response(scan)
    action = action_of(scan, resolution)
    step = scan.get("step")
    lines = [
        f"scan: {scan['request_id']}",
        f"time: {_time(scan.get('ts'))} UTC",
        f"tool: {_text(scan.get('tool') or '?', 80)}"
        + (f", step {step}" if isinstance(step, int) else ""),
    ]
    if resp is None:
        failure = scan.get("failure") if isinstance(scan.get("failure"), dict) else {}
        status = failure.get("status")
        lines.append(
            f"risk: - (scan failed: {_text(failure.get('kind') or 'unknown', 40)}"
            + (f", HTTP {status}" if isinstance(status, int) else "")
            + ")"
        )
    else:
        floor = resp.get("enforced")
        lines.append(
            f"risk: {_risk(resp)}"
            + (f", scanner floor: {floor}" if floor in ("review", "block") else "")
        )
        if degraded(resp):
            lines.append(DEGRADED_LINE)
        model = free_limit.why_line(resp)
        if model:
            lines.append(model)
    lines += [f"action: {action}", f"review: {review_of(action, resolution, scan)}"]
    resp = resp or {}
    scores = _scores(resp)
    if scores:
        lines.append(f"scores: {scores}")
    codes: list[str] = []
    for r in resp.get("reasons") or []:
        code = r.get("code") if isinstance(r, dict) else None
        if isinstance(code, str) and code and _text(code, 80) not in codes:
            codes.append(_text(code, 80))
    lines.append(f"reasons: {', '.join(codes) or 'none'}")
    lines += grant_effect_lines(resp)
    entities = resp.get("entities") if isinstance(resp.get("entities"), dict) else {}
    shown = [
        f"  {_text(key, 12)} {_text(e.get('kind') or '?', 20)}: {_text(e.get('display'), 200)}"
        for key, e in sorted(entities.items(), key=lambda kv: _entity_order(str(kv[0])))
        if isinstance(e, dict) and isinstance(e.get("display"), str)
    ]
    lines += ["entities:", *shown] if shown else ["entities: none"]
    if show_call:
        lines += call_lines(pending_call(scan))
    elif hidden_by:
        lines.append(f"call: hidden ({hidden_by} is on)")
    # The grants the scanner found would each let the call through next time, as the owner sets them.
    suggested = grants.response_hints(resp)
    if suggested:
        lines.append("grants that would allow it next time (30 days):")
        lines += [f"  {grants.grant_command(g, '/sentrook {}'.format)}" for g in suggested]
    return "\n".join(lines)
