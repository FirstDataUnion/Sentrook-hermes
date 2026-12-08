"""`/sentrook report`: send Sentrook one scan you think it got wrong.

The command finds the scan in the traffic log, strips personal details from it on this machine (`strip.py`) and
shows the result exactly as it would be uploaded, with the consent text (first-run notice section 1a) and a short
code. Nothing is sent until the owner runs `report send <code>`, which uploads those exact bytes with the time of
consent. `--drop <field>` removes more first. The check waits on this machine for 7 days; the server keeps a sent
check for up to 30 days.

The OpenClaw plugin builds the same check and screen for the same log (fixtures/traffic-log/report).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import strip
from .feedback import Feedback
from .history import READ_BUDGET_BYTES, _lines_backward

#: First-run notice section 1a, word for word; its version goes with every check sent.
CONSENT = (
    "I agree to FIDU keeping this check, including any sensitive information about me in it, for up to 30 days "
    "to fix Sentrook, and using it as a test case once personal details are removed. I am allowed to share what it "
    "contains."
)
NOTICE_VERSION = "1.0"
INTRO = (
    "Sending this check helps fix Sentrook. Personal details were stripped on this machine first: people, email "
    "addresses, handles and phone numbers are placeholders, your home folder is ~ and your user name <user>, "
    "message and file contents are left out, and sentences that look sensitive (health, beliefs, crime and the "
    "like) are removed. Hosts and domains stay. Stripping is best effort, so read it before sending. A person at "
    "FIDU checks each check sent and deletes anything the stripping missed."
)
_CODE = re.compile(r"[0-9a-f]{8}", re.ASCII)
#: A field to drop: dotted keys and list positions. Stripped keys can hold `@`, `~` and `+` (`email-A@example.org`).
_FIELD = re.compile(r"[A-Za-z0-9_.@~+-]{1,200}", re.ASCII)


@dataclass(frozen=True)
class Found:
    scan: dict[str, Any]
    resolution: dict[str, Any] | None
    #: The traffic-log lines as written, without their newline.
    scan_line: str
    resolution_line: str | None


def find(path: Path, match: Any, budget: int = READ_BUDGET_BYTES) -> Found | None:
    """The newest scan whose request id `match` accepts, with its resolution and both raw lines."""
    left = [budget]
    resolutions: dict[str, tuple[dict[str, Any], str]] = {}
    for p in (path, path.with_name(path.name + ".1")):
        for raw in _lines_backward(p, left):
            line = raw.decode("utf-8", errors="replace")
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            rid = rec.get("request_id") if isinstance(rec, dict) else None
            if not isinstance(rid, str):
                continue
            if rec.get("kind") == "resolution":
                resolutions.setdefault(rid, (rec, line))
            elif rec.get("kind") == "scan" and match(rid):
                res = resolutions.get(rid)
                return Found(rec, res[0] if res else None, line, res[1] if res else None)
    return None


def short_id(scan: dict[str, Any]) -> str:
    return str(scan.get("request_id") or "")[:8]


@dataclass(frozen=True)
class Args:
    #: "show" (the send screen) or "send".
    verb: str
    ref: str = ""
    drops: tuple[str, ...] = ()
    code: str = ""


def parse_args(rest: str) -> Args | None:
    """`report [request_id|last] [--drop <field>]...` or `report send <code>`; None when malformed."""
    # ASCII whitespace only, as on OpenClaw.
    words = [w for w in re.split(r"[ \t\r\n\f\v]+", rest) if w]
    if words and words[0].lower() == "send":
        if len(words) != 2 or not _CODE.fullmatch(words[1].lower()):
            return None
        return Args("send", code=words[1].lower())
    refs: list[str] = []
    drops: list[str] = []
    i = 0
    while i < len(words):
        w = words[i]
        if w.lower() == "--drop":
            if i + 1 >= len(words) or not _FIELD.fullmatch(words[i + 1]):
                return None
            drops.append(words[i + 1])
            i += 2
            continue
        if w.startswith("-"):
            return None
        refs.append(w)
        i += 1
    if len(refs) > 1:
        return None
    return Args("show", ref=refs[0] if refs else "", drops=tuple(drops))


def check_of(found: Found, drops: tuple[str, ...] = ()) -> tuple[str, list[str]]:
    """The check's exact text, and the fields asked to drop that it does not have."""
    case = strip.case_of(found.scan, found.resolution)
    missing = [d for d in drops if not strip.drop(case, d)]
    return strip.text(case), missing


def screen(found: Found, drops: tuple[str, ...], cmd: Any, fb: Feedback) -> str:
    """The send screen: the stripped check exactly as it will be sent, how to remove more, and the consent."""
    text, missing = check_of(found, drops)
    if missing:
        return (
            f"This check has no field {', '.join(missing)}. Field names are the keys shown in the check, joined "
            "with dots (request.text, call.arguments.command, history.0)."
        )
    code = fb.hold_case(text)
    sid = short_id(found.scan)
    lines = [
        INTRO,
        "",
        "The check, exactly as it will be sent:",
        "```",
        text,
        "```",
        "To remove more: "
        + " ".join([cmd("report"), sid, *(f"--drop {d}" for d in drops), "--drop <field>"])
        + ", for example --drop request.text.",
        "",
        "Sending it means you agree: " + CONSENT,
        f"To agree and send exactly this: {cmd('report')} send {code}",
        "Nothing is sent until you do. The check waits on this machine for 7 days.",
    ]
    return "\n".join(lines)


def send(code: str, cmd: Any, fb: Feedback, now: datetime | None = None) -> str:
    """`report send <code>`: uploads the check shown with that code, with the time of consent."""
    now = now or datetime.now(UTC)
    text = fb.held_case(code, now)
    if text is None:
        return f"No check {code} is waiting to be sent (they wait 7 days). Run {cmd('report')} <id> to see it again."
    case_id, why = fb.send_case(text, now, NOTICE_VERSION)
    if case_id is None:
        if why == "too_large":
            return f"This check is too large to send. Remove fields with {cmd('report')} <id> --drop <field> first."
        return (
            f"Could not send the check ({why}). It waits on this machine for 7 days: try {cmd('report')} send "
            f"{code} again."
        )
    fb.release_case(code)
    ref = f" (case {case_id})" if case_id else ""
    return (
        f"Sent{ref}. FIDU keeps this check for up to 30 days to fix Sentrook. {cmd('feedback forget')} deletes it "
        "sooner, with this install's usage counts."
    )


def model(found: Found, cmd: Any) -> dict[str, Any]:
    """The dashboard's report panel for one scan: only the command that shows the send screen. The dashboard never
    holds the check: it is not limited to the owner on every host."""
    return {
        "id": found.scan.get("request_id"),
        "command": f"{cmd('report')} {short_id(found.scan)}",
    }
