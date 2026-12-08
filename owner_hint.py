"""The owner identity hint (`PlanIR.owner`), and the addresses the owner sets for it with `/sentrook me`.

An owner who says "assign it to me" or "email me the summary" may see the agent fill in their own name or address. The
request never spells that value out, so Sentrook would read a person the request never named. The hint tells the scanner
who the owner is, from the host's own record and the owner's own commands, never from what anyone wrote in a chat:

- on a turn whose sender is the owner (`intent.sender_of`), the sender's user id on that platform and the display name
  Hermes's gateway reports for that same sender (`intent.sender_name`), on a chat message only; an id under `MIN_ID_CHARS` is left out with its name, and a name
  under `MIN_NAME_CHARS`;
- on every scan, each address the owner set with `/sentrook me add <address> --confirm` (kept in
  `<hermes home>/sentrook/settings.json` under `me`).

Each handle goes as `sha256(<salt>:<normalized value>)` with a new random salt per scan, never the value itself: the
scanner hashes the call's argument values the same way, so it learns a handle only when the agent puts it in a call,
which is sent anyway. Mirrors the OpenClaw plugin's `ownerHint.ts`; both are checked against
`integrations/fixtures/owner-hint`.

`me` is owner-only (the owner check audits every attempt). Adding an address loosens Sentrook (a call that sends to it,
or assigns it, where the owner said "me" counts as naming the owner), so it needs `--confirm` after a warning, and the
change goes to the traffic log as a `settings` record without the address.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata
from datetime import UTC, datetime
from typing import Any

from .config import PluginConfig
from .owner_settings import _change, load

#: A display name or user id shorter than this (after normalizing) is not sent: too likely to equal an ordinary value.
MIN_NAME_CHARS = 3
MIN_ID_CHARS = 5
MAX_ADDRESSES = 10
#: An address as the owner types it: no spaces, 3 to 254 characters.
_ADDRESS = re.compile(r"[^\s]{3,254}")
_SPACE = re.compile(r"\s+")

#: (subcommand) -> the command as the owner types it, e.g. "/sentrook me".
Cmd = Any


def normalize(value: Any) -> str:
    """NFKC, whitespace runs to one space, trimmed, lowercased, then one leading `mailto:` and one leading `@` dropped."""
    s = _SPACE.sub(" ", unicodedata.normalize("NFKC", str(value))).strip().lower()
    if s.startswith("mailto:"):
        s = s[len("mailto:") :]
    if s.startswith("@"):
        s = s[1:]
    return s


def digest(salt: str, value: Any) -> str:
    return hashlib.sha256(f"{salt}:{normalize(value)}".encode()).hexdigest()


def hint(
    sender: dict[str, Any],
    user_id: str,
    display_name: str,
    addresses: list[str],
    *,
    salt: str | None = None,
) -> dict[str, Any] | None:
    """The `owner` block: the sender's own id and display name when the sender is the owner (the name only with an
    id), and the owner's set addresses; None when there is nothing to send. `salt` is for tests."""
    pairs: list[tuple[str, str]] = []
    if sender.get("relation") == "owner" and len(normalize(user_id)) >= MIN_ID_CHARS:
        pairs.append(("user_id", user_id))
        if display_name and len(normalize(display_name)) >= MIN_NAME_CHARS:
            pairs.append(("display_name", display_name))
    pairs += [("address", a) for a in addresses]
    seen: set[tuple[str, str]] = set()
    kept: list[tuple[str, str]] = []
    for kind, value in pairs:
        key = (kind, normalize(value))
        if key[1] and key not in seen:
            seen.add(key)
            kept.append((kind, value))
    if not kept:
        return None
    s = salt or secrets.token_hex(16)
    return {"salt": s, "handles": [{"kind": k, "digest": digest(s, v)} for k, v in kept]}


# ---- the addresses the owner sets -------------------------------------------------------------------------------


def _stored(data: dict[str, Any] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in (data or {}).get("me") or []:
        a = e.get("address") if isinstance(e, dict) else None
        if isinstance(a, str) and _ADDRESS.fullmatch(a) and all(o["address"] != a for o in out):
            out.append(e)
    return out[:MAX_ADDRESSES]


def addresses_of(cfg: PluginConfig) -> list[str]:
    """The addresses the owner set with `me add`; none when the settings file cannot be read."""
    return [e["address"] for e in _stored(load(cfg.state_dir))]


def _clean(s: Any, cap: int = 60) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(s))[:cap]


def usage(cmd: Cmd) -> str:
    c = cmd("me")
    return f"usage: {c}, {c} add <address> [--confirm] or {c} remove <address>"


WHAT_IS_SENT = (
    'So that a call which puts you where you said "me" (assign it to me, email me, invite me) is not read as naming '
    "someone else, Sentrook sends who you are with each scan: on your own messages, your user id and display name on "
    "that platform as Hermes reports them, and on every scan the addresses you set here. Each goes as a salted hash, "
    "never as the value, and the scanner only matches it against the call's own arguments."
)


def _list(cfg: PluginConfig, cmd: Cmd) -> str:
    data = load(cfg.state_dir)
    if data is None:
        return f"The settings file {cfg.state_dir / 'settings.json'} could not be read, so no address is sent."
    entries = _stored(data)
    lines = [WHAT_IS_SENT]
    if entries:
        lines.append("Your addresses: " + ", ".join(_clean(e["address"]) for e in entries) + ".")
    else:
        lines.append(
            f"Your addresses: none set. To add your email address or another account of yours: "
            f"{cmd('me')} add <address> --confirm"
        )
    return "\n".join(lines)


def _warning(address: str, cmd: Cmd) -> str:
    return (
        f'Sentrook will treat {address} as yours: where you say "me", a call that sends to it, assigns it or '
        "invites it counts as naming you, so it asks less. Add only an address you own, and never one the agent or "
        f"someone in a chat gave you. To add it: {cmd('me')} add {address} --confirm"
    )


def run_me(
    cfg: PluginConfig, rest: str, by: dict[str, Any], now: datetime, cmd: Cmd
) -> tuple[str, dict[str, Any] | None]:
    """`me [list] | add <address> [--confirm] | remove <address>`: the reply and the change record for the traffic
    log (never the address), or None when nothing changed."""
    words = rest.split()
    confirm = "--confirm" in words
    words = [w for w in words if w != "--confirm"]
    for w in words:
        if w.startswith("--"):
            return f"Unknown option {_clean(w, 40)}.\n{usage(cmd)}", None
    op = words[0].lower() if words else "list"
    if op == "list" and len(words) <= 1:
        return _list(cfg, cmd), None
    if op not in ("add", "remove") or len(words) != 2:
        return usage(cmd), None
    address = words[1]
    if not _ADDRESS.fullmatch(address) or not address.isprintable():
        return (
            f'"{_clean(address)}" is not an address: give it without spaces, 3 to 254 characters.',
            None,
        )
    key = normalize(address)

    if op == "remove":

        def drop(data: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
            items = data.get("me") if isinstance(data.get("me"), list) else []
            kept = [
                e
                for e in items
                if not (isinstance(e, dict) and normalize(e.get("address", "")) == key)
            ]
            if len(kept) == len(items):
                return f"{_clean(address)} was not set. Nothing was changed.", None
            data["me"] = kept
            return f"Removed {_clean(address)}: it is no longer sent as yours.", {"op": "me_remove"}

        return _change(cfg.state_dir, drop)

    if not confirm:
        return _warning(_clean(address), cmd), None

    def add(data: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        items = data.get("me") if isinstance(data.get("me"), list) else []
        if any(isinstance(e, dict) and normalize(e.get("address", "")) == key for e in items):
            return f"{_clean(address)} is already set. Nothing was changed.", None
        if len(_stored({"me": items})) >= MAX_ADDRESSES:
            return f"At most {MAX_ADDRESSES} addresses can be set; remove one first.", None
        data["me"] = [*items, {"address": address, "set_at": _show(now), "set_by": by}]
        return (
            f"Added {_clean(address)}: Sentrook sends it, hashed, as yours. To undo: {cmd('me')} remove "
            f"{_clean(address)}",
            {"op": "me_add"},
        )

    return _change(cfg.state_dir, add)


def _show(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
