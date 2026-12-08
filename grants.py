"""Grants and channel bindings set by command, kept in `<hermes home>/sentrook/grants.json`.

Grants and channel bindings in the plugin settings stay where they are: the commands list them as
read-only and never change them. A scan sends config grants, config bindings, then the file's live
grants and bindings, in that order, so adding by command never renumbers a config grant.

A grant set by command has the PlanIR grant fields (kind, pattern, scope, allows, granted_at) plus an
id, who set it (`set_by`: the owner basis, platform and hashed sender) and an optional `expires_at`.
Scope is `session` unless the owner asks for `persistent`; any other value is refused. A `credential` grant
(`NAME@host`: a key's environment name, or `PREFIX*`, and the host it is meant for, or `*.example.com`) is
`persistent` unless the owner asks for `session`: a key's home rarely changes. Its pattern is checked here as
Sentrook reads it, so a typo is refused at once rather than relieving nothing. A `destination` grant is checked the
same way (`config.destination_ok`): a wildcard that can reach a host or a mail domain may only be `*.` and one
registrable domain, so `*.com` or `*.co.uk` is refused, and one in the settings, or in the file from before, is
listed as too broad and never sent. A `provider` grant for a remote MCP server (`remote:<host>`) is held to the same
rule for its host (`config.provider_ok`): `remote:*.example.com` is taken, `remote:*.com` is refused.

A session grant is bound to one session: the one the command was sent from, or the one `--session`
names (a `session_ref` as `history` shows it). It stores that `session_ref`, the same hash a scan
of the session sends, and is sent only on scans of that session: not in cron jobs, subagents or
other chats. A session grant with no session (the command line without `--session`) is refused, and
one stored without a session is never sent. Persistent grants are sent on every scan. A settings
grant has no session to be bound to, so one with scope session, or with an unknown scope (read as
session), is never sent either; the listing, status, verify and the startup log name it. A scan sends a
session grant with its `session_ref` and a grant with an expiry with its `expires_at`, and Sentrook
checks both. An expired grant is not sent, and is dropped from the file on the next change or prune
(`Store.prune`). Other patterns are passed on as typed: Sentrook itself refuses patterns too broad to
relieve on.

A `folder` grant (`grant folder <dir> [--follow origin/main]`) trusts a folder the owner keeps as their own: a file
the agent reads from it while it is unchanged since then counts as the owner's own content, not outside text
(`folders`). It is `persistent` unless the owner asks for `session`. Setting it records what the folder holds; setting
it again for the same folder replaces it and records the folder afresh. It is only ever set by command or from the
setup list: a folder grant in the plugin settings is never sent, and a suggested grant is never a folder.

Every change is written to the traffic log as a `grants` record (none when the owner has turned the
traffic log off).
"""

from __future__ import annotations

import re
import secrets
import subprocess
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import folders
from .config import (
    PluginConfig,
    cloud_apex,
    credential_pattern_ok,
    destination_ok,
    grant_too_broad,
    host_form,
    mail_domain_pattern,
    parse_grants,
    provider_ok,
)
from .planir import binding_problem
from .store import Store, file_lock, grant_expired, read_time

KINDS = ("destination", "file", "provider", "repo", "credential", "folder")
#: Why the grant command refuses a destination `destination_ok` refuses; `{pattern}` is the pattern as typed.
TOO_BROAD = (
    "`{pattern}` is too broad for a destination grant: a wildcard may cover only one registrable domain "
    "(`*.example.com`), a channel's name (`discord:#ops-*`) or the name before an @ (`*@example.com`), never a "
    "suffix many owners share, such as `*.com` or `*.co.uk`."
)
#: Why the grant command refuses a provider `provider_ok` refuses; `{pattern}` is the pattern as typed.
PROVIDER_TOO_BROAD = (
    "`{pattern}` is too broad for a provider grant: a remote server's host may use a wildcard only as `*.` and "
    "one registrable domain (`remote:*.example.com`), never a suffix many owners share, such as `remote:*.com` "
    "or `remote:*.co.uk`."
)
#: What the grant command adds when it stores a destination or provider written as a URL or with a port as its host
#: (`config.host_form`); `{stored}` is the pattern stored.
HOST_FORM_NOTES = {
    "destination": (
        "Stored as `{stored}`, the host without its scheme or port: a destination grant covers a host on every port."
    ),
    "destination_bucket": (
        "Stored as `{stored}`, the host the bucket is served on: the grant covers copies into that bucket, and no "
        "other bucket."
    ),
    "provider": (
        "Stored as `{stored}`, the server's host without its scheme or port: a provider grant names a remote MCP "
        "server as `remote:` and its host."
    ),
}
#: Why the grant command refuses a pattern `config.host_form` refuses; `{typed}` is the pattern as typed and
#: `{write}` the one to write instead.
HOST_FORM_REFUSALS = {
    "destination_path": (
        "`{typed}` names more than a host: a destination grant covers every path on a host, so write the host "
        "alone, `{write}`."
    ),
    "destination_scheme": (
        "`{typed}` is not a destination Sentrook can match: a destination grant names a host such as "
        "`api.example.com`, a mail address or a chat channel."
    ),
    "provider_path": (
        "`{typed}` names more than a host: a provider grant names a remote MCP server by its host alone and covers "
        "every server on it, so write `{write}`."
    ),
    "provider_url": (
        "`{typed}` is not a remote MCP server Sentrook can match: write `remote:` and the server's host, such as "
        "`remote:mcp.example.com`."
    ),
}
#: Why the grant command refuses a credential grant on a shared cloud domain (`config.cloud_apex`); `{pattern}` is the
#: pattern as typed and `{apex}` the domain.
CLOUD_APEX = (
    "`{pattern}` names no API host: `{apex}` is shared by every service on that cloud, and a credential grant covers "
    "only the host it names. Name the service's API host instead, such as `ce.us-east-1.amazonaws.com` or "
    "`sheets.googleapis.com`, or a wildcard under your own name, such as `*.mybucket.s3.amazonaws.com`."
)
ALLOWS = ("read", "write", "edit", "delete", "exec")
SCOPES = ("session", "persistent")
SESSION_REF = re.compile(r"s_[0-9a-f]{12}")
MAX_PATTERN = 256
MAX_EXPIRY = timedelta(days=365)
_DURATION = re.compile(r"([0-9]{1,6})([mhd])")
_UNITS = {"m": "minutes", "h": "hours", "d": "days"}
#: Serialises read-modify-write of the file within this process; writes are atomic across processes.
_LOCK = threading.Lock()

#: (subcommand) -> the command as the owner types it, e.g. "/sentrook bind".
Cmd = Callable[[str], str]


def load(state_dir: Path) -> dict[str, Any] | None:
    """The file's contents; empty when there is no file, None when it cannot be read."""
    return Store(state_dir).load_grants()


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _show(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _clean(s: Any, cap: int = 200) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(s))[:cap]


def code(s: Any, cap: int = 200) -> str:
    """`s`, cleaned and capped, in a code span.

    Chat platforms that render a reply as Markdown (Telegram, Slack) show a pattern there as typed: outside one, two
    `*` turn the text between them into italics. A pattern holding backticks gets a longer fence, padded with spaces,
    as Markdown reads one. The OpenClaw plugin prints the same.
    """
    text = _clean(s, cap)
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    if longest == 0:
        return f"`{text}`"
    fence = "`" * (longest + 1)
    return f"{fence} {text} {fence}"


def expired(entry: dict[str, Any], now: datetime) -> bool:
    """Past its expiry. An expiry that cannot be read counts as past, so it never widens relief."""
    return grant_expired(entry, now)


def _file_grants(data: dict[str, Any] | None) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """(stored entry, PlanIR grant) for each usable entry, expired ones included."""
    out = []
    for raw in (data or {}).get("grants") or []:
        parsed = parse_grants([raw])
        if parsed:
            out.append((raw, parsed[0]))
    return out


def _file_bindings(data: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [
        b
        for b in (data or {}).get("bindings") or []
        if isinstance(b, dict) and isinstance(b.get("pattern"), str) and b["pattern"].strip()
    ]


def _bound(raw: dict[str, Any]) -> str | None:
    """The session a session grant set by command is bound to; None when it has none."""
    ref = raw.get("session_ref")
    return ref if isinstance(ref, str) and ref else None


def effective(
    cfg: PluginConfig, data: dict[str, Any] | None, now: datetime, session_ref: str
) -> list[dict[str, Any]]:
    """Every grant a scan of the session `session_ref` may send: persistent config grants, config
    bindings, then live file entries (a session grant only in its own session)."""
    out = [
        dict(g)
        for i, g in enumerate(cfg.grants)
        if g["scope"] == "persistent" and i not in cfg.unsent_grants
    ]
    out += [
        {"kind": "destination", "pattern": p, "scope": "persistent"} for p in cfg.channel_bindings
    ]
    for raw, g in _file_grants(data):
        if expired(raw, now) or (g["scope"] == "session" and _bound(raw) != session_ref):
            continue
        if g["kind"] == "folder":
            if not isinstance(raw.get("id"), str):
                continue
            # which manifest vouches for a read (`folders.attest`); never sent (`planir.relevant_grants`)
            g["_id"] = raw["id"]
        if g["scope"] == "session":
            g["session_ref"] = session_ref
        at = read_time(raw.get("expires_at"))
        if at is not None:
            g["expires_at"] = _iso(at)
        out.append(g)
    for b in _file_bindings(data):
        g = {"kind": "destination", "pattern": b["pattern"].strip(), "scope": "persistent"}
        if isinstance(b.get("granted_at"), str) and b["granted_at"].strip():
            g["granted_at"] = b["granted_at"].strip()
        out.append(g)
    return out


# ---- listing ------------------------------------------------------------------------------------------


def _set_by(entry: dict[str, Any]) -> list[str]:
    at = read_time(entry.get("granted_at"))
    by = entry.get("set_by") if isinstance(entry.get("set_by"), dict) else {}
    basis = [str(b) for b in by.get("basis") or [] if isinstance(b, str)]
    text = "set" + (f" {_show(at)}" if at else "") + (f" ({'+'.join(basis)})" if basis else "")
    return [_clean(text)] if text != "set" else []


def _table(header: tuple[str, ...], rows: list[tuple[str, ...]], cap: int = 40) -> list[str]:
    widths = [min(cap, max(len(r[i]) for r in [header, *rows])) for i in range(len(header) - 1)]
    return [
        "  ".join([*(c.ljust(w) for c, w in zip(r, widths, strict=False)), r[-1]]).rstrip()
        for r in [header, *rows]
    ]


def _session_of(raw: dict[str, Any], ref: str | None) -> str:
    bound = _bound(raw)
    if bound is None:
        return "no session, never sent"
    return "this session" if bound == ref else f"session {bound}"


def format_grants(
    cfg: PluginConfig,
    data: dict[str, Any] | None,
    now: datetime,
    cmd: Cmd,
    ref: str | None = None,
    state_dir: Path | None = None,
) -> str:
    """The grants in force, as seen from the session `ref` (None: no current session)."""
    rows = []
    for i, g in enumerate(cfg.grants):
        details = [f"allows {','.join(g['allows'])}"] if g.get("allows") else []
        details.append("config, read-only")
        if i in cfg.unsent_grants:
            details.append(f"{cfg.unsent_grants[i]}, never sent")
        rows.append((f"cfg-{i + 1}", g["kind"], g["scope"], g["pattern"], "; ".join(details)))
    file_rows = _file_grants(data)
    for raw, g in file_rows:
        details = [_session_of(raw, ref)] if g["scope"] == "session" else []
        if grant_too_broad(g["kind"], g["pattern"]):
            details.append("too broad, never sent")
        if g.get("allows"):
            details.append(f"allows {','.join(g['allows'])}")
        if g["kind"] == "folder" and state_dir is not None and isinstance(raw.get("id"), str):
            details.append(folders.describe(folders.load(state_dir, raw["id"])))
        if "expires_at" in raw:
            at = read_time(raw["expires_at"])
            past = expired(raw, now)
            details.append(f"{'expired' if past else 'expires'} {_show(at) if at else '?'}")
        rows.append(
            (
                str(raw.get("id") or "-"),
                g["kind"],
                g["scope"],
                g["pattern"],
                "; ".join(details + _set_by(raw)),
            )
        )
    rows = [tuple(_clean(c) for c in r) for r in rows]
    rows = [(*r[:3], code(r[3]), *r[4:]) for r in rows]
    lines = [f"Grants: {len(cfg.grants)} in config, {len(file_rows)} by command"]
    if data is None:
        lines.append("The grants file could not be read, so no grants set by command apply.")
    if rows:
        lines += _table(("id", "kind", "scope", "pattern", "details"), rows)
    lines.append(
        f"Channel bindings: {len(cfg.channel_bindings)} in config, "
        f"{len(_file_bindings(data))} by command; see {cmd('bind')} list"
    )
    return "\n".join(lines)


def _with_problem(pattern: str, details: list[str]) -> str:
    """A binding's details, with why it can never apply when it cannot."""
    problem = binding_problem(pattern)
    return "; ".join(details + ([problem] if problem else []))


def format_bindings(cfg: PluginConfig, data: dict[str, Any] | None) -> str:
    rows = [(p, _with_problem(p, ["config, read-only"])) for p in cfg.channel_bindings]
    rows += [
        (b["pattern"].strip(), _with_problem(b["pattern"], _set_by(b)))
        for b in _file_bindings(data)
    ]
    rows = [(code(r[0]), _clean(r[1])) for r in rows]
    lines = [
        f"Channel bindings: {len(cfg.channel_bindings)} in config, "
        f"{len(_file_bindings(data))} by command"
    ]
    if data is None:
        lines.append("The grants file could not be read, so no bindings set by command apply.")
    if rows:
        lines += _table(("channel", "details"), rows)
    return "\n".join(lines)


def binding_problems_summary(cfg: PluginConfig) -> str:
    """The config bindings that can never apply and why, e.g. `ab (too short, never sent)`; "" when
    none."""
    return ", ".join(
        f"{_clean(p, 60)} ({why})" for p in cfg.channel_bindings if (why := binding_problem(p))
    )


def unsent_summary(cfg: PluginConfig) -> str:
    """The config grants that are never sent and why, e.g. `cfg-2 (no session)`; "" when none."""
    return ", ".join(f"cfg-{i + 1} ({_clean(why, 60)})" for i, why in cfg.unsent_grants.items())


def counts(cfg: PluginConfig, data: dict[str, Any] | None) -> tuple[str, str]:
    """The `grants:` and `channel bindings:` lines of status."""
    unsent = f" ({len(cfg.unsent_grants)} never sent)" if cfg.unsent_grants else ""
    return (
        f"{len(cfg.grants)} in config{unsent}, {len(_file_grants(data))} by command",
        f"{len(cfg.channel_bindings)} in config, {len(_file_bindings(data))} by command",
    )


# ---- changes ------------------------------------------------------------------------------------------


def grant_usage(cmd: Cmd) -> str:
    return (
        f"usage: {cmd('grant')} <kind> <pattern> [--persistent | --scope session|persistent] "
        "[--session <ref>] [--allows read,write] [--expires 12h]\n"
        "kind is destination, file, provider, repo (github.com/<owner>/<repo>), credential "
        "(NAME@host: the key and the host it is meant for) or folder (a folder of your own whose files count as "
        "yours while unchanged; --follow origin/main to follow that branch); --allows is for file grants; scope "
        "defaults to "
        "session: this session only, or the one --session names (a ref from "
        f"{cmd('history')}); cron jobs, subagents and other chats need --persistent. "
        "A credential or folder grant is persistent unless --scope session is given"
    )


def _no_session(cmd: Cmd) -> str:
    return (
        "There is no current session here, so a session grant cannot be bound to one; "
        f"give --session <ref> (from {cmd('history')}) or --persistent (with --expires to end it)."
    )


def parse_grant(rest: str, cmd: Cmd, notes: list[str] | None = None) -> dict[str, Any] | str:
    """The grant typed after `grant`, or the reason it is refused ("" for a plain usage error). When it stores a
    pattern other than the one typed for a reason the owner should hear (`HOST_FORM_NOTES`), says so in `notes`."""
    tokens = rest.split()
    pos: list[str] = []
    opts: dict[str, str] = {}
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if not tok.startswith("--"):
            pos.append(tok)
            continue
        name, eq, value = tok[2:].partition("=")
        if name == "persistent" and not eq:
            opts["scope"] = "persistent"
            continue
        if name not in ("scope", "session", "allows", "expires", "follow"):
            return f"Unknown option --{_clean(name, 40)}."
        if not eq:
            if i >= len(tokens):
                return f"--{name} needs a value."
            value = tokens[i]
            i += 1
        opts[name] = value
    if len(pos) != 2:
        return ""
    kind, pattern = pos[0].lower(), pos[1]
    if kind not in KINDS:
        return f'Unknown grant kind "{_clean(pos[0], 40)}": use destination, file, provider, repo, credential or folder.'
    if len(pattern) > MAX_PATTERN or not pattern.isprintable():
        return f"The pattern must be at most {MAX_PATTERN} printable characters."
    if kind == "credential":
        pattern = pattern.strip()
        name, _, host = pattern.partition("@")
        pattern = f"{name}@{host.lower().rstrip('.')}"
        if not credential_pattern_ok(pattern):
            return (
                f"{code(pos[1], 80)} is not a credential pattern: use `NAME@host`, such as "
                "`MY_SERVICE_TOKEN@api.myservice.example` (`NAME` may end in `*` after three or more "
                "characters, host may be `*.example.com`)."
            )
        if apex := cloud_apex(pattern):
            return CLOUD_APEX.replace("`{pattern}`", code(pos[1], 80)).replace(
                "`{apex}`", code(apex)
            )
    if kind == "destination" and not destination_ok(pattern):
        return TOO_BROAD.replace("`{pattern}`", code(pattern, 80))
    if kind == "provider" and not provider_ok(pattern):
        return PROVIDER_TOO_BROAD.replace("`{pattern}`", code(pattern, 80))
    if kind in ("destination", "provider"):
        form = host_form(kind, pattern)
        if form.refusal:
            return (
                HOST_FORM_REFUSALS[form.refusal]
                .replace("`{typed}`", code(pattern, 80))
                .replace("`{write}`", code(form.write, 80))
            )
        if form.pattern != pattern:
            if notes is not None:
                notes.append(
                    HOST_FORM_NOTES[form.note or kind].replace("`{stored}`", code(form.pattern))
                )
            pattern = form.pattern
    if kind == "destination":
        pattern = mail_domain_pattern(pattern)  # `@example.com`: any address at that domain
    if "follow" in opts:
        if kind != "folder":
            return "--follow applies to folder grants only."
        try:
            folders.parse_follow(opts["follow"])
        except folders.FolderError as exc:
            return str(exc)
    # a credential or folder grant is persistent unless the owner asks for a session (naming one with --session
    # asks too)
    default = (
        "persistent" if kind in ("credential", "folder") and "session" not in opts else "session"
    )
    scope = opts.get("scope", default)
    if scope not in SCOPES:
        return f'Unknown scope "{_clean(scope, 40)}": use session or persistent.'
    grant: dict[str, Any] = {"kind": kind, "pattern": pattern, "scope": scope}
    if "follow" in opts:
        grant["follow"] = opts["follow"].strip()
    if "session" in opts:
        if scope != "session":
            return "--session applies to session grants only."
        if not SESSION_REF.fullmatch(opts["session"]):
            return (
                f'Unknown session "{_clean(opts["session"], 40)}": '
                f"use a session ref (s_ and 12 hex digits) from {cmd('history')}."
            )
        grant["session_ref"] = opts["session"]
    if "allows" in opts:
        if kind != "file":
            return "--allows applies to file grants only."
        allows = [a.strip() for a in opts["allows"].split(",") if a.strip()]
        if not allows:
            return "--allows needs a value."
        for a in allows:
            if a not in ALLOWS:
                return f'Unknown allows value "{_clean(a, 40)}": use read, write, edit, delete or exec.'
        grant["allows"] = list(dict.fromkeys(allows))
    if "expires" in opts:
        m = _DURATION.fullmatch(opts["expires"])
        span = timedelta(**{_UNITS[m.group(2)]: int(m.group(1))}) if m else None
        if span is None or not timedelta(minutes=1) <= span <= MAX_EXPIRY:
            return (
                f'Unknown expiry "{_clean(opts["expires"], 40)}": '
                "use a number with m, h or d, from 1m to 365d."
            )
        grant["expires_in"] = span
    return grant


def _unreadable(state_dir: Path) -> str:
    return f"The grants file {state_dir / 'grants.json'} could not be read; fix or remove it first."


def _change(
    state_dir: Path,
    now: datetime,
    fn: Callable[[dict[str, Any]], tuple[str, dict[str, Any] | None]],
) -> tuple[str, dict[str, Any] | None]:
    """Read the file, apply `fn` (reply, change record or None), and write it back if it changed.
    A write also drops expired grants; `fn` still sees them, so revoking one works."""
    store = Store(state_dir)
    # The gateway (an approved hold) and the command line can change the file at the same time.
    with _LOCK, file_lock(state_dir / "grants.json"):
        data = store.load_grants()
        if data is None:
            return _unreadable(state_dir), None
        reply, record = fn(data)
        if record is not None:
            data["grants"] = [
                g for g in data["grants"] if not (isinstance(g, dict) and expired(g, now))
            ]
            store.save_grants(data)
        return reply, record


def record_folder(
    state_dir: Path, pattern: str, follow: str | None, now: datetime, home: str | None = None
) -> tuple[str, dict[str, Any]] | str:
    """The folder a folder grant names (its real path, ending in `/`) and the record of what it holds now
    (`folders.build`), or why it cannot be trusted."""
    try:
        real = folders.resolve(pattern, home=home or str(Path.home()), state_dir=state_dir)
        return real + "/", folders.build(real, follow=follow, now=now)
    except folders.FolderError as exc:
        return f"Not trusted: {exc}"
    except (OSError, subprocess.SubprocessError) as exc:
        return f"Not trusted: the folder could not be read ({_clean(exc, 120)})."


def _drop_folder(data: dict[str, Any], pattern: str) -> list[dict[str, Any]]:
    """Takes the folder grants on `pattern` out of `data` (a folder set again replaces them) and returns them."""
    gone = [
        g
        for g in data["grants"]
        if isinstance(g, dict) and g.get("kind") == "folder" and g.get("pattern") == pattern
    ]
    data["grants"] = [g for g in data["grants"] if not any(g is x for x in gone)]
    return gone


def add_grant(
    state_dir: Path,
    rest: str,
    ref: str | None,
    by: dict[str, Any],
    now: datetime,
    cmd: Cmd,
    home: str | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """`grant ...` from the session `ref` (None: no current session)."""
    notes: list[str] = []
    parsed = parse_grant(rest, cmd, notes)
    if isinstance(parsed, str):
        usage = grant_usage(cmd)
        return (f"{parsed}\n{usage}" if parsed else usage), None
    if parsed["scope"] == "session":
        parsed.setdefault("session_ref", ref)
        if parsed["session_ref"] is None:
            return _no_session(cmd), None
    manifest: dict[str, Any] | None = None
    if parsed["kind"] == "folder":
        got = record_folder(state_dir, parsed["pattern"], parsed.get("follow"), now, home)
        if isinstance(got, str):
            return got, None
        parsed["pattern"], manifest = got
    replaced: list[dict[str, Any]] = []

    def fn(data: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        if manifest is not None:
            replaced.extend(_drop_folder(data, parsed["pattern"]))
        taken = {g.get("id") for g in data["grants"] if isinstance(g, dict)}
        gid = f"gr-{secrets.token_hex(3)}"
        while gid in taken:
            gid = f"gr-{secrets.token_hex(3)}"
        if manifest is not None:
            folders.save(state_dir, gid, manifest)
        span = parsed.pop("expires_in", None)
        entry = {"id": gid, **parsed, "granted_at": _iso(now)}
        if span is not None:
            entry["expires_at"] = _iso(now + span)
        entry["set_by"] = by
        data["grants"].append(entry)
        if entry["scope"] != "session":
            details = [entry["scope"]]
        elif entry["session_ref"] == ref:
            details = ["this session only"]
        else:
            details = [f"session {entry['session_ref']} only"]
        if entry.get("allows"):
            details.append(f"allows {','.join(entry['allows'])}")
        if span is not None:
            details.append(f"expires {_show(now + span)}")
        if manifest is not None:
            details.append(folders.describe(manifest))
        if replaced:
            details.append(f"replaces {', '.join(str(g.get('id')) for g in replaced)}")
        reply = f"Granted {gid}: {entry['kind']} {code(entry['pattern'])} ({', '.join(details)})."
        if manifest is not None:
            reply += (
                " A file the agent reads from it counts as yours while it is unchanged; set it again after you "
                "change the folder"
                + (" (it follows the branch by itself)." if entry.get("follow") else ".")
            )
        if entry["scope"] == "session":
            reply += " Cron jobs, subagents and other chats need a --persistent grant (add --expires to end it)."
        for note in notes:
            reply += " " + note
        return reply, {"op": "grant", "entry": entry}

    reply, record = _change(state_dir, now, fn)
    if record is not None:
        for g in replaced:
            if isinstance(g.get("id"), str):
                folders.remove(state_dir, g["id"])
    return reply, record


def hint_grant(hint: Any, *, folder: bool = False) -> dict[str, Any] | None:
    """A suggested grant as the owner could have typed it: run through `parse_grant` with the same
    rules as `grant <kind> <pattern> --persistent [--allows ...]`, so a suggestion can never set more
    than the command could. Kind, pattern and allows only; the scope is always persistent and the
    expiry is the hold's. None when it is not one the command would accept."""
    if not isinstance(hint, dict):
        return None
    kind, pattern, allows = hint.get("kind"), hint.get("pattern"), hint.get("allows")
    if not isinstance(kind, str) or not isinstance(pattern, str):
        return None
    # Trusting a folder records what it holds: only the owner's command or the setup list (`folder`) sets one,
    # never a grant Sentrook suggested.
    is_folder = kind.strip().lower() == "folder"
    if is_folder and not folder:
        return None
    follow = hint.get("follow")
    if follow is not None and (not is_folder or not isinstance(follow, str) or not follow.strip()):
        return None
    words = [kind, pattern.strip(), "--persistent"]
    if follow is not None:
        words.append("--follow=" + follow.strip())
    if allows is not None:
        # Each one known verb, exactly: no spaces, commas or anything the command line would split.
        if not isinstance(allows, list) or not all(
            isinstance(a, str) and a in ALLOWS for a in allows
        ):
            return None
        words += ["--allows", ",".join(allows)]
    # One word each, as typed: a kind or pattern with spaces could not have been typed either.
    if any(not w or any(c.isspace() for c in w) for w in words[:2]):
        return None
    if any(any(c.isspace() for c in w) for w in words[3:]):
        return None
    parsed = parse_grant(" ".join(words), lambda sub: sub)
    if isinstance(parsed, str):
        return None
    return {k: v for k, v in parsed.items() if k in ("kind", "pattern", "allows", "follow")}


#: Days a suggested grant lasts when the owner sets it (by command, by approving a held call, or by approving a
#: review always).
HINT_DAYS = 30
#: Sender bases that put a message in a room others can write to.
_SHARED_BASIS = frozenset({"group_chat", "host_open_access"})


def response_hints(resp: Any, review_at: float | None = None) -> list[dict[str, Any]]:
    """The scan response's suggested grants (`grant_hints`) that the grant command would accept, as `hint_grant`
    returns them, in the scanner's order. With `review_at`, only those whose own risk (the call's risk with the
    grant applied) is below this plugin's review line."""
    raw = resp.get("grant_hints") if isinstance(resp, dict) else None
    out: list[dict[str, Any]] = []
    for h in raw[:3] if isinstance(raw, list) else []:
        if not isinstance(h, dict):
            continue
        risk = h.get("risk")
        if review_at is not None and not (
            isinstance(risk, (int, float)) and not isinstance(risk, bool) and risk < review_at
        ):
            continue
        grant = hint_grant(h)
        if grant is not None and grant not in out:
            out.append(grant)
    return out


def grant_command(grant: dict[str, Any], cmd: Cmd) -> str:
    """The command that sets `grant` (from `hint_grant`) as the owner types it: persistent, ending in 30 days."""
    words = [
        cmd("grant"),
        grant["kind"],
        grant["pattern"],
        "--persistent",
        "--expires",
        f"{HINT_DAYS}d",
    ]
    if grant.get("allows"):
        words += ["--allows", ",".join(grant["allows"])]
    return _clean(" ".join(words), 400)


#: Runs the host starts itself from a task the owner set up.
HOST_TASK_KINDS = frozenset({"scheduled", "heartbeat"})
#: The line `why <hold id>` adds under a suggestion from a host task run.
HOLD_CONTEXT = "this suggestion comes from a {kind} run, not your own message: {where}"


def owner_sender(planir: dict[str, Any]) -> bool:
    """The owner's own turn: the sender is the owner, or the host started a scheduled or heartbeat run with no
    sender behind it (`unknown`). A suggested grant is shown, kept on a hold and set only then: on anyone else's
    turn (a non-owner sender, a sub-agent, a hook), whoever sent it chose what the call acts on. On a host task run
    a suggestion reaches the owner only through a held call they approve."""
    trig = planir.get("trigger") if isinstance(planir.get("trigger"), dict) else {}
    sender = trig.get("sender") if isinstance(trig.get("sender"), dict) else {}
    relation = sender.get("relation")
    return relation == "owner" or (trig.get("kind") in HOST_TASK_KINDS and relation == "unknown")


def may_remember(planir: dict[str, Any]) -> bool:
    """Approving a review always may set its suggested grant: the call came from the owner's own message on the
    main agent, outside a group chat or a host open to anyone. Whoever answers a review elsewhere is not known to
    be the owner, so there the prompt only shows the command."""
    trig = planir.get("trigger") if isinstance(planir.get("trigger"), dict) else {}
    sender = trig.get("sender") if isinstance(trig.get("sender"), dict) else {}
    session = planir.get("session") if isinstance(planir.get("session"), dict) else {}
    basis = sender.get("basis") if isinstance(sender.get("basis"), list) else []
    return (
        trig.get("kind") == "message"
        and sender.get("relation") == "owner"
        and session.get("agent_role") == "main"
        and not _SHARED_BASIS & set(basis)
        and planir.get("self_edit") is None
    )


def describe_grant(grant: dict[str, Any], spanned: bool = False) -> str:
    """`destination discord:#ops`, with `(allows read)` for a file grant that limits them.

    With `spanned`, the pattern in a code span, for a reply to a command.
    """
    allows = f" (allows {','.join(grant['allows'])})" if grant.get("allows") else ""
    if spanned:
        return f"{_clean(grant['kind'], 40)} {code(grant['pattern'])}{_clean(allows, 60)}"
    return _clean(f"{grant['kind']} {grant['pattern']}{allows}", 300)


def add_suggested(
    state_dir: Path,
    grant: dict[str, Any],
    by: dict[str, Any],
    now: datetime,
    span: timedelta,
    hold_id: str,
    source: str = "from_hold",
    session_ref: str | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """Adds `grant` (from `hint_grant`) as a persistent grant ending `span` from now, for an approved
    hold (`source` `from_hold`, `hold_id` its id) or a review approved always (`from_review`, the scan's
    request id); with `session_ref` (a review approved for the session), as a grant bound to that session, ending
    `span` from now at the latest. The reply names the new grant's id; None for the record when the file could not
    be read."""
    scope = "session" if session_ref else "persistent"

    def fn(data: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        # Once per hold or review: an approval retried after a failed save finds its grant.
        for g in data["grants"]:
            if isinstance(g, dict) and g.get(source) == hold_id and not expired(g, now):
                at = read_time(g.get("expires_at"))
                return (
                    f"Granted {g.get('id')}: {describe_grant(g, True)} ({g.get('scope', scope)}, expires "
                    f"{_show(at) if at else '?'}).",
                    {"op": "grant", "entry": g, "existing": True},
                )
        taken = {g.get("id") for g in data["grants"] if isinstance(g, dict)}
        gid = f"gr-{secrets.token_hex(3)}"
        while gid in taken:
            gid = f"gr-{secrets.token_hex(3)}"
        entry = {
            "id": gid,
            **grant,
            "scope": scope,
            **({"session_ref": session_ref} if session_ref else {}),
            "granted_at": _iso(now),
            "expires_at": _iso(now + span),
            "set_by": by,
            source: hold_id,
        }
        data["grants"].append(entry)
        return (
            f"Granted {gid}: {describe_grant(entry, True)} ({scope}, expires {_show(now + span)}).",
            {"op": "grant", "entry": entry},
        )

    return _change(state_dir, now, fn)


def revoke(
    state_dir: Path, cfg: PluginConfig, rest: str, now: datetime, cmd: Cmd
) -> tuple[str, dict[str, Any] | None]:
    gid = rest.strip()
    if not gid or len(gid.split()) != 1:
        return f"usage: {cmd('revoke')} <id>, with an id from {cmd('grants')}", None
    if re.fullmatch(r"cfg-\d+", gid) and 1 <= int(gid[4:]) <= len(cfg.grants):
        return f"{gid} is set in the plugin config; remove it there.", None

    def fn(data: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        for i, g in enumerate(data["grants"]):
            if isinstance(g, dict) and g.get("id") == gid:
                del data["grants"][i]
                if g.get("kind") == "folder":
                    folders.remove(state_dir, gid)
                return (
                    f"Revoked {gid}: {_clean(g.get('kind'))} {code(g.get('pattern'))}.",
                    {"op": "revoke", "entry": g},
                )
        return f"No grant {_clean(gid, 40)}; see {cmd('grants')}.", None

    return _change(state_dir, now, fn)


def bind(
    state_dir: Path, cfg: PluginConfig, rest: str, by: dict[str, Any], now: datetime, cmd: Cmd
) -> tuple[str, dict[str, Any] | None]:
    words = rest.split()
    op = words[0].lower() if words else "list"
    if op == "list" and len(words) <= 1:
        return format_bindings(cfg, load(state_dir)), None
    if op not in ("add", "remove") or len(words) != 2:
        return f"usage: {cmd('bind')} add|remove <channel>, or {cmd('bind')} list", None
    channel = words[1]
    if len(channel) > MAX_PATTERN or not channel.isprintable():
        return f"The channel must be at most {MAX_PATTERN} printable characters.", None
    if channel in cfg.channel_bindings:
        if op == "add":
            return f"{code(channel)} is already bound in the plugin config.", None
        return f"{code(channel)} is bound in the plugin config; remove it there.", None

    def fn(data: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        found = next(
            (
                i
                for i, b in enumerate(data["bindings"])
                if isinstance(b, dict) and b.get("pattern") == channel
            ),
            None,
        )
        if op == "add":
            if found is not None:
                return f"{code(channel)} is already bound.", None
            entry = {"pattern": channel, "granted_at": _iso(now), "set_by": by}
            data["bindings"].append(entry)
            problem = binding_problem(channel)
            reply = f"Channel binding added: {code(channel)}" + (
                f" ({problem})." if problem else "."
            )
            return reply, {"op": "bind_add", "entry": entry}
        if found is None:
            return f"{code(channel)} is not bound.", None
        entry = data["bindings"].pop(found)
        return f"Channel binding removed: {code(channel)}.", {"op": "bind_remove", "entry": entry}

    return _change(state_dir, now, fn)
