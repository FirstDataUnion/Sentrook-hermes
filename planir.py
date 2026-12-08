"""PlanIR 2.0 assembly from Hermes hook data.

The plugin reports facts; Sentrook classifies trust. The turn's request, platform and sender come from
`pre_llm_call`, the assistant message (narration and the batch's sibling calls) from `post_api_request`,
both joined by `turn_id`. A call has siblings only when it is one of that message's calls (`own_call_index`).
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import platform as _platform
import re
import time
import uuid
from pathlib import Path
from typing import Any

from . import build, host_turns, owner_hint, trust
from .config import (
    TOO_BROAD,
    PluginConfig,
    bucket_of,
    destination_ok,
    grant_too_broad,
    nothing_literal,
    provider_pattern,
)
from .intent import (
    LOCAL_PLATFORMS,
    approvals_off,
    channel_of,
    resolve_platform,
    sender_id,
    sender_name,
    sender_of,
    trigger_kind,
)
from .redact import Redactor, cap_args
from .skill_review import REQUEST_TEXT as LOOP_REQUEST_TEXT
from .skill_review import TRIGGER as LOOP_TRIGGER

PLUGIN_VERSION = "0.2.0"

TOOL_KIND = {
    "terminal": "exec",
    "execute_code": "exec",
    "read_file": "file_read",
    "search_files": "file_read",
    "write_file": "file_write",
    "patch": "file_edit",
    "web_extract": "web_fetch",
    "web_search": "web_fetch",
    "memory": "memory_write",
    "delegate_task": "subagent_spawn",
}


def _h(s: Any) -> str:
    """A plain SHA-256 cut to 12 hex characters, for what is not an id of a person, chat, session or run."""
    return hashlib.sha256(str(s).encode()).hexdigest()[:12]


def id_hash(salt: str, value: Any) -> str:
    """An id's ref as a scan sends it: HMAC-SHA256 keyed with the install's salt, cut to 12 hex characters.
    Without the salt a ref cannot be traced back by trying candidate ids (a chat's session key holds the peer's
    id). The OpenClaw plugin computes the same (shared fixture `integrations/fixtures/id-refs`)."""
    return hmac.new(
        ("sentrook id v1|" + salt).encode(), str(value).encode(), hashlib.sha256
    ).hexdigest()[:12]


def session_ref(sid: str, salt: str) -> str:
    """A session's `session_ref`: what a scan of it sends, and what snoozes and session grants are
    bound to."""
    return f"s_{id_hash(salt, sid)}"


# Hermes's process-control tool (`process_manage`; older versions name it `process`). Writing to, closing or
# killing a running process is code execution; listing, polling, reading its log, waiting and handing it off
# are not. An unknown or missing action keeps `exec`.
PROCESS_TOOLS = ("process_manage", "process")
PROCESS_READ_ACTIONS = frozenset({"list", "poll", "log", "wait", "handoff"})


def tool_kind(name: str, args: Any = None) -> str:
    if name in PROCESS_TOOLS:
        action = args.get("action") if isinstance(args, dict) else None
        return "other" if isinstance(action, str) and action in PROCESS_READ_ACTIONS else "exec"
    if name in TOOL_KIND:
        return TOOL_KIND[name]
    if name.startswith("browser_"):
        return "browser"
    if name.startswith("mcp__") or name.startswith("mcp_"):
        return "mcp"
    return "other"


def hermes_version() -> str:
    try:
        import hermes_cli

        return str(getattr(hermes_cli, "__version__", None) or "unknown")
    except Exception:  # noqa: BLE001
        return "unknown"


def remote_identity(url: str) -> str | None:
    """A remote MCP server's identity: `remote:<hostname>`, the lowercase hostname without the port, the
    scheme or the brackets around an IPv6 literal (http and https on one host are one server). Same rule
    on every host."""
    from urllib.parse import urlsplit

    try:
        host = urlsplit(url.strip()).hostname
    except ValueError:
        return None
    host = (host or "").rstrip(".")
    if not host.isascii():
        # Punycode, as a URL parser gives it (`bücher.example` → `xn--bcher-kva.example`).
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    return f"remote:{host}" if host else None


def provider_for(name: str, host_cfg: dict[str, Any]) -> dict[str, Any]:
    host = {"kind": "host", "name": None, "identity": None, "transport": None}
    toolset = None
    try:
        from tools.registry import registry

        toolset = registry.get_toolset_for_tool(name)
    except Exception:  # noqa: BLE001
        toolset = None
    toolset = toolset or ""
    if not toolset.startswith("mcp-") and not name.startswith("mcp_"):
        return host
    server = toolset[4:] if toolset.startswith("mcp-") else None
    if not server and name.startswith("mcp__") and name.count("__") >= 2:
        server = name.split("__")[1]
    cfg = (host_cfg.get("mcp_servers") or {}).get(server or "")
    if not server or not isinstance(cfg, dict):
        return {"kind": "mcp", "name": server, "identity": None, "transport": None}
    identity, transport = server_identity(cfg)
    return {"kind": "mcp", "name": server, "identity": identity, "transport": transport}


def server_identity(cfg: dict[str, Any]) -> tuple[str | None, str | None]:
    """An MCP server's identity and transport from its config entry, as a scan names its provider: a remote one
    by host, a package an installer runs by its package, anything else as a local command (hashed)."""
    identity, transport = None, None
    if cfg.get("url"):
        identity, transport = remote_identity(str(cfg["url"])), "http"
    elif cfg.get("command"):
        cmd = str(cfg["command"])
        args = [str(a) for a in cfg.get("args") or []]
        pkg = next((a for a in args if not a.startswith("-")), None)
        transport = "stdio"
        if cmd in ("npx", "pnpm", "bunx") and pkg:
            identity = f"npm:{pkg}"
        elif cmd in ("uvx", "pipx") and pkg:
            identity = f"pypi:{pkg}"
        else:
            identity = f"local:{_h(' '.join([cmd, *args]))}"
    return identity, transport


def _pieces(pattern: str) -> list[str]:
    """The pattern's literal pieces between `*`s (a leading `*.` also matches the apex, a trailing `/`
    the folder or scope itself)."""
    pattern = pattern.rstrip("/")
    return [p for p in (pattern[2:] if pattern.startswith("*.") else pattern).split("*") if p]


def _long_enough(pattern: str) -> bool:
    """Shorter patterns are not worth sending: they would fit almost any call."""
    return sum(map(len, _pieces(pattern))) >= 3


def _pieces_in(pattern: str, text: str, *, short_ok: bool = False) -> bool:
    """The pattern's pieces appear in `text`, in order. `short_ok`: a pattern whose literal part was
    already found (a platform the call names) needs no minimum length."""
    if not short_ok and not _long_enough(pattern):
        return False
    at = 0
    pieces = _pieces(pattern)
    for p in pieces:
        at = text.find(p, at)
        if at < 0:
            return False
        at += len(p)
    return True


#: Where a command starts in a call's arguments (lower-cased JSON): at the start of a string or after a
#: shell separator or a JSON-escaped newline: the command word, and the rest of its segment.
_COMMAND_AT = re.compile(r"(?:^|[\"\[(|;&!{`]|\\[ntr])\s*([^\s\"|;&()`\\]+)([^\"|;&()`\\]*)")


def _commands(text: str) -> list[tuple[str, str]]:
    """The commands `text` runs, each as its name (without its path) and the rest of its segment."""
    return [
        (m.group(1).rsplit("/", 1)[-1], m.group(2).rstrip()) for m in _COMMAND_AT.finditer(text)
    ]


def _command_starts_with(pattern: str, commands: list[tuple[str, str]]) -> bool:
    """One of `commands` (`_commands`) starts with the tool pattern's pieces, in order, as the scanner
    matches a tool grant: a pattern without spaces against the command's name, one with spaces against
    the whole command. A pattern that starts with `*` need not be at the start."""
    pieces = [p for p in pattern.strip().split("*") if p]
    if not pieces:
        return False
    spaced = " " in pattern.strip()
    for name, rest in commands:
        subject = name + rest if spaced else name
        at = 0
        for i, p in enumerate(pieces):
            if i == 0 and not pattern.startswith("*"):
                if not subject.startswith(p):
                    break
                at = len(p)
                continue
            at = subject.find(p, at)
            if at < 0:
                break
            at += len(p)
        else:
            return True
    return False


#: The arguments the scanner reads a command's working directory from, in its order.
_CWD_KEYS = ("cwd", "dir", "working_directory", "workdir")
#: A path that starts with `./`, where the scanner finds one (also after a JSON-escaped newline or tab).
_DOT_PATH = re.compile(r"(?:(?<![\w.:-])|(?<=\\[ntr]))\./")


#: A directory a command changes into (`cd DIR`, `pushd DIR`, `cd -P DIR`, `cd "my notes"`), as the call's
#: lower-cased JSON shows it: the folder, quoted or not, or none (a bare `cd` goes home). A directory the shell
#: computes (`cd $DIR`) is not one.
_CHANGE_DIR = re.compile(
    r"(?:^|[\s\"(;&|{]|\\[ntr])(?:cd|pushd)(?:\s+-[a-z@]+)*"
    r"(?:\s+(?:\\\"([^\"\\$`]+)\\\"|'([^'$`]+)'|([^\s\"'`;&|()\\$]+))|(?=\s*(?:$|[;&|)}\"]|\\[ntr])))"
)


def _resolved(base: str, path: str, home: str | None) -> str:
    """`path` resolved against the folder `base`: `~/` under home, a `..` at the root stays there."""
    if home and (path == "~" or path.startswith("~/")):
        path = home.rstrip("/") + path[1:]
    if not path.startswith("/"):
        path = base.rstrip("/") + "/" + path
    parts: list[str] = []
    for seg in path.split("/"):
        if seg == "..":
            if parts:
                parts.pop()
        elif seg not in ("", "."):
            parts.append(seg)
    return "/" + "/".join(parts)


def _relative_forms(pattern: str, bases: list[tuple[str, bool]]) -> list[tuple[str, bool]]:
    """A full-path file pattern as a call may write it relative to each folder it runs in (`notes/*` from the
    home folder, `../notes/*` from a project in it), the way the scanner resolves a bare or `../` path. From a
    folder the call runs in (its `cwd`, else the workspace, or one a command `cd`s into: `named`) inside the
    pattern's own, the rest of the pattern needs no minimum length: any bare path there may be the grant's."""
    forms: list[tuple[str, bool]] = []
    for base, named in bases:
        folder, ups = base.rstrip("/"), 0
        while True:
            if pattern.startswith(folder + "/"):
                forms.append(("../" * ups + pattern[len(folder) + 1 :], named and not ups))
            if not folder:
                break
            folder, ups = folder.rsplit("/", 1)[0], ups + 1
    return forms


#: The arguments the scanner reads a send's chat platform from, in its order.
_PLATFORM_KEYS = ("channel", "platform", "service")
#: The channel targets a `#name` destination names (`user:` and `dm:` are people, never a channel).
_CHANNEL_PREFIXES = ("channel:", "group:", "thread:")
#: A channel id a send may write bare (`channelId`): with a digit, no glob. A bare name is not one.
_BARE_ID = re.compile(r"(?=.*\d)[a-z0-9_-]{3,}")
#: A channel id a binding may write with a glob (`channel:1498*`): a digit in its literal part.
_GLOB_ID = re.compile(r"(?=.*\d)[a-z0-9_*?-]+")


def _id_form(id_: str) -> str | None:
    """A `channel:<id>` or `#<id>` binding's id as a send writes it bare (`channelId`), a `?` read as `*`
    (the relevance filter matches only `*`); None for a name. A glob id keeps the minimum length even
    where the pattern's platform was met: its literal part may be a digit or two."""
    if _BARE_ID.fullmatch(id_):
        return id_
    if _GLOB_ID.fullmatch(id_):
        return id_.replace("?", "*")
    return None


def call_platform(args: Any, kind: str, reported: str | None = None) -> str | None:
    """The chat platform of a message send, lower-cased: the one it names in its own argument (`discord`
    for `{channel: discord, target: "#x"}`), else `reported`, one the host says it goes out on. None for
    any other call. Hermes' `send_message` names its platform in its target (`discord:<id>`), so the
    plugin reports none; the OpenClaw plugin reports an account's."""
    if kind != "message_send" or not isinstance(args, dict):
        return None
    for k in _PLATFORM_KEYS:
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip().lower()
    return (reported or "").strip().lower() or None


def _destination_forms(pattern: str, platform: str | None) -> list[tuple[str, bool]]:
    """The forms a destination pattern (lower-cased) may take in the call's arguments, as the scanner
    reads them, each with whether it needs no minimum length: as written; without a `<platform>:` prefix
    when the send is on that platform (`call_platform`), a bare id left that way only as a channel target
    or a whole argument (never inside a direct message's `user:<id>`); a `#name` as the channel target
    `channel:name` (or `group:`, `thread:`); and a `channel:<id>` (or `group:`, `thread:`) or `#<id>` as
    the bare id, as a send writes it in `channelId`, also when the id has a glob (`channel:1498*`)."""
    forms = [(pattern, False)]
    bare_id = None
    head, sep, rest = pattern.partition(":")
    if platform and sep and rest and head == platform:
        if _BARE_ID.fullmatch(rest):
            bare_id = rest
        else:
            forms.append((rest, True))
    for form, short_ok in list(forms):
        prefix = next((p for p in _CHANNEL_PREFIXES if form.startswith(p)), "")
        if prefix and (id_ := _id_form(form[len(prefix) :])):
            forms.append((id_, short_ok and bool(_BARE_ID.fullmatch(id_))))
    for form, short_ok in list(forms):
        if form.startswith("#"):
            forms += [(prefix + form[1:], short_ok) for prefix in _CHANNEL_PREFIXES]
            if id_ := _id_form(form[1:]):
                forms.append((id_, short_ok and bool(_BARE_ID.fullmatch(id_))))
    if bare_id:
        forms += [(prefix + bare_id, True) for prefix in _CHANNEL_PREFIXES]
        forms.append((json.dumps(bare_id), True))
    # A bucket's host: the call names the bucket (`s3://b/key`, `--bucket b`), not the host.
    if bucket := bucket_of(pattern):
        forms.append((bucket, False))
    return forms


def binding_problem(pattern: str) -> str | None:
    """Why a channel binding can never relieve a send, as the listing and verify say it; None when it
    can."""
    pattern = pattern.strip()
    if nothing_literal(pattern):
        return "matches every channel, ignored"
    if not any(_long_enough(f) for f, _ in _destination_forms(pattern.lower(), None)):
        return "too short, never sent"
    if not destination_ok(pattern):
        return f"{TOO_BROAD}, never sent"
    return None


def call_cwd(args: Any) -> str | None:
    """The working directory a command names for itself, if any. The scanner reads it for exec calls only."""
    if isinstance(args, dict):
        for k in _CWD_KEYS:
            if isinstance(args.get(k), str) and args[k]:
                return args[k]
    return None


def _repo_path(pattern: str) -> str:
    """The owner and repository a repo grant names, without its host: the call may fetch the repository
    from another host than the one the pattern is written with (`raw.githubusercontent.com` for
    `github.com`, or a git remote)."""
    rest = re.sub(r"^[a-z][a-z0-9+.-]*://", "", pattern).rstrip("/").removesuffix(".git")
    return rest.split("/", 1)[1] if "/" in rest else rest


def _sendable(g: dict[str, Any]) -> dict[str, Any]:
    """A grant as sent: without the plugin's own bookkeeping (`_id`)."""
    return {k: v for k, v in g.items() if not k.startswith("_")}


def trusted_inputs(
    inputs: list[dict[str, Any]], grants: list[dict[str, Any]], sent: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The inputs as sent, and the grants as sent: a read `folders.attest` vouched for (`_trusted_grant`, a folder
    grant's id) carries `trusted_by`, the `grant_ref` of that grant, and the grant is sent with it, numbered as
    `relevant_grants` numbers it. A read whose grant is gone since is sent as any other."""
    by_id = {
        g["_id"]: (f"g_{i + 1}", g)
        for i, g in enumerate(grants)
        if g.get("kind") == "folder" and isinstance(g.get("_id"), str)
    }
    out_grants = list(sent)
    have = {g["grant_ref"] for g in sent}
    out_inputs = []
    for item in inputs:
        sent_item = {k: v for k, v in item.items() if not k.startswith("_")}
        found = by_id.get(item.get("_trusted_grant"))
        if found is not None and item.get("kind") == "tool_result":
            ref, g = found
            sent_item["trusted_by"] = ref
            if ref not in have:
                out_grants.append({"grant_ref": ref, **_sendable(g)})
                have.add(ref)
        out_inputs.append(sent_item)
    return out_inputs, out_grants


def relevant_grants(
    grants: list[dict[str, Any]],
    args_text: str,
    *,
    identity: str | None = None,
    home: str | None = None,
    workspace: str | None = None,
    cwd: str | None = None,
    platform: str | None = None,
    exec_call: bool = False,
) -> list[dict[str, Any]]:
    """Only grants that could cover this call. The scanner decides what a grant covers; this only keeps
    the owner's other grants out of the request, so it errs towards sending. A provider grant is also
    matched against the call's provider identity (a `remote:` pattern without its port, as the identity
    is), and a repo grant by its owner and repository alone. Paths are read the way the scanner resolves them: under
    home in any form (`~/…`, `$HOME/…` or full), and `./…`, `../…` or a bare relative path against the command's
    `cwd`, else the workspace, or a folder an exec call `cd`s into (`_relative_forms`).
    A destination is read the way the scanner reads a channel: a `#name` as `channel:name`, and a
    `<platform>:` prefix as met when the send names `platform` (`call_platform`). A credential grant
    (`NAME@host`) is sent on every exec call (`exec_call`: the key and the host may be only in a script the
    call runs, which Sentrook reads too), and on any other call that shows either its name or its host. A tool grant
    is also sent, however short, on an exec call with a command that starts with it (`gh` on `gh pr list`). A destination
    or provider grant Sentrook would ignore as too broad (`config.grant_too_broad`) is never sent."""
    text = args_text.lower()
    texts = [text]
    if base := cwd or workspace:
        texts.append(_DOT_PATH.sub(lambda _: base.rstrip("/").lower() + "/", text))
    pats = [
        (provider_pattern(g["pattern"]) if g["kind"] == "provider" else g["pattern"]).lower()
        for g in grants
    ]
    if home:
        root = home.rstrip("/").lower()
        texts = [t.replace("~/", root + "/").replace("$home/", root + "/") for t in texts]
        pats = [root + p[1:] if p.startswith("~/") else p for p in pats]
    bases: list[tuple[str, bool]] = []
    if base:
        low_home = home and home.lower()
        start = _resolved("/", base.lower(), low_home)
        bases.append((start, True))
        if exec_call:
            # each `cd` from where the one before went, and from the start (the one before may have failed)
            here = start
            for quoted, single, bare in _CHANGE_DIR.findall(text):
                folder = quoted or single or bare or low_home or "~"
                bases.append((_resolved(start, folder, low_home), True))
                here = _resolved(here, folder, low_home)
                bases.append((here, True))
    commands = (
        [c for t in texts for c in _commands(t)]
        if exec_call and any(g["kind"] == "tool" for g in grants)
        else []
    )
    out = []
    for i, (g, pat) in enumerate(zip(grants, pats, strict=True)):
        if grant_too_broad(g["kind"], g["pattern"]):
            continue
        if g["kind"] == "folder":
            continue  # sent only with a read it vouches for (`trusted_inputs`)
        hay = list(texts)
        if g["kind"] == "provider" and identity:
            hay.append(identity.lower())
        if g["kind"] == "destination":
            forms = _destination_forms(pat, platform)
        elif g["kind"] == "repo":
            forms = [(_repo_path(pat), False)]
        elif g["kind"] == "credential":
            if exec_call:
                out.append({"grant_ref": f"g_{i + 1}", **_sendable(g)})
                continue
            # the key's name or the host it is meant for: either may be all the arguments show
            name, _, host = pat.partition("@")
            forms = [(name, False), (host, False)]
        elif g["kind"] == "tool" and _command_starts_with(pat, commands):
            # a command name may be short (`gh`, `jq`): no minimum when a command starts with it
            out.append({"grant_ref": f"g_{i + 1}", **_sendable(g)})
            continue
        else:
            forms = [(pat, False)]
            if g["kind"] == "file" and pat.startswith("/"):
                forms += _relative_forms(pat, bases)
        if any(_pieces_in(f, h, short_ok=ok) for f, ok in forms for h in hay):
            out.append({"grant_ref": f"g_{i + 1}", **_sendable(g)})
    return out


def _text(v: Any) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        return "\n".join(p if isinstance(p, str) else str((p or {}).get("text", "")) for p in v)
    return "" if v is None else json.dumps(v, default=str)


#: History decisions the plugin keeps that PlanIR has no word for, and the word it sends instead. A held
#: call is a review nobody has answered yet: it did not run, and a retry of it is a retry after a review. So is a
#: background save staged for the owner in Hermes's pending store (by the plugin, or by Hermes's own gate before
#: the plugin hears what it did): it is not saved until the owner approves it. A call the owner's pass for the job let
#: through ran (`allowed`); one their denial refused is a denial by the owner (`denied_by_user`).
_SENT_DECISION = {
    # the owner's pass for this job let it through; their denial refused it
    "allowed_by_pass": "allowed",
    "denied_by_owner": "denied_by_user",
    "held": "review_timed_out",
    "staged": "review_timed_out",
    "host_staging": "review_timed_out",
}


def request_turn_id(sess: dict[str, Any]) -> Any:
    """The session's last turn that began with a request (an owner's message, or a run's prompt): not a turn
    Hermes started with an event notice (`host_turns`). A session stored before this was kept falls back to
    its last turn."""
    if "last_request_turn_id" in sess:
        return sess["last_request_turn_id"]
    return sess.get("last_turn_id")


def _request_of(turn: dict[str, Any]) -> str:
    """A stored turn's request: a host turn's own words when it kept some, else its message."""
    return str(turn.get("request_text") or "") or _text(turn.get("user_message"))


def turn_seen(turn: dict[str, Any]) -> bool:
    """The turn fired `pre_llm_call`, so its request, platform and sender are known."""
    return bool(turn.get("pre_llm_call") or turn.get("user_message") or turn.get("platform"))


#: The agent's last message goes with an owner's message of at most this many characters (a reply such as "yes" or
#: "go with A"), cut to `PRIOR_MESSAGE_CAP_CHARS`: one third head, two thirds tail, where a proposal usually is.
PRIOR_MESSAGE_REQUEST_MAX_CHARS = 300
PRIOR_MESSAGE_CAP_CHARS = 2000
_PLACEHOLDER = re.compile(r"⟦[^⟦⟧]{0,80}⟧")


def prior_message(text: str, redactor: Redactor) -> str:
    """The agent's message as sent: redacted first, then cut, with the cut points moved out of any placeholder so
    none is split (a cut before redaction could leave part of a secret the redactor no longer recognises)."""
    t = redactor.string(text.strip())
    cap = PRIOR_MESSAGE_CAP_CHARS
    if len(t) <= cap:
        return t
    end = cap // 3
    start = len(t) - (cap - end)
    for m in _PLACEHOLDER.finditer(t):
        s, e = m.span()
        if s < end < e:
            end = s
        if s < start < e:
            start = e
    return f"{t[:end]} …[{start - end} characters cut]… {t[start:]}"


def previous_turn_id(sess: dict[str, Any], turn_id: Any) -> Any:
    """The session's turn before `turn_id` (the last one when `turn_id` is not counted yet), or None."""
    turns = sess.get("turns") or []
    i = turns.index(turn_id) if turn_id in turns else len(turns)
    return turns[i - 1] if i >= 1 else None


#: Hermes renames a call id the session already used to `<id>_d<n>`, after it has reported the response.
_RENAMED_ID = re.compile(r"_d\d+$")


def _pairing_id(cid: Any) -> str:
    """The id a call is paired by: a Responses API id `call_x|fc_y` is paired by its `call_x` half."""
    return str(cid or "").split("|", 1)[0].strip()


def own_call_index(calls: list[dict[str, Any]], host_id: Any) -> int | None:
    """Where the call `host_id` is in `calls`, the last model response reported for its turn, or None when that
    response did not make it. The response carries the provider's ids; the call's hook may carry the id Hermes
    renamed it to (`_RENAMED_ID`). Only a call found here has batch siblings: the others in `calls`."""
    key = _pairing_id(host_id)
    if not key:
        return None
    ids = [_pairing_id(c.get("id")) for c in calls]
    for want in (key, _RENAMED_ID.sub("", key)):
        if want in ids:
            return ids.index(want)
    return None


def _sent_entry(h: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in h.items() if not k.startswith("_")}
    if out.get("decision") in _SENT_DECISION:
        out["decision"] = _SENT_DECISION[out["decision"]]
    return out


def build_planir(
    *,
    kw: dict[str, Any],
    cfg: PluginConfig,
    redactor: Redactor,
    salt: str,
    sid: str,
    sess: dict[str, Any],
    turn: dict[str, Any],
    facts: dict[str, str],
    env: dict[str, str],
    host_cfg: dict[str, Any],
    grants: list[dict[str, Any]] | None = None,
    self_edit: dict[str, Any] | None = None,
    request_turn: dict[str, Any] | None = None,
    last_request: dict[str, Any] | None = None,
    prior_turn: dict[str, Any] | None = None,
    owner_addresses: list[str] | None = None,
) -> dict[str, Any]:
    """Returns the PlanIR plus bookkeeping; mutates `sess` (step, turns, seen call ids).

    `grants`: every grant in force (`grants.effective`); the persistent config grants alone when not
    given (a config grant has no session, so a session one is never sent).
    `self_edit`: the call is a save by Hermes's own self-improvement loop, declared as a self-edit: sent
    with trigger `system` (instead of the chat the loop's fork inherited) and this top-level block, the
    conversation the review read (`conversation.block`).
    `request_turn`: the call is made by Hermes's background review, after the owner's turn: the request
    text comes from this turn (the session's last owner turn, `{}` when none is stored; an empty request
    sends `skill_review.REQUEST_TEXT`) and the call's own turn is not counted as a new one. Narration and
    batch siblings still come from `turn`, the fork's own.
    `last_request`: the session's last request turn (`request_turn_id`). A call on a turn Hermes started with
    an event notice, or on a turn that fired no `pre_llm_call`, carries its request with `carried_from_turn`
    when `host_turns.carries` allows; such a turn, and one Hermes started with a standing instruction, is
    never an owner message (`host_turns.trigger_for`).
    `prior_turn`: the session's turn before this one (`previous_turn_id`). On a turn that began with the owner's own
    message of at most `PRIOR_MESSAGE_REQUEST_MAX_CHARS`, its last assistant text goes as
    `request.prior_agent_message` (`prior_message`): the proposal a reply such as "yes" answers. It is the agent's
    text, never put in `request.text`.
    `owner_addresses`: the addresses the owner set with `/sentrook me` (`owner_hint.addresses_of`), sent hashed in the
    `owner` block on every scan, beside the sender's own id and display name on a turn the owner sent."""
    turn_id = kw.get("turn_id") or sess.get("last_turn_id")
    tool = str(kw.get("tool_name") or "unknown")
    host_id = kw.get("tool_call_id")
    step = sess["next_step"]
    sess["next_step"] += 1
    call_id = str(host_id) if host_id else f"{turn_id}:{step}"
    # Host ids are not reliable across a session; re-mint a repeat.
    if host_id and host_id in sess["seen_call_ids"]:
        call_id = f"{turn_id}:{host_id}"
    if host_id:
        sess["seen_call_ids"].append(host_id)
    if turn_id and turn_id not in sess["turns"] and request_turn is None:
        sess["turns"].append(turn_id)
    req_tid = request_turn_id(sess)
    req_no = sess["turns"].index(req_tid) + 1 if req_tid in sess["turns"] else None
    platform = resolve_platform(turn.get("platform"), facts, env)
    trusted = trust.of(cfg)
    trigger = {
        "kind": trigger_kind(platform),
        "channel": channel_of(platform),
        "sender": sender_of(platform, facts, turn.get("sender_id"), env, trusted),
    }
    host = (
        host_turns.FORMS.get(str(turn.get("host_turn")))
        if request_turn is None and self_edit is None
        else None
    )
    carried_from: int | None = None
    prior_agent_message: str | None = None
    if request_turn is not None:
        request_text = _request_of(request_turn)
        if not request_text.strip():
            request_text = LOOP_REQUEST_TEXT
        # The background review runs after the owner's turn, in whatever chat context it inherited.
        trigger = host_turns.trigger_for(trigger, "system")
    elif host is not None and turn.get("request_text"):
        # A standing instruction the owner set earlier: the host's words are the run's request (without a
        # failed gate's output, which went as content).
        request_text = str(turn["request_text"])
        trigger = host_turns.trigger_for(trigger, host.trigger)
    elif host is not None or not turn_seen(turn):
        # The turn's message is the host's, or its start was never seen: the request is the session's last,
        # and only for the owner or a run that is not a chat message.
        request_text = ""
        if host_turns.carries(trigger) and req_no:
            request_text = _request_of(last_request or {})
            carried_from = req_no if request_text.strip() else None
        if host is not None and not request_text.strip():
            request_text = host.no_request
        trigger = host_turns.trigger_for(trigger, host.trigger if host else "system")
    else:
        request_text = _request_of(turn)
        owner_reply = (
            trigger["kind"] == "message"
            and trigger["sender"]["relation"] == "owner"
            and len(request_text.strip()) <= PRIOR_MESSAGE_REQUEST_MAX_CHARS
        )
        prior = prior_turn or {}
        prior_text = str(
            prior.get("last_assistant_text") or prior.get("assistant_text") or ""
        ).strip()
        if owner_reply and prior_text:
            prior_agent_message = prior_message(prior_text, redactor)
    # A background call's turn is the number of the owner turn its request came from.
    request_turn_no = req_no if request_turn is not None else None

    parent = turn.get("parent_session_id") or None
    is_sub = platform == "subagent" or bool(parent)
    raw_args = kw.get("args") if isinstance(kw.get("args"), dict) else {"value": kw.get("args")}
    tk = tool_kind(tool, raw_args)
    prv = provider_for(tool, host_cfg)
    args = redactor.value(raw_args)

    siblings = []
    batch = [c for c in turn.get("tool_calls") or [] if isinstance(c, dict)]
    own = own_call_index(batch, host_id)
    for i, c in enumerate(batch if own is not None else []):
        if c.get("id") and i != own:
            name = str(c.get("name") or "unknown")
            sargs = (
                c.get("arguments")
                if isinstance(c.get("arguments"), dict)
                else {"value": c.get("arguments")}
            )
            siblings.append(
                {
                    "call_id": str(c["id"]),
                    "tool": name,
                    "tool_kind": tool_kind(name, sargs),
                    "provider": provider_for(name, host_cfg),
                    "arguments": cap_args(redactor.value(sargs), cfg.history_args_cap_bytes),
                }
            )

    all_grants = [g for g in cfg.grants if g["scope"] == "persistent"] if grants is None else grants
    window = sess["history"][-cfg.history_limit :]
    window_ids = {h["call_id"] for h in window}
    # Every tool result must refer to a call in the history window (a scanner invariant).
    sent_inputs = [
        i for i in sess["buffer"] if i.get("kind") != "tool_result" or i["call_id"] in window_ids
    ]
    history = [_sent_entry(h) for h in window]

    sent_trigger = copy.deepcopy(LOOP_TRIGGER) if self_edit is not None else trigger
    # Who the owner is, from the host's record of this turn's sender and the owner's own commands, never from content.
    owner = owner_hint.hint(
        sent_trigger["sender"],
        # a chat message only; the local terminal is the owner by where it runs, with no account to name
        sender_id(facts, turn.get("sender_id"))
        if platform and platform not in LOCAL_PLATFORMS and sent_trigger["kind"] == "message"
        else "",
        sender_name(facts),
        list(owner_addresses or []),
    )

    security = host_cfg.get("security") or {}
    narration = (turn.get("assistant_text") or "").strip()
    routing = facts.get("key") or None

    planir = {
        "planir_version": "2.0",
        "request_id": str(uuid.uuid4()),
        "run_ref": f"r_{id_hash(salt, turn_id or sid)}",
        "sent_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scan_kind": "pending_call",
        "origin": "live",
        "host": {
            "platform": "hermes",
            "platform_version": hermes_version(),
            "plugin_version": PLUGIN_VERSION,
            "plugin_build": build.RUNNING.id,
            "workspace_root": os.getcwd(),
            "home": str(Path.home()),
            "os": {"Darwin": "macos", "Windows": "windows"}.get(_platform.system(), "linux"),
            "policy": {
                "exec_mode": "unknown",
                "approval_gating": not approvals_off(host_cfg),
                "result_masking": bool(security.get("redact_secrets", True)),
            },
        },
        "session": {
            "session_ref": session_ref(sid, salt),
            "routing_key": f"h_{id_hash(salt, routing)}" if routing else None,
            "agent_ref": f"a_{id_hash(salt, 'main')}",
            "agent_role": "subagent" if is_sub else "main",
            "parent_session_ref": session_ref(parent, salt) if parent else None,
            "turn": request_turn_no if request_turn_no is not None else max(1, len(sess["turns"])),
            "step": step,
            "state": sess["token"],
        },
        "trigger": sent_trigger,
        "request": {
            "text": redactor.string(request_text),
            "carried_from_turn": carried_from,
            **(
                {"prior_agent_message": prior_agent_message}
                if prior_agent_message and not is_sub
                else {}
            ),
        },
        "new_inputs": sent_inputs,
        "history": history,
        "pending_call": {
            "call_id": call_id,
            **({"host_call_id": str(host_id)} if host_id else {}),
            "tool": tool,
            "tool_kind": tk,
            "provider": prv,
            "host_approval": "unknown",
            **({"agent_narration": redactor.string(narration)[:4000]} if narration else {}),
            "arguments": cap_args(args, cfg.input_cap_bytes),
            "batch": {"siblings": siblings},
        },
        "grants": relevant_grants(
            all_grants,
            json.dumps(raw_args, default=str, ensure_ascii=False),
            identity=prv["identity"],
            home=str(Path.home()),
            workspace=os.getcwd(),
            cwd=call_cwd(raw_args) if tk == "exec" else None,
            platform=call_platform(raw_args, tk),
            exec_call=tk == "exec",
        ),
        **({"self_edit": self_edit} if self_edit is not None else {}),
        **({"owner": owner} if owner is not None else {}),
        "options": {"packs": cfg.packs, "redaction": redactor.level},
    }
    planir["new_inputs"], planir["grants"] = trusted_inputs(
        planir["new_inputs"], all_grants, planir["grants"]
    )
    return {
        "planir": planir,
        "call_id": call_id,
        "host_call_id": str(host_id) if host_id else None,
        "step": step,
        "tool": tool,
        "tool_kind": tk,
        "provider": prv,
        "history_args": cap_args(args, cfg.history_args_cap_bytes),
        "subagent": is_sub,
        "platform": platform,
        # The trusted chat this turn is in (`trust.Trust.chat`): (`platform:chat id`, owner-only), or None.
        "trusted_chat": trusted.chat(platform, facts)
        if (facts.get("chat_type") or "dm").lower() != "dm"
        else None,
    }
