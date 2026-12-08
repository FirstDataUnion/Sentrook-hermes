"""Who is behind a turn: the session platform, whether a human can answer a review, and the sender.

Hermes has no owner flag; its gateway allowlist is a yes/no admission gate. The mapping used here:
- owner (basis `host_allowlist_dm`): a direct message from a sender individually on
  `<PLATFORM>_ALLOWED_USERS` or `GATEWAY_ALLOWED_USERS`, or a local CLI/TUI turn. Both lists are read as Hermes reads
  them for the turn: from the turn's own profile when one gateway serves several, under the platform's own variable
  name (`_allowlisted`);
- owner (basis `group_chat`): a group, channel or thread message from a sender individually on one of those lists,
  as the OpenClaw plugin sends an owner in a group. The basis keeps what needs the owner alone in the room off:
  the scanner's attended-owner ceiling, the snooze, remembered Session answers and grants, owner commands;
- trusted (basis `plugin_allowlist:sender`, or `plugin_allowlist:chat` in a chat the owner trusts; plus `group_chat`
  in a group): a user or chat the owner marked as trusted (`trust`). Trusted is never the owner;
- other (basis `group_chat`): any other group, channel or thread message;
- other (basis `host_open_access`): a DM admitted only by allow-all (or a grant the plugin cannot see);
- unknown (basis `none`): cron, subagent, API-server and webhook runs.

A turn Hermes starts itself with a user message it wrote (a finished sub-agent or background process, a
heartbeat, a goal) is never an owner message: see `host_turns`.

The channel history Hermes puts in front of a group message is other people's words, never the sender's request
(`channel_context`).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from typing import Any

# Every platform value Hermes uses is in ATTENDED_PLATFORMS, NOT_ATTENDED_PLATFORMS or LOCAL_PLATFORMS. The Hermes
# compatibility check (integrations/hermes/compat/platforms.py) fails on a value in none of them, so a platform a new
# Hermes adds is classified on purpose.
#
# Chat surfaces have a human in-band even when stdin is not a TTY: Hermes sends its approval prompt into the chat and
# takes the reply there. The desktop app's hosted bot rooms (`bot_room`) count too: the room's controls show approvals.
ATTENDED_PLATFORMS = frozenset(
    {
        "bluebubbles",
        "bot_room",
        "buzz",
        "dingtalk",
        "discord",
        "email",
        "feishu",
        "google_chat",
        "irc",
        "lark",
        "line",
        "matrix",
        "mattermost",
        "ntfy",
        "photon",
        "qqbot",
        "signal",
        "simplex",
        "slack",
        "sms",
        "teams",
        "telegram",
        "web",
        "wecom",
        "weixin",
        "whatsapp",
        "whatsapp_cloud",
        "yuanbao",
    }
)
# Surfaces with no human answering in-band: programmatic front ends Hermes itself never asks (the API server and
# webhooks), callback and relay ingress, other agents (A2A), Raft (its adapter sends nothing; the agent posts through
# the Raft CLI, so an approval prompt reaches nobody), home automation, and runs Hermes starts itself (cron, batch runs, sub-agents, the curator, kanban
# workers, the gateway's resume and shutdown runs). None is attended unless `attended_platforms`
# names it; ordinary calls there fall back to the terminal test, and background saves never take a snooze.
NOT_ATTENDED_PLATFORMS = frozenset(
    {
        "",
        "a2a",
        "api_server",
        "batch",
        "codex",
        "cron",
        "curator",
        "gateway",
        "homeassistant",
        "kanban",
        "msgraph_webhook",
        "raft",
        "relay",
        "subagent",
        "tool",
        "webhook",
        "wecom_callback",
    }
)
UNATTENDED_PLATFORMS = frozenset({"cron", "subagent"})
LOCAL_PLATFORMS = frozenset({"cli", "tui", "local", "desktop", "acp"})
# Local front ends with their own approval card: the TUI talks to Hermes over a pipe, the desktop app talks to a
# gateway that may run as a service with no terminal (on this machine or a remote one), and an editor (ACP) talks to
# Hermes over stdio and shows its permission prompt. None has a terminal on stdin, so they are attended by platform
# unless Hermes's own approval state says nobody can answer (`app_attends`), not by the terminal test the plain CLI
# keeps outside a gateway.
APP_PLATFORMS = frozenset({"tui", "desktop", "acp"})
NON_CHAT_PLATFORMS = frozenset({"cron", "subagent", "api_server", "webhook", ""})
TRIGGER_BY_PLATFORM = {
    "cron": "scheduled",
    "subagent": "subagent",
    "webhook": "hook",
    "api_server": "hook",
}
CHANNELS = frozenset({"discord", "telegram", "slack", "email", "sms", "irc", "ntfy", "webhook"})


def session_facts() -> dict[str, str]:
    """The gateway's task-local session context (the chat this turn came from). Hermes keeps it in
    ContextVars so concurrent chats do not clobber each other; process env alone is wrong there."""
    try:
        from gateway.session_context import get_session_env
    except Exception:  # noqa: BLE001 - not running under the gateway
        return {}
    out: dict[str, str] = {}
    for name in (
        "PLATFORM",
        "SOURCE",
        "CHAT_TYPE",
        "CHAT_ID",
        "PARENT_CHAT_ID",
        # The Discord server (guild) or Slack workspace the chat is in; empty in a direct message.
        "SCOPE_ID",
        "USER_ID",
        "ACTOR_ID",
        # The display names the gateway has for that user and actor: sent, hashed, as the owner's (`owner_hint`).
        "USER_NAME",
        "ACTOR_NAME",
        "KEY",
    ):
        try:
            value = get_session_env(f"HERMES_SESSION_{name}", "")
        except Exception:  # noqa: BLE001
            value = ""
        out[name.lower()] = value if isinstance(value, str) else ""
    return out


def scope_support() -> str | None:
    """None when Hermes's gateway reports the server (Discord guild) a turn's chat is in, as
    `HERMES_SESSION_SCOPE_ID` in `session_facts`; else why not (for a trusted server, `trust`). Every Hermes the
    plugin supports binds that variable per turn wherever the gateway session context exists."""
    try:
        from gateway.session_context import get_session_env  # noqa: F401
    except Exception:  # noqa: BLE001 - an install without the gateway package
        return "this Hermes has no gateway session context, so it cannot say which server a message came from"
    return None


def resolve_platform(turn_platform: Any, facts: dict[str, str], env: dict[str, str]) -> str:
    for value in (
        turn_platform,
        facts.get("platform"),
        env.get("HERMES_SESSION_PLATFORM"),
        env.get("HERMES_PLATFORM"),
    ):
        if isinstance(value, str) and value.strip():
            return value.strip().lower()
    return ""


def hermes_config() -> dict[str, Any]:
    """Effective config via Hermes's own loader (the plugin interpreter has no PyYAML)."""
    try:
        from hermes_cli.config import load_config_readonly

        cfg = load_config_readonly()
        return cfg if isinstance(cfg, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def approvals_off(cfg: dict[str, Any]) -> bool:
    """`approvals.mode` reads as off, the way Hermes reads it: YAML turns a bare `off` into False."""
    approvals = cfg.get("approvals")
    mode = approvals.get("mode") if isinstance(approvals, dict) else None
    if isinstance(mode, bool):
        return mode is False
    return isinstance(mode, str) and mode.strip().lower() == "off"


def single_query_approves(cfg: dict[str, Any]) -> bool:
    """`approvals.single_query_mode` reads as approve, the way Hermes reads it (approve, off, allow or yes, after
    `str()`; anything else, a YAML boolean included, is deny)."""
    approvals = cfg.get("approvals")
    mode = approvals.get("single_query_mode") if isinstance(approvals, dict) else None
    return str(mode).strip().lower() in ("approve", "off", "allow", "yes")


def single_query(env: dict[str, str]) -> bool:
    """A single-query run (`hermes chat -q`, or a finite `-z` turn admitted by the gateway): nobody waits to answer
    an approval prompt there. Read as Hermes reads it: the gateway's finite-turn flag, else
    `HERMES_SINGLE_QUERY_SESSION` for the session (from Hermes's session context when it has one, else the process
    environment). Anything that cannot be read counts as not single-query."""
    try:
        from gateway.session_finite import finite_turn_required

        if finite_turn_required() is True:
            return True
    except Exception:  # noqa: BLE001 - an install without the gateway package, or an older one
        pass
    value = env.get("HERMES_SINGLE_QUERY_SESSION", "")
    try:
        from gateway.session_context import get_session_env

        value = get_session_env("HERMES_SINGLE_QUERY_SESSION", "") or value
    except Exception:  # noqa: BLE001
        pass
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def unattended_turn() -> bool:
    """A `hermes -z` turn: nobody can answer a prompt, and Hermes approves every one by itself (its one-shot
    contract). Read from Hermes's gateway; False where that cannot be read (an install without it)."""
    try:
        from gateway.session_finite import unattended_turn as read

        return read() is True
    except Exception:  # noqa: BLE001 - an install without the gateway package, or an older one
        return False


def host_yolo() -> bool:
    """Hermes would approve a prompt in the current session by itself: YOLO for the process (`--yolo`), YOLO the
    owner switched on for this session (`/yolo`), or a `-z` turn, as Hermes's own approval gate reads them. Fails
    closed: when Hermes's approval module cannot be read (a plugin host outside Hermes's process, another version),
    YOLO counts as on. Used where a prompt would let a block run (a snooze's strong prompt), not for reviews."""
    try:
        from tools.approval import _yolo_active

        return bool(_yolo_active())
    except Exception:  # noqa: BLE001
        pass
    try:
        from tools.approval import is_current_session_yolo_enabled

        return bool(is_current_session_yolo_enabled()) or unattended_turn()
    except Exception:  # noqa: BLE001 - nothing readable: assume Hermes would approve it
        return True


def process_yolo(env: dict[str, str]) -> bool:
    """YOLO for the whole process: Hermes reads HERMES_YOLO_MODE once, when its approval module is first imported, and
    from then on only that frozen value decides (a gateway an operator started with it approves every session's
    prompts). The environment can change afterwards (set or cleared in-process), so the frozen value is read from
    Hermes's approval module; only when that cannot be read (another host or version) does the environment decide."""
    try:
        try:
            from tools.approval import _YOLO_MODE_FROZEN as frozen
        except ImportError:  # newer Hermes keeps it in the `approval` package
            from approval.gate import _YOLO_MODE_FROZEN as frozen
        if isinstance(frozen, bool):
            return frozen
    except Exception:  # noqa: BLE001 - another host or version: the environment decides
        pass
    return env.get("HERMES_YOLO_MODE", "").strip().lower() in ("1", "true", "yes", "on")


def _approval_bypass(env: dict[str, str]) -> bool:
    """True when Hermes would auto-approve an `approve` directive: approvals are off in the config, the
    process itself runs with YOLO (`process_yolo`, a gateway an operator started with HERMES_YOLO_MODE), a `-z` turn
    (`unattended_turn`), or a single-query run (`single_query`) where `approvals.single_query_mode` is approve. YOLO
    the owner switches on for a session (`/yolo` in a chat, `hermes chat --yolo`, which the gateway applies per
    session) is not part of Hermes's public API, so there the owner's YOLO choice also covers Sentrook's review
    prompts; a snooze's strong prompt reads it from Hermes's approval module instead (`host_yolo`)."""
    if process_yolo(env):
        return True
    if unattended_turn():
        return True
    cfg = hermes_config()
    if approvals_off(cfg):
        return True
    return single_query(env) and single_query_approves(cfg)


#: The local terminal: the classic `hermes chat` (`cli`), and `local`, the platform Hermes's gateway gives every local
#: session's context (what a call that names no platform of its own, such as a background save, reads).
TERMINAL_PLATFORMS = frozenset({"cli", "local"})


def _no_session_surface() -> str:
    return ""


#: The calling session's client or platform as Hermes reports it through its public plugin API
#: (`ctx.session_surface()`, read by the plugin's `session_surface`, which sets this at import): "" outside a session.
read_session_surface: Callable[[], str] = _no_session_surface


def in_gateway() -> bool:
    """The call runs for a session's turn in a Hermes gateway, which runs every surface's turns (the terminal's
    included: `hermes chat` only shows the turn, and starts a gateway of its own when none runs): Hermes reports the
    calling session's surface. The process's stdin there is the gateway's (nothing, under a service manager), never the
    owner's terminal. False outside a session or where the surface cannot be read."""
    try:
        return bool(read_session_surface())
    except Exception:  # noqa: BLE001 - unreadable reads as no session
        return False


def approval_notifier_state() -> bool | None:
    """Hermes has an approval notifier registered for the session this call runs in: its prompt can be shown to a
    viewer of the session now. Hermes registers one for each turn of a session and drops it when the turn ends, so a
    side task or a delegated sub-agent still running after its parent's turn has none (Hermes then denies the prompt
    with nobody asked). None when it cannot be read."""
    try:
        try:
            from tools.approval import _gateway_notify_cb
            from tools.approval_context import get_current_session_key
        except ImportError:  # newer Hermes keeps them in the `approval` package
            from approval.context import get_current_session_key
            from approval.gate import _gateway_notify_cb
        return _gateway_notify_cb(get_current_session_key()) is not None
    except Exception:  # noqa: BLE001 - another Hermes
        return None


def approval_notifier_registered() -> bool:
    """`approval_notifier_state`, with a notifier that cannot be read counted as none."""
    return approval_notifier_state() is True


def viewer_attends() -> bool | None:
    """In a gateway, whether a local session's turn (the terminal, the TUI, the desktop app or an editor) has someone
    there to answer, read from Hermes's own approval state; None when that state cannot be read. Never a finite turn
    (a one-shot `chat -q` or `-z` run), a session that is not local and interactive (a kanban card, a cron run) or a
    delegated sub-agent (it inherits the parent turn's context; `child_asks_in_parent_chat` decides for it). Then:
    - a turn the viewer submitted: attended while a viewer that can answer approvals is attached; with none attached
      now (the window closed mid-turn) nobody can answer, and the review is held;
    - a turn Hermes started in the session itself (a sub-agent's result, a notice, a /loop tick, a heartbeat):
      Hermes shows its prompt to whoever is attached but cannot say whether anyone is, so it is attended while the
      session has an approval notifier (`approval_notifier_registered`): asked rather than held when unsure."""
    try:
        from agent.delegation_context import is_delegated_child_process_context
        from gateway.session_ingress import viewer_turn

        try:
            from tools.approval_context import (
                is_local_interactive_session,
                is_viewer_turn_with_approver,
            )
        except ImportError:  # newer Hermes keeps it in the `approval` package
            from approval.context import is_local_interactive_session, is_viewer_turn_with_approver
        if single_query({}) or unattended_turn():
            return False
        if (
            is_local_interactive_session() is not True
            or is_delegated_child_process_context() is not False
        ):
            return False
        if is_viewer_turn_with_approver() is True:
            return True
        if viewer_turn.get() is not None:
            return False  # the viewer's own turn, with nobody attached now who can answer
        return approval_notifier_state()
    except Exception:  # noqa: BLE001 - another Hermes: unknown
        return None


def terminal_viewer_attends() -> bool:
    """In a gateway, a terminal turn has someone there to answer (`viewer_attends`). When Hermes's approval state
    cannot be read nobody is known to be there: the review is held for the owner."""
    return viewer_attends() is True


def app_attends() -> bool:
    """The TUI, the desktop app or an editor (ACP) has someone there to answer a review. Each shows Hermes's approval
    card, so it is attended unless Hermes's own approval state (`viewer_attends`) says nobody can answer: the viewer's
    own turn with no viewer attached that can answer, a one-shot run, or a delegated sub-agent. Outside a gateway, or
    where that state cannot be read, it is attended."""
    if not in_gateway():
        return True
    return viewer_attends() is not False


def terminal_attends() -> bool:
    """The local terminal has someone there to answer a review: in a gateway, Hermes's own view of the turn
    (`terminal_viewer_attends`); elsewhere, a terminal on stdin."""
    if in_gateway():
        return terminal_viewer_attends()
    try:
        return sys.stdin.isatty()
    except Exception:  # noqa: BLE001 - no terminal
        return False


def _never_attended(env: dict[str, str]) -> bool:
    """A cron session, or approvals Hermes approves by itself (`_approval_bypass`): no review is asked anywhere."""
    return env.get("HERMES_CRON_SESSION", "").strip().lower() in (
        "1",
        "true",
        "yes",
    ) or _approval_bypass(env)


def is_unattended(
    platform: str,
    env: dict[str, str],
    *,
    subagent: bool = False,
    attended_platforms: frozenset[str] | set[str] = frozenset(),
) -> bool:
    """Contexts where a review cannot reach a human (or would be auto-approved): reviews become blocks.
    `attended_platforms` adds surfaces this deployment knows have a human answering approvals (for
    example an API-server front end that shows Hermes's approval prompts). The local terminal is attended when
    someone is there to answer (`terminal_attends`), and the TUI, desktop app and editors unless Hermes says nobody
    can answer there (`app_attends`). In a gateway any other surface is not: a terminal on the
    gateway's own stdin (one started in the foreground) answers no session's approvals."""
    if _never_attended(env):
        return True
    if subagent or platform in UNATTENDED_PLATFORMS:
        return True
    if platform in APP_PLATFORMS:
        return not app_attends()
    if platform in ATTENDED_PLATFORMS or platform in attended_platforms:
        return False
    if platform in TERMINAL_PLATFORMS:
        return not terminal_attends()
    if in_gateway():
        return True
    try:
        return not sys.stdin.isatty()
    except Exception:  # noqa: BLE001
        return False


def owner_attends(
    platform: str,
    env: dict[str, str],
    *,
    subagent: bool = False,
    attended_platforms: frozenset[str] | set[str] = frozenset(),
) -> bool:
    """The session is one the owner attends, from a positive list only: a chat platform, the TUI or the desktop app,
    the local terminal with someone there to answer (`terminal_attends`), or a platform in `attended_platforms`, and
    not a run `is_unattended` names. Any other platform (the curator, webhooks, the API server, an empty or unknown
    one) is not, whatever stdin is: the curator runs inside the terminal's process, and a gateway may run in a
    foreground terminal. Used for Hermes's background saves, whose
    snooze must never reach an unattended run; ordinary calls keep `is_unattended`."""
    if is_unattended(platform, env, subagent=subagent, attended_platforms=attended_platforms):
        return False
    return (
        platform in ATTENDED_PLATFORMS
        or platform in LOCAL_PLATFORMS
        or platform in attended_platforms
    )


#: Where Hermes shows a delegated child's approval prompt in its parent's chat. A child runs on a worker thread that
#: keeps the parent's session context, so on the gateway the child's prompt joins the parent session's approval queue
#: and is answered there, while the session has an approval notifier (`child_asks_in_parent_chat`). Every Hermes
#: surface runs in a gateway, the local ones (the terminal, the TUI, the desktop app and editors) included; a classic
#: terminal outside one answers a child's prompt on the worker thread with nobody asked: deny, or approve with
#: `delegation.subagent_auto_approve`.
CHILD_PROMPT_PLATFORMS = ATTENDED_PLATFORMS | frozenset({"tui", "desktop"})


def shows_child_prompts(platform: str) -> bool:
    """Hermes shows a delegated child's prompt in this platform's chat: a chat platform, the TUI or the desktop app,
    and in a gateway any local session (`CHILD_PROMPT_PLATFORMS`)."""
    return platform in CHILD_PROMPT_PLATFORMS or (platform in LOCAL_PLATFORMS and in_gateway())


def child_asks_in_parent_chat(
    parent_platform: str,
    env: dict[str, str],
    *,
    attended_platforms: frozenset[str] | set[str] = frozenset(),
) -> bool:
    """A delegated sub-agent asks its review in its parent's chat, which recorded that its sub-agents ask there
    (`asks_for_children`), when Hermes can show the prompt now. In a gateway that is while the parent session has an
    approval notifier (`approval_notifier_registered`): Hermes keeps one for each turn of a session, and on a chat
    platform that can take a sub-agent's prompt later, for as long as it can deliver one. A sub-agent still running
    after a local session's turn ended, or after a chat's on a Hermes that keeps none, has nobody to ask: Hermes would
    deny its prompt with nobody asked, so the review is held. For a local parent the parent's own turn was attended;
    the sub-agent's context reads as a delegated child, which the viewer check never counts, so only the notifier and
    what holds every review (a cron session, approvals Hermes approves by itself, a one-shot run) decide."""
    if in_gateway():
        if not approval_notifier_registered():
            return False
        if parent_platform in LOCAL_PLATFORMS:
            return not (_never_attended(env) or single_query({}) or unattended_turn())
    return not is_unattended(parent_platform, env, attended_platforms=attended_platforms)


def children_auto_approved(cfg: dict[str, Any], env: dict[str, str] | None = None) -> bool:
    """`delegation.subagent_auto_approve` is on, read as Hermes reads it (a string by its words, anything else by its
    truth): where nothing can show a sub-agent's prompt, Hermes's own callback for the sub-agent's thread approves it,
    with nobody asked. A sub-agent never asks then: its reviews are held. A config the plugin could not read, or one
    Hermes is told to ignore (`HERMES_IGNORE_USER_CONFIG`), counts as on."""
    if not cfg or _truthy(env or {}, "HERMES_IGNORE_USER_CONFIG"):
        return True
    delegation = cfg.get("delegation")
    value = delegation.get("subagent_auto_approve") if isinstance(delegation, dict) else None
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def asks_for_children(
    platform: str,
    env: dict[str, str],
    *,
    sender_relation: Any,
    sender_basis: Any = (),
    attended_platforms: frozenset[str] | set[str] = frozenset(),
) -> bool:
    """A sub-agent this session delegates to asks its reviews here, in this chat: the owner attends it
    (`owner_attends`), the turn is the owner's own (sender `owner`) outside a group chat (anyone admitted to a group
    may answer a prompt there, and the owner may not be watching a sub-agent's), and Hermes shows a child's prompt on
    this platform (`shows_child_prompts`). Anywhere else the sub-agent's reviews are held for the owner."""
    return (
        sender_relation == "owner"
        and "group_chat" not in (sender_basis if isinstance(sender_basis, list | tuple) else ())
        and shows_child_prompts(platform)
        and owner_attends(platform, env, attended_platforms=attended_platforms)
    )


def trigger_kind(platform: str) -> str:
    if not platform:
        return "unknown"
    return TRIGGER_BY_PLATFORM.get(platform, "message")


def channel_of(platform: str) -> str | None:
    if not platform:
        return None
    if platform in CHANNELS:
        return platform
    if platform in LOCAL_PLATFORMS:
        return "chat"
    if platform in NON_CHAT_PLATFORMS:
        return None
    return "other"


def _env_set(env: dict[str, str], name: str) -> set[str]:
    return {s.strip() for s in env.get(name, "").split(",") if s.strip()}


def _truthy(env: dict[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in ("1", "true", "yes")


def _sender_id(facts: dict[str, str], sender_id: Any) -> str:
    """The turn's actor where Hermes names one (`HERMES_SESSION_ACTOR_ID`, who asked this turn), else the session's
    user (the session route, empty in a shared group session), else the hook's sender id."""
    return facts.get("actor_id") or facts.get("user_id") or (str(sender_id) if sender_id else "")


def sender_id(facts: dict[str, str], sender_id: Any) -> str:
    """The turn's sender id, as the owner check reads it (`_sender_id`)."""
    return _sender_id(facts, sender_id)


def sender_name(facts: dict[str, str]) -> str:
    """The display name the gateway reports for the same sender `_sender_id` picks: the actor's with an actor id, else
    the session user's with a user id; "" otherwise (a hook's sender id comes with no name)."""
    if facts.get("actor_id"):
        return facts.get("actor_name") or ""
    if facts.get("user_id"):
        return facts.get("user_name") or ""
    return ""


def _registry_entry(platform: str) -> Any:
    """Hermes's platform registry entry for `platform` (where a platform a plugin adds names its lists), or None."""
    try:
        from gateway.platform_registry import platform_registry

        return platform_registry.get(platform)
    except Exception:
        return None


def _allowed_users_name(platform: str) -> str:
    """The variable that holds `platform`'s allowed users, as Hermes names it: the platform's registry entry, else the
    bundled name (not always the upper-cased platform: `qqbot` reads `QQ_ALLOWED_USERS`); `<PLATFORM>_ALLOWED_USERS`
    when Hermes names none or cannot say."""
    try:
        from gateway.platform_env import authz_field

        name = authz_field(platform, "allowed_users_env", _registry_entry(platform))
    except Exception:
        name = None
    return name if isinstance(name, str) and name.strip() else f"{platform.upper()}_ALLOWED_USERS"


def _gate_set(env: dict[str, str], name: str) -> set[str]:
    """The ids on allowlist `name` as Hermes reads it for this turn: one gateway can serve several profiles, and then
    Hermes reads the turn's own profile, never the process environment (which may hold another profile's list).
    `env` decides when Hermes's reader is missing or fails."""
    try:
        from gateway.platforms._shared import platform_gate_env

        value = platform_gate_env(name)
    except Exception:
        return _env_set(env, name)
    if not isinstance(value, str):
        return _env_set(env, name)
    return _env_set({name: value}, name)


def platform_allowed_users(platform: str, env: dict[str, str]) -> set[str]:
    """The entries on `platform`'s own allowed users (`_allowed_users_name`), read as Hermes reads them for this turn
    (`_gate_set`). Outside a turn's profile Hermes reads the process environment, as `env` usually is."""
    return _gate_set(env, _allowed_users_name(platform))


def _allowlisted(platform: str, facts: dict[str, str], sender_id: Any, env: dict[str, str]) -> bool:
    """The sender (`_sender_id`) is individually on the platform's allowed users (`platform_allowed_users`) or
    `GATEWAY_ALLOWED_USERS`, each read as Hermes reads it for this turn (`_gate_set`)."""
    uid = _sender_id(facts, sender_id)
    return bool(uid) and uid in (
        platform_allowed_users(platform, env) | _gate_set(env, "GATEWAY_ALLOWED_USERS")
    )


def sender_of(
    platform: str,
    facts: dict[str, str],
    sender_id: Any,
    env: dict[str, str],
    trust: Any = None,
) -> dict[str, Any]:
    """Who sent the turn. `trust` (`trust.Trust`) adds the owner's trusted users and chats: a trusted user is
    `trusted` (basis `plugin_allowlist:sender`) in any chat, and anyone else in a trusted chat is `trusted` (basis
    `plugin_allowlist:chat`), each with `group_chat` in a group. The owner stays the owner; trusted is never the
    owner."""
    if platform in LOCAL_PLATFORMS:
        return {"relation": "owner", "basis": ["host_allowlist_dm"]}
    if platform in NON_CHAT_PLATFORMS:
        return {"relation": "unknown", "basis": ["none"]}
    chat_type = (facts.get("chat_type") or "").lower()
    if not chat_type:
        return {"relation": "unknown", "basis": ["none"]}
    group = chat_type != "dm"
    if _allowlisted(platform, facts, sender_id, env):
        return {"relation": "owner", "basis": ["group_chat" if group else "host_allowlist_dm"]}
    if trust is not None:
        shared = ["group_chat"] if group else []
        if trust.sender(platform, _sender_id(facts, sender_id)):
            return {"relation": "trusted", "basis": ["plugin_allowlist:sender", *shared]}
        if group and trust.chat(platform, facts) is not None:
            return {"relation": "trusted", "basis": ["plugin_allowlist:chat", "group_chat"]}
    if group:
        return {"relation": "other", "basis": ["group_chat"]}
    return {"relation": "other", "basis": ["host_open_access"]}


def conversation_sender_of(
    platform: str, facts: dict[str, str], sender_id: Any, env: dict[str, str], trust: Any = None
) -> dict[str, Any]:
    """Who wrote a message in the conversation a background save is judged against: `sender_of`.

    While Hermes's write origin is its background review (the review fork or the curator, which may run in
    a context that still holds the owner's chat), nobody is the owner: the sender is unknown."""
    from .skill_review import in_background_review

    if in_background_review():
        return {"relation": "unknown", "basis": ["none"]}
    return sender_of(platform, facts, sender_id, env, trust)


def environ() -> dict[str, str]:
    return dict(os.environ)
