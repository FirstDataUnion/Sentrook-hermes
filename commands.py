"""`/sentrook` in-session commands, each also a `hermes sentrook` subcommand with the same output.

Hermes runs plugin slash commands on gateway chats and in interactive `hermes chat`, without a model
request. Over the API server and `hermes chat --oneshot` the text goes to the model instead, so the
CLI form is the fallback there. Subcommands live in `COMMANDS`; both forms are built from it.

`history` and `why` show past traffic, `report` packs one scan for sending to Sentrook, `grants`, `grant`, `revoke` and `bind` list and change the
grants and channel bindings set by command, `snooze` relaxes review prompts, `allow` and `deny` (and `approve`, the
same as `allow`) answer a call held on an unattended run (see `hold`), `dismiss` takes held calls off the list
unanswered, `passes` lists and revokes what those
answers set (see `passes`), `notify` and `attended` set where notices go and which extra platforms have a person
answering approvals (see `owner_settings`), `me` lists and sets the addresses sent, hashed, as the owner's (see
`owner_hint`), and `setup` shows what would stop Sentrook asking about routine work and
sets it with the screen's code (see `setup`), so only the owner may run them: both forms go through the owner check
(`owner_command`), which audits every attempt. `status` and `help` stay open, but status shows file paths, the scan
host, held-call ids and where notices go only to the owner (in a direct message or on this machine); anyone else, and
anyone in a group chat or server channel, gets a short form (`run_status`).

`notify here` stores the chat the slash command was sent in: Hermes passes the handler that chat (`source`, a
gateway SessionSource). The CLI has no chat, so there it takes `notify <platform>`.

`snooze` and a session `grant` cover the session the slash command was sent from (Hermes passes its
`session_id`). The CLI has no session, so there a snooze needs `--all` and a session grant `--session`.
"""

from __future__ import annotations

import functools
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import (
    always_allow,
    auth,
    build,
    chat_login,
    free_limit,
    grants,
    history,
    hold,
    login,
    owner_hint,
    owner_settings,
    passes,
    report,
    run_now,
    setup,
    skill_review,
    snooze,
    trust,
    trust_hints,
)
from .auth import missing_credentials
from .config import HIDE_SETTING, PluginConfig, hermes_home, resolve_config
from .feedback_host import feedback_for
from .intent import hermes_config
from .owner import refusal
from .planir import PLUGIN_VERSION, session_ref
from .store import Store
from .traffic import TrafficLog

logger = logging.getLogger("sentrook")

#: Who ran an owner-only command: {"basis", "platform", "sender_ref"}.
Who = dict[str, Any]
#: (verb, fn) -> fn wrapped so it runs only for the owner; see `owner_command` in the package.
OwnerGate = Callable[[str, Callable[[str, Who], str]], Callable[[str], str]]
#: How the owner types a subcommand, for usage and hints.
CMD = "/sentrook {}".format
#: The key under which the owner check hands over the chat it judged (chat id and type); `dispatch` takes it off
#: `who` before a subcommand sees `who`, so it is never recorded.
OWNER_CHAT = "_owner_chat"
#: (target, text, on_fail=, on_ok=) -> sends one notice the way held-call notices go (`hold.deliver`).
SendNotice = Callable[..., None]


@dataclass(frozen=True)
class Subcommand:
    summary: str
    #: (text after the subcommand name, plugin settings, env or None for the process env, who ran
    #: it for owner-only subcommands) -> reply
    run: Callable[[str, dict[str, Any], dict[str, str] | None, Who | None], str]
    #: The arguments, as shown in help ("[n]").
    args: str = ""
    owner_only: bool = False
    #: The CLI takes everything after the subcommand (flags included) instead of one optional word.
    cli_rest: bool = False
    #: `run` also gets the current session's id (`session_id`, "" when there is none).
    session: bool = False
    #: `run` also gets the chat the command was sent in (`chat`: platform, chat_id, thread_id, chat_type, and the
    #: chat id and type the owner check judged as owner_chat_id and owner_chat_type; empty when there is none) and
    #: a way to send a notice (`send`, None when there is none).
    chat: bool = False
    #: `run` also gets whether the full text may be shown in the chat the command came from (`full`; true on the CLI).
    viewer: bool = False
    #: `run` also gets a way to post a message into a Hermes session (`inject`: `hold.Inject`, None where this process
    #: has none, as on the CLI).
    inject: bool = False


def _sign_in_route(env: dict[str, str] | None) -> str:
    """How to sign in: `/sentrook login` in a direct message or the login command, or under `plugins.isolation: host`
    (no `hermes sentrook` command line) `/sentrook login` where Hermes's writer can be reached, and the manual route."""
    route = login.sign_in_route(env)
    if route == "chat":
        return "send /sentrook login to the bot in a direct message, or set them in Hermes by hand, see the install guide"
    if route == "by_hand":
        return "set them in Hermes by hand, see the install guide"
    return "send /sentrook login to the bot in a direct message, or run hermes sentrook login on the Hermes machine"


def _credentials_line(missing: list[str], env: dict[str, str] | None, state_dir: Path) -> str:
    """Whether Sentrook is signed in, and with which FIDU account when the sign-in named one."""
    if missing:
        return f"missing {' and '.join(missing)} ({_sign_in_route(env)})"
    # Named only for the credentials in use: not ones set by hand since, or stored but not loaded yet.
    account = login.load_account(state_dir, auth.get_secret(auth.CLIENT_ID_VAR))
    if account is None:
        return "present"
    return f"present, FIDU account {account['account']} (signed in {account['signed_in_at'][:10]})"


#: The sign-in's network, clock and host name for `/sentrook login`; a test replaces it.
LOGIN_DEPS: Callable[[], login.LoginDeps] = login.LoginDeps


def run_login(
    rest: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    who: Who | None = None,
    chat: dict[str, str] | None = None,
    send: SendNotice | None = None,
) -> str:
    """`/sentrook login [cancel]` (`chat_login`): the link goes in the reply; once it is approved, a message to the
    owner's direct message, where the command came from one (none on the machine itself)."""
    if who is None:
        return refusal("login")
    cfg = resolve_config(settings, env)
    target = chat_login.dm_target(chat, who)
    tell = None
    if target and send is not None:
        state_dir = cfg.state_dir

        def tell(text: str) -> None:
            send(target, text, state_dir=state_dir)

    log = _log(cfg)
    return chat_login.chat_login(
        rest,
        chat_login.ChatLoginRun(
            settings=settings,
            env=env,
            deps=LOGIN_DEPS(),
            tell=tell,
            record=lambda record: log.write({**record, "by": who}),
        ),
    )


#: Where the owner sees what the short status leaves out.
SHORT_STATUS_NOTE = (
    "The rest (settings, scan host, held calls, where notices go) is shown only to the owner, in a direct message "
    "with the bot, or on this machine (`hermes chat`, the desktop app, or `hermes sentrook status`)."
)


def _live_folders(cfg: Any) -> list[str]:
    """The folders the owner's live folder grants trust."""
    return [
        g["pattern"]
        for g in grants.effective(cfg, grants.load(cfg.state_dir), datetime.now(UTC), "")
        if g.get("kind") == "folder" and isinstance(g.get("pattern"), str)
    ]


def run_status(
    rest: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    who: Who | None = None,
    *,
    full: bool = True,
) -> str:
    """Config-derived facts and counts from the local traffic log only: no network calls, and
    credentials as present or missing, never values. With `full` false (anyone but the owner, or a group chat or
    server channel) only the version, mode and whether the scanner is set up: no file paths, scan host, held-call ids
    or notice chat."""
    cfg = resolve_config(settings, env)
    ep = cfg.endpoints
    missing = missing_credentials()
    if not full:
        return "\n".join(
            (
                f"Sentrook plugin {PLUGIN_VERSION}",
                f"mode: {cfg.mode}",
                f"scanner: {'set up' if ep.scan.ok and not missing else 'not set up'}",
                SHORT_STATUS_NOTE,
            )
        )
    scan = ep.scan.url + (" (dev endpoints)" if ep.dev else "") if ep.scan.ok else ""
    grant_count, binding_count = grants.counts(cfg, grants.load(cfg.state_dir))
    notify = owner_settings.notify_of(cfg)
    return "\n".join(
        (
            f"Sentrook plugin {PLUGIN_VERSION}",
            f"plugin build: {build.RUNNING.id}",
            *((restart,) if (restart := build.restart_line(cfg.state_dir)) else ()),
            f"mode: {cfg.mode}",
            f"review at: {cfg.review_at:g}, block at: {cfg.block_at:g}",
            f"on scan error: {cfg.on_scan_error}",
            f"scan host: {scan or f'invalid ({ep.scan.reason})'}",
            "credentials: " + _credentials_line(missing, env, cfg.state_dir),
            *filter(None, [chat_login.status_line(cfg.state_dir, datetime.now(UTC))]),
            "traffic log: " + (f"on, {cfg.traffic_log_path}" if cfg.traffic_log_enabled else "off"),
            f"grants: {grant_count}",
            *trust_hints.status_lines(
                cfg.state_dir,
                _live_folders(cfg),
                str(Path.home()),
                CMD("grant"),
                datetime.now(UTC),
            ),
            f"channel bindings: {binding_count}",
            f"setup: {setup.status_line(setup.applied_at(cfg.state_dir), CMD)}",
            f"snooze: {snooze.status_line(snooze.load(cfg.state_dir), datetime.now(UTC))}",
            free_limit.status_line(free_limit.load(cfg.state_dir), datetime.now(UTC)),
            # Plain sentences, the same wherever shown: "Notices: ..." and "Attended platforms: ...".
            owner_settings.notify_line(notify, CMD),
            *((failed,) if (failed := owner_settings.failed_line(cfg)) else ()),
            owner_settings.attended_line(cfg),
            f"held calls: {hold.status_line(cfg.state_dir, notify, datetime.now(UTC))}",
            f"passes: {passes.counts(cfg.state_dir, datetime.now(UTC))}",
            "skill review: "
            + skill_review.status_line(
                skill_review.setting_text(cfg.skill_review, cfg.skill_review_unknown),
                cfg.traffic_log_path if cfg.traffic_log_enabled else None,
            ),
            *(
                ("background saves: " + skill_review.HOST_ISOLATION_TEXT,)
                if skill_review.host_isolated(env)
                else ()
            ),
            "background-save notices: " + skill_review.notice_line(notify),
            _feedback_line(settings, env),
        )
    )


def run_history(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    cfg = resolve_config(settings, env)
    if not cfg.traffic_log_enabled:
        return history.LOG_OFF
    n = history.parse_count(rest)
    if n is None:
        return f"usage: /sentrook history [n], n from 1 to {history.HISTORY_MAX}"
    return history.format_history(history.recent_scans(cfg.traffic_log_path, n), "/sentrook why")


def run_why(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    cfg = resolve_config(settings, env)
    if not cfg.traffic_log_enabled:
        return history.LOG_OFF
    if hold.is_id(rest):
        return hold.why_text(
            cfg.state_dir,
            cfg.traffic_log_path,
            rest,
            datetime.now(UTC),
            CMD,
            show_call=not cfg.hide_tool_calls,
            trust_hint=lambda sref: trust_hints.session_line(
                cfg.state_dir, sref, _live_folders(cfg), str(Path.home()), CMD("grant")
            ),
        )
    match = history.parse_ref(rest)
    if match is None:
        return (
            "usage: /sentrook why [request_id|last], with an id (or its start) from "
            "/sentrook history, or the id in a held-call notice"
        )
    found = history.recent_scans(cfg.traffic_log_path, 1, match)
    if found:
        return history.format_why(
            *found[0], show_call=not cfg.hide_tool_calls, hidden_by=HIDE_SETTING
        )
    if rest.lower() in ("", "last"):
        return history.NO_SCANS
    return f"No scan {rest} in the recent traffic log."


REPORT_USAGE = (
    "usage: /sentrook report [request_id|last] [--drop <field>]..., with an id (or its start) from "
    "/sentrook history; then /sentrook report send <code> to send it"
)


def run_report(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    env = dict(os.environ) if env is None else env
    cfg = resolve_config(settings, env)
    args = report.parse_args(rest)
    if args is None:
        return REPORT_USAGE
    if who is None:
        return refusal("report")
    fb = feedback_for(cfg, lambda: settings, env, hermes_home(env), hermes_config)
    if args.verb == "send":
        return report.send(args.code, CMD, fb)
    if not cfg.traffic_log_enabled:
        return history.LOG_OFF + " Turn it on to send a check: only logged scans can be sent."
    match = history.parse_ref(args.ref)
    if match is None:
        return REPORT_USAGE
    found = report.find(cfg.traffic_log_path, match)
    if found is None:
        if args.ref.lower() in ("", "last"):
            return history.NO_SCANS
        return f"No scan {args.ref} in the recent traffic log."
    return report.screen(found, args.drops, CMD, fb)


def _log(cfg: PluginConfig) -> TrafficLog:
    """The traffic log, showing each record to feedback mode's counter. Counts only: uploads go with scans."""
    env = dict(os.environ)
    counter = feedback_for(cfg, dict, env, hermes_home(env), hermes_config)
    return TrafficLog(
        cfg.traffic_log_path,
        cfg.traffic_log_max_bytes,
        cfg.traffic_log_enabled,
        on_record=counter.observe,
    )


def _changed(
    cfg: PluginConfig, result: tuple[str, dict[str, Any] | None], who: Who, kind: str = "grants"
) -> str:
    """The reply, after writing the change (if any) to the traffic log."""
    reply, record = result
    if record is not None:
        _log(cfg).write({"kind": kind, **record, "by": who})
    return reply


def run_grants(
    rest: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    who: Who | None = None,
    session_id: str = "",
) -> str:
    cfg = resolve_config(settings, env)
    ref = session_ref(session_id, Store(cfg.state_dir).salt()) if session_id else None
    now = datetime.now(UTC)
    listing = grants.format_grants(
        cfg, grants.load(cfg.state_dir), now, CMD, ref, state_dir=cfg.state_dir
    )
    standing = always_allow.format_lines(cfg.state_dir, now, CMD)
    return "\n".join([listing, "", *standing]) if standing else listing


def run_grant(
    rest: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    who: Who | None = None,
    session_id: str = "",
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("grant")
    ref = session_ref(session_id, Store(cfg.state_dir).salt()) if session_id else None
    now = datetime.now(UTC)
    return _changed(cfg, grants.add_grant(cfg.state_dir, rest, ref, who, now, CMD), who)


def run_revoke(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("revoke")
    now = datetime.now(UTC)
    if rest.strip().startswith("aa-"):
        # an Always answer kept for an MCP tool on its server (`always_allow`), listed with the grants
        done = always_allow.revoke(cfg.state_dir, rest.strip(), now)
        if done is not None:
            return _changed(cfg, done, who)
    return _changed(cfg, grants.revoke(cfg.state_dir, cfg, rest, now, CMD), who)


def run_bind(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("bind")
    now = datetime.now(UTC)
    return _changed(cfg, grants.bind(cfg.state_dir, cfg, rest, who, now, CMD), who)


def run_snooze(
    rest: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    who: Who | None = None,
    session_id: str = "",
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("snooze")
    ref = session_ref(session_id, Store(cfg.state_dir).salt()) if session_id else None
    now = datetime.now(UTC)
    return _changed(cfg, snooze.run(cfg.state_dir, rest, ref, who, now, CMD), who, "snooze")


def _answer(verb: str) -> Callable[..., str]:
    def run(
        rest: str,
        settings: dict[str, Any],
        env: dict[str, str] | None = None,
        who: Who | None = None,
        inject: hold.Inject | None = None,
    ) -> str:
        cfg = resolve_config(settings, env)
        if who is None:
            return refusal(verb)
        log = _log(cfg)
        # `allow` on a cron job's hold starts the job again now, unless a guard applies (`run_now`).
        starter = run_now.Adapter(
            run_now.home(dict(env) if env is not None else dict(os.environ)),
            cfg.state_dir,
            observe=cfg.mode == "observe",
            now=lambda: datetime.now(UTC),
        )
        return hold.answer(
            cfg.state_dir,
            verb,
            rest,
            who,
            datetime.now(UTC),
            CMD,
            log.write,
            run_now=starter,
            inject=inject,
        )

    return run


run_allow = _answer("allow")
run_deny = _answer("deny")
run_approve = _answer("approve")


def run_dismiss(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("dismiss")
    log = _log(cfg)
    return hold.dismiss(cfg.state_dir, rest, who, datetime.now(UTC), CMD, log.write)


def run_passes(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("passes")
    op, _, arg = rest.strip().partition(" ")
    now = datetime.now(UTC)
    if not op or op.lower() == "list":
        return passes.format_passes(cfg.state_dir, now, CMD)
    if op.lower() != "revoke":
        return f"usage: {CMD('passes')} [revoke <id>]"
    return _changed(cfg, passes.revoke(cfg.state_dir, arg, now), who, "passes")


def run_notify(
    rest: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    who: Who | None = None,
    chat: dict[str, str] | None = None,
    send: SendNotice | None = None,
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("notify")
    now = datetime.now(UTC)
    result = owner_settings.run_notify(cfg, rest, chat or {}, who, now, CMD, send)
    return _changed(cfg, result, who, "settings")


def run_attended(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("attended")
    now = datetime.now(UTC)
    return _changed(cfg, owner_settings.run_attended(cfg, rest, who, now, CMD), who, "settings")


def run_me(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("me")
    now = datetime.now(UTC)
    return _changed(cfg, owner_hint.run_me(cfg, rest, who, now, CMD), who, "settings")


def _run_trust(
    kind: str,
    rest: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    who: Who | None = None,
    chat: dict[str, str] | None = None,
    send: SendNotice | None = None,
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal(f"trust-{kind}")
    here = dict(chat or {})
    here["chat_id"] = here.get("owner_chat_id") or here.get("chat_id") or ""
    result = trust.run(
        cfg,
        kind,
        rest,
        who,
        here,
        dict(os.environ) if env is None else env,
        datetime.now(UTC),
        CMD,
        lambda fn: owner_settings._change(cfg.state_dir, fn),
    )
    return _changed(cfg, result, who, "settings")


def run_trust_chat(
    rest: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    who: Who | None = None,
    chat: dict[str, str] | None = None,
    send: SendNotice | None = None,
) -> str:
    return _run_trust("chat", rest, settings, env, who, chat, send)


def run_trust_user(
    rest: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    who: Who | None = None,
    chat: dict[str, str] | None = None,
    send: SendNotice | None = None,
) -> str:
    return _run_trust("user", rest, settings, env, who, chat, send)


def run_setup(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    cfg = resolve_config(settings, env)
    if who is None:
        return refusal("setup")
    log = _log(cfg)
    return setup.run(
        cfg,
        rest,
        who,
        datetime.now(UTC),
        CMD,
        log.write,
        home=hermes_home(dict(os.environ) if env is None else env),
        host_cfg=hermes_config(),
    )


FEEDBACK_USAGE = f"usage: {CMD('feedback')} [show|on|off|forget]"


def run_feedback(
    rest: str, settings: dict[str, Any], env: dict[str, str] | None = None, who: Who | None = None
) -> str:
    """Feedback mode, off until the owner turns it on: `on` starts counting and the daily upload; `show` prints the
    next upload exactly as it will be sent; `off` stops counting and uploads; `forget` empties the outbox and asks the server to delete what it holds for this install."""
    verb = rest.strip().lower() or "show"
    if verb not in ("show", "on", "off", "forget"):
        return FEEDBACK_USAGE
    if who is None:
        return refusal("feedback")
    env = dict(os.environ) if env is None else env
    fb = feedback_for(
        resolve_config(settings, env), lambda: settings, env, hermes_home(env), hermes_config
    )
    if verb == "show":
        return fb.show()
    if verb == "forget":
        return fb.forget()
    return fb.set_off(verb == "off")


def _feedback_line(settings: dict[str, Any], env: dict[str, str] | None) -> str:
    env = dict(os.environ) if env is None else env
    fb = feedback_for(
        resolve_config(settings, env), lambda: settings, env, hermes_home(env), hermes_config
    )
    if fb.is_off():
        return f"feedback mode: off (usage counts are sent only after {CMD('feedback on')})"
    return f"feedback mode: on (daily usage counts; {CMD('feedback show')})"


#: Where every option of every command is described.
COMMANDS_PAGE = "https://firstdataunion.org/sentrook/docs/hermes/commands/"

#: The help list, in groups: each line is what to type after `/sentrook` and, in plain words, what it does. It names
#: the common forms only; `COMMANDS_PAGE` has every option. Every command but `approve` (an old name for `allow`) is
#: listed. The OpenClaw plugin's list is the same but for `attended` (integrations/fixtures/help/help.json).
HELP: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    (
        "Getting set up",
        (
            ("status", "Is Sentrook signed in and working?"),
            ("login", "Sign in with your FIDU account."),
            ("notify here", "Send Sentrook's notices to this chat."),
            (
                "attended add <platform>",
                "A platform where you answer Hermes's approval prompts yourself.",
            ),
            (
                "setup",
                "Show your setup list: routine work Sentrook can stop asking you about, and a code to accept it.",
            ),
            (
                "setup apply <code>",
                "Accept everything on the list, using its code. Add item numbers (1,3) to accept only those.",
            ),
        ),
    ),
    (
        "Calls held while nobody was watching",
        (
            ("allow <id>", "Let the held call run. The id is in Sentrook's notice."),
            ("deny <id>", "Refuse it: that job is refused the same call for 30 days."),
            ("dismiss <id>", "Take it off the list without answering (all: every held call)."),
            ("passes", "What your answers have allowed or refused."),
        ),
    ),
    (
        "What Sentrook did",
        (
            ("history", "The last 10 checks (add a number for more)."),
            (
                "why <id>",
                "Why Sentrook allowed, asked about or blocked one call (last: the latest).",
            ),
            (
                "report <id>",
                "Send us a check Sentrook got wrong. It shows exactly what would be sent first.",
            ),
        ),
    ),
    (
        "Allowing routine work yourself",
        (
            ("grants", "What Sentrook lets through without asking, with each one's id."),
            (
                "grant <kind> <pattern>",
                "Let a website, file, tool provider or repo through in this chat (--persistent: everywhere).",
            ),
            ("revoke <id>", "Remove a grant."),
            ("bind add <channel>", "A chat channel your jobs normally post to."),
            (
                "snooze",
                "For an hour, let through calls that would ask you first in this chat (off: end it).",
            ),
        ),
    ),
    (
        "People and chats you know",
        (
            ("trust-chat add <chat>", "A group chat whose members you all know."),
            ("trust-user add <person>", "A person you know."),
            (
                "me add <address>",
                "An address of yours, such as your email, so a call sending to it is sending to you.",
            ),
        ),
    ),
    (
        "Other",
        (
            ("feedback", "Usage counts: off until you turn them on, and how to see or stop them."),
            ("help", "This list."),
        ),
    ),
)


def run_help(
    rest: str = "",
    settings: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    who: Who | None = None,
) -> str:
    width = max(len(CMD(usage)) for _, lines in HELP for usage, _ in lines)
    out = [
        "Sentrook commands. Only the owner can run them, except status and help: in your own direct message to the",
        "bot, or as hermes sentrook <command> on the machine.",
    ]
    for title, lines in HELP:
        out += ["", title, *(f"  {CMD(usage).ljust(width)}  {text}" for usage, text in lines)]
    out += [
        "",
        f"Every option: {COMMANDS_PAGE}",
        "Where /sentrook goes to the model (API server, --oneshot): hermes sentrook <command>",
    ]
    if settings is not None:
        cfg = resolve_config(settings, env)
        out.append(owner_settings.notify_line(owner_settings.notify_of(cfg), CMD))
        out.append(owner_settings.attended_line(cfg))
    return "\n".join(out)


COMMANDS: dict[str, Subcommand] = {
    "status": Subcommand(
        "plugin version, mode and whether the scanner is set up; for the owner outside a group or channel, also "
        "thresholds, scan host, credentials present, traffic log, grants, snooze, held calls, skill review",
        run_status,
        viewer=True,
    ),
    "login": Subcommand(
        "sign in with your FIDU account from your own direct message to the bot: the reply gives a link and a code "
        "to approve on any device, and Sentrook says in that chat when it is connected, naming the account that "
        "approved it; no restart is needed; cancel stops a sign-in that is waiting (on the machine: hermes sentrook "
        "login)",
        run_login,
        args="[cancel]",
        owner_only=True,
        chat=True,
    ),
    "history": Subcommand(
        f"last n scans (default {history.HISTORY_DEFAULT}, at most {history.HISTORY_MAX}): "
        "time, session, tool, risk, action, review",
        run_history,
        args="[n]",
        owner_only=True,
    ),
    "why": Subcommand(
        "one scan's risk, tier scores, reason codes and entities; for a held call's id, also the "
        "hold, the answers it offers and the grant Sentrook suggests",
        run_why,
        args="[request_id|last]",
        owner_only=True,
    ),
    "report": Subcommand(
        "send Sentrook a scan it got wrong: shows the check stripped of personal details, exactly as it "
        "would be sent; --drop removes more; send <code> sends it",
        run_report,
        args="[request_id|last] [--drop <field>] | send <code>",
        owner_only=True,
        cli_rest=True,
    ),
    "grants": Subcommand(
        "grants in force: from config (read-only) and set by command",
        run_grants,
        owner_only=True,
        session=True,
    ),
    "grant": Subcommand(
        "add a grant: kind destination|file|provider|repo; flags --persistent (default: this session "
        "only, not cron jobs, subagents or other chats), --session <ref> (from history), "
        "--allows read,write (file only), --expires 12h",
        run_grant,
        args="<kind> <pattern> [flags]",
        owner_only=True,
        cli_rest=True,
        session=True,
    ),
    "revoke": Subcommand(
        "remove a grant set by command, or an Always answer kept for an MCP tool",
        run_revoke,
        args="<id>",
        owner_only=True,
        cli_rest=True,
    ),
    "bind": Subcommand(
        "list, add or remove a channel binding (an expected delivery destination)",
        run_bind,
        args="add|remove|list [channel]",
        owner_only=True,
        cli_rest=True,
    ),
    "snooze": Subcommand(
        "allow review prompts in this session (--all: every session) for a duration, default "
        "1h, at most 24h; in beta, blocks in a chat you attend ask instead, with a warning, except "
        "changes to Sentrook itself; never enforced reviews or unattended runs; off; status",
        run_snooze,
        args="[duration|off|status] [--all]",
        owner_only=True,
        cli_rest=True,
        session=True,
    ),
    "allow": Subcommand(
        "answer a call held on an unattended run, by the id in Sentrook's notice, within 7 days: run the "
        "cron job again now, letting the call through once in that run (now: even when the held run had "
        "already sent or written something; later: on the job's next scheduled run instead), or with always "
        "for 30 days on that job, where the notice offers it; all, on the id a run's end line names, also lets "
        "the calls that line listed through once in that run; on a call held in a session with no job, lets "
        "the same call through once and tells the agent there it may retry, where Hermes lets Sentrook post "
        "into the session; Sentrook never runs the held call itself",
        run_allow,
        args="<id> [now|later|always|all]",
        owner_only=True,
        cli_rest=True,
        inject=True,
    ),
    "deny": Subcommand(
        "refuse a call held on a cron job, by the id in Sentrook's notice: that job is refused the same "
        "call for 30 days, with no more notices",
        run_deny,
        args="<id>",
        owner_only=True,
        cli_rest=True,
    ),
    "dismiss": Subcommand(
        "take a held call (or all of them) off the waiting list without answering it, as if it had expired now: "
        "the call never runs and nothing is set, so a call like it is held again",
        run_dismiss,
        args="<id>|all",
        owner_only=True,
        cli_rest=True,
    ),
    "approve": Subcommand(
        "the same as allow (kept for one release)",
        run_approve,
        args="<id>",
        owner_only=True,
        cli_rest=True,
        inject=True,
    ),
    "passes": Subcommand(
        "passes and denials your answers to held calls set, with their use counts; revoke one by its id",
        run_passes,
        args="[revoke <id>]",
        owner_only=True,
        cli_rest=True,
    ),
    "notify": Subcommand(
        "where Sentrook's notices go (held calls on scheduled jobs and other runs nobody watches): here "
        "stores this chat; <platform> its home channel (from the terminal); off goes back to owner_channel "
        "in config; status",
        run_notify,
        args="here|off|status|<platform>",
        owner_only=True,
        cli_rest=True,
        chat=True,
    ),
    "attended": Subcommand(
        "list, add or remove a platform where a person answers Hermes's approval prompts; adding one "
        "loosens Sentrook (a review there asks instead of holding the call), and one Sentrook treats as "
        "unattended needs --confirm",
        run_attended,
        args="add|remove|list [platform] [--confirm]",
        owner_only=True,
        cli_rest=True,
    ),
    "me": Subcommand(
        "what Sentrook sends about who you are (hashed), so a call that assigns or sends to you where you said "
        '"me" is not read as naming someone else; add or remove an address of yours (your email, another '
        "account); adding needs --confirm",
        run_me,
        args="[add|remove <address>] [--confirm]",
        owner_only=True,
        cli_rest=True,
    ),
    "trust-chat": Subcommand(
        "list, add or remove a group chat whose members you all know: their messages count as from someone you "
        "trust, not a stranger (never as yours); members answer its reviews unless added with --owner-only; "
        "adding needs --confirm",
        run_trust_chat,
        args="add|remove|list [<platform>:<chat id>] [--owner-only] [--confirm]",
        owner_only=True,
        cli_rest=True,
        chat=True,
    ),
    "trust-user": Subcommand(
        "list, add or remove a person you know: their messages count as from someone you trust, not a "
        "stranger (never as yours); adding needs --confirm",
        run_trust_user,
        args="add|remove|list [<platform>:<user id>] [--confirm]",
        owner_only=True,
        cli_rest=True,
        chat=True,
    ),
    "setup": Subcommand(
        "what would stop Sentrook asking about routine work: channels your cron jobs deliver to, your MCP "
        "servers, grants Sentrook suggested on reviews you approved, and the agent's proposals, each described by "
        "Sentrook; apply <code> [1,3] [--expires 90d | --until-revoked] sets them with the code the list shows; "
        "discard <id> drops an agent proposal",
        run_setup,
        args="[apply <code> [1,3] | discard <id>]",
        owner_only=True,
        cli_rest=True,
    ),
    "feedback": Subcommand(
        "feedback mode: daily usage counts (no requests, arguments, names or messages), off until you turn it on; "
        "on starts counting and sending once a day; show prints the next upload exactly as it will be sent; off "
        "stops counting and sending; forget deletes the local counts and what our server holds for this install",
        run_feedback,
        args="[show|on|off|forget]",
        owner_only=True,
        cli_rest=True,
    ),
    "help": Subcommand(
        "this list, and where notices go and which platforms are attended", run_help
    ),
}


#: The reply to `/sentrook` followed by a word that names no command.
NOT_RECOGNISED = "Command not recognised. Please try /sentrook help for a list of commands."


def dispatch(
    raw_args: str,
    settings: dict[str, Any],
    env: dict[str, str] | None = None,
    gate: OwnerGate | None = None,
    session_id: str = "",
    chat: dict[str, str] | None = None,
    send: SendNotice | None = None,
    full_status: Callable[[], bool] | None = None,
    inject: hold.Inject | None = None,
) -> str:
    """Run the named subcommand; empty input gets the help text and an unknown word `NOT_RECOGNISED`. An owner-only
    subcommand runs through `gate`, and is refused without one. `session_id` is the session the
    command was sent from ("" for none); `chat` the chat (empty for none, as on the CLI); `send`
    sends a notice from this process; `full_status` says whether `status` may show its full text in this chat
    (unset on the CLI, which shows it all); `inject` posts a message into a Hermes session (unset on the CLI)."""
    name, _, rest = (raw_args or "").strip().partition(" ")
    name = name.lower()
    if not name:
        return run_help(settings=settings, env=env)
    cmd = COMMANDS.get(name)
    if cmd is None:
        return NOT_RECOGNISED
    if not cmd.owner_only:
        if cmd.viewer:
            return cmd.run(rest.strip(), settings, env, full=full_status() if full_status else True)
        return cmd.run(rest.strip(), settings, env)
    if gate is None:
        return refusal(name)
    extra: dict[str, Any] = {"session_id": session_id} if cmd.session else {}

    def run(r: str, who: Who) -> str:
        who = dict(who)
        judged = who.pop(OWNER_CHAT, None) or {}
        more = dict(extra)
        if cmd.chat:
            more["chat"] = {
                **(chat or {}),
                "owner_chat_id": str(judged.get("chat_id") or ""),
                "owner_chat_type": str(judged.get("chat_type") or ""),
            }
            more["send"] = send
        if cmd.inject:
            more["inject"] = inject
        return cmd.run(r.strip(), settings, env, who, **more)

    return gate(name, run)(rest)


def chat_of(source: Any) -> dict[str, str]:
    """The chat a slash command was sent in, from the gateway SessionSource Hermes passes the handler: platform,
    chat id, thread id and chat type ("" for each it does not give). Empty without one (the local terminal)."""
    if source is None:
        return {}
    platform = getattr(source, "platform", None)
    platform = getattr(platform, "value", platform)

    def text(v: Any) -> str:
        return str(v).strip() if isinstance(v, (str, int)) and str(v).strip() else ""

    return {
        "platform": text(platform).lower(),
        "chat_id": text(getattr(source, "chat_id", None)),
        "thread_id": text(getattr(source, "thread_id", None)),
        "chat_type": text(getattr(source, "chat_type", None)).lower(),
    }


def register_slash(
    ctx: Any,
    settings: Callable[[], dict[str, Any]],
    gate: OwnerGate,
    full_status: Callable[..., bool] = lambda **_kw: False,
) -> None:
    """`full_status(platform=...)` says whether the sender may see the full status here (the owner check, without
    its audit record); the short form when it is not given."""

    def handler(raw_args: str = "", **context: Any) -> str:
        try:
            sid = context.get("session_id")
            platform = context.get("platform")
            if isinstance(platform, str) and platform.strip():
                gate_here: OwnerGate = functools.partial(gate, platform=platform.strip())
                full_here = functools.partial(full_status, platform=platform.strip())
            else:
                gate_here = gate
                full_here = full_status
            return dispatch(
                raw_args,
                settings(),
                gate=gate_here,
                session_id=sid if isinstance(sid, str) else "",
                chat=chat_of(context.get("source")),
                send=functools.partial(hold.deliver, ctx),
                full_status=full_here,
                inject=functools.partial(hold.post_note, ctx),
            )
        except Exception as exc:  # noqa: BLE001 - a reply beats a stack trace in the chat
            logger.warning("/sentrook failed: %s", exc)
            return f"/sentrook failed ({type(exc).__name__}); see the Hermes log."

    ctx.register_command(
        name="sentrook",
        handler=handler,
        description=(
            "Sentrook plugin status, scan history, grants, snooze, held calls, notices, attended "
            "platforms and help"
        ),
        args_hint=" | ".join(f"{name} {c.args}".rstrip() for name, c in COMMANDS.items()),
    )
