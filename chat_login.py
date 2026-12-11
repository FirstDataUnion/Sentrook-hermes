"""`/sentrook login`: sign in from the owner's own direct message to the bot, for owners who talk to Hermes only from a
chat app and have no terminal on the machine it runs on.

The same device sign-in as `hermes sentrook login` (`login`): the reply gives the link and the code; the wait for
approval runs in this process in the background, one sign-in at a time per Hermes home, and ends when the code expires
or with `/sentrook login cancel`. Once approved, the credentials are stored through Hermes's own `.env` writer, which
also puts them into the running process (or the profile's secret scope), and the plugin's scan token is dropped, so no
restart is needed. The owner is told in the same direct message, with the FIDU account that approved it when the
identity service names one. On the machine itself (`hermes chat`, the desktop app), which Sentrook cannot send to,
`/sentrook status` shows how the last one ended.

Owner only, and never in a group or channel (the owner check, `owner_command`): whoever approves the link chooses the
account the plugin scans with, so the link goes only where the owner alone reads it. Under `plugins.isolation: host`
the plugin runs in Hermes's plugin host, where Hermes's writer stores the credentials and puts them into the host's
own environment, which is where the plugin reads them; when Hermes cannot store them there, the reply says to set them
by hand. A command run for another profile than the process's own (a multiplexing gateway) is refused: Hermes's
writer would store the credentials for the wrong profile.

A cancel stops the waiting between polls, never a poll the identity service is answering: once it hands the
credentials over, it has already replaced this machine's earlier ones, so they are stored even when a cancel came in
meanwhile, and the owner is told so.
"""

from __future__ import annotations

import contextvars
import json
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import consent, login, skill_review
from .auth import CLIENT_ID_VAR, clear_scan_token_cache
from .config import resolve_config
from .intent import LOCAL_PLATFORMS, NON_CHAT_PLATFORMS, NOT_ATTENDED_PLATFORMS
from .owner_settings import _CHAT_ID, _PLATFORM, Notify

CMD = "/sentrook login"
USAGE = f"usage: {CMD} [cancel]"
CANCELLED = "Sign-in cancelled. Nothing was changed."
NOTHING_WAITING = "No sign-in is waiting."
STARTING = f"A sign-in is starting. Send {CMD} again in a moment to see its link."
NO_RESTART = "Sentrook checks tool calls from now on; no restart is needed."
APPROVED_BEFORE_CANCEL = "The sign-in was approved before it could be cancelled."
BY_HAND = "This Hermes cannot store Sentrook's credentials from a chat. Set them in Hermes by hand (see the install guide)."
ROUTED = (
    "This chat is served for another Hermes profile, where Sentrook cannot store credentials from a chat. Run "
    "hermes sentrook login for that profile on the machine Hermes runs on (or set them by hand, see the install guide)."
)
#: Where the outcome of the last chat sign-in is kept, for status.
OUTCOME_FILE = "chat-login.json"
#: How long status shows an outcome other than connected.
_OUTCOME_SHOWN = timedelta(hours=24)


def RETRY(sentence: bool) -> str:  # noqa: N802 - a constant-like callable, as login.CLI_RETRY
    return login._again(sentence, cmd=CMD, verb="send")


class _Cancelled(Exception):
    """The owner cancelled the sign-in, or a later one replaced it."""


@dataclass
class ChatLoginRun:
    """What a chat sign-in reaches outside itself; tests replace each one."""

    settings: dict[str, Any]
    env: dict[str, str] | None
    #: Network, clock and host name; `save` stores the credentials (Hermes's writer when None).
    deps: login.LoginDeps
    #: Sends one message to the owner's direct message; None where there is none to send to.
    tell: Callable[[str], None] | None
    #: Writes one record to the traffic log (no link, code or account).
    record: Callable[[dict[str, Any]], None] | None = None
    #: Drops the scan token, so the next scan uses the new credentials.
    apply: Callable[[dict[str, str]], None] = lambda _values: clear_scan_token_cache()
    status_cmd: str = "/sentrook status"


@dataclass
class _Flow:
    """One sign-in. `phase` is `starting` (getting the code), `waiting` (between polls), `polling` (a poll is out) or
    `answered` (the credentials were handed over); a cancel can stop the first two only."""

    state_dir: Path
    tell: Callable[[str], None] | None
    afterwards: str
    record: Callable[[dict[str, Any]], None]
    stop: threading.Event = field(default_factory=threading.Event)
    phase: str = "starting"
    url: str = ""
    user_code: str = ""
    deadline: float = 0.0
    now: Callable[[], float] = time.monotonic
    #: A cancel came in while a poll was out.
    cancel_late: bool = False


_lock = threading.Lock()
#: The sign-in waiting in each Hermes home this process serves.
_active: dict[str, _Flow] = {}
_threads: list[threading.Thread] = []


def wait_for_chat_logins(timeout: float = 10.0) -> None:
    """Waits for every sign-in still running in the background (tests, shutdown)."""
    for t in list(_threads):
        t.join(timeout)


def reset() -> None:
    """Ends every waiting sign-in without saving anything (tests)."""
    with _lock:
        for flow in _active.values():
            flow.stop.set()
        _active.clear()


def _home_key(state_dir: Path) -> str:
    """The Hermes home in effect for this command (Hermes's context-local one where it has it)."""
    try:
        from hermes_constants import get_hermes_home
    except ImportError:
        return str(Path(state_dir).resolve())
    try:
        return str(Path(get_hermes_home()).resolve())
    except Exception:  # noqa: BLE001
        return str(Path(state_dir).resolve())


def dm_target(chat: dict[str, str] | None, who: dict[str, Any] | None) -> str | None:
    """The owner's direct message the command came from, as `hermes send --to` takes it; None on the machine itself,
    in a chat that is not a direct message, or when the chat the owner check judged is not this one."""
    chat, who = chat or {}, who or {}
    platform = (chat.get("platform") or "").strip().lower()
    if (
        not _PLATFORM.fullmatch(platform)
        or platform in LOCAL_PLATFORMS
        or platform in NON_CHAT_PLATFORMS
        or platform in NOT_ATTENDED_PLATFORMS
    ):
        return None
    if "local_terminal" in (who.get("basis") or []) or who.get("platform") != platform:
        return None
    chat_id = chat.get("chat_id") or ""
    judged = chat.get("owner_chat_id") or ""
    if judged and judged != chat_id:
        return None
    if (chat.get("chat_type") or chat.get("owner_chat_type") or "").lower() != "dm":
        return None
    if not (chat_id and _CHAT_ID.fullmatch(chat_id)):
        return None
    thread = chat.get("thread_id") or ""
    return Notify(platform, chat_id, thread if thread and _CHAT_ID.fullmatch(thread) else "").to


# ---- how the last one ended, for status --------------------------------------------------------------------------

_OUTCOME_TEXT = {
    "connected": "connected",
    "expired": "the code expired before it was approved",
    "denied": "denied in the browser",
    "save_failed": "approved, but the credentials could not be stored",
    "failed": "failed",
    "cancelled": "cancelled",
}


def _save_outcome(state_dir: Path, outcome: str, detail: str | None) -> None:
    path = Path(state_dir) / OUTCOME_FILE
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_name(f"{path.name}.{os.getpid()}-{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(
                {"outcome": outcome, "detail": detail, "at": datetime.now(UTC).isoformat()}, fh
            )
            fh.write("\n")
        os.replace(tmp, path)
    except OSError:
        pass


def status_line(state_dir: Path, now: datetime) -> str | None:
    """The status line about chat sign-ins, or None: one waiting for this Hermes home, or how the last one ended when
    that was not a connection and was less than a day ago (where the chat it started from could not be told, `hermes
    chat` or the desktop app, this is where the owner sees it)."""
    with _lock:
        if _home_key(state_dir) in _active:
            return f"chat sign-in: waiting for approval ({CMD} cancel stops it)"
    try:
        raw = json.loads((Path(state_dir) / OUTCOME_FILE).read_text(encoding="utf-8"))
        outcome = raw.get("outcome")
        at = datetime.fromisoformat(raw.get("at"))
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    if outcome not in _OUTCOME_TEXT or outcome == "connected" or now - at > _OUTCOME_SHOWN:
        return None
    detail = raw.get("detail")
    extra = f" ({detail})" if outcome == "failed" and isinstance(detail, str) else ""
    return f"chat sign-in: the last one {_OUTCOME_TEXT[outcome]}{extra}, {at.astimezone(UTC):%Y-%m-%d %H:%M} UTC"


def _failure_of(message: str) -> tuple[str, str]:
    """The outcome a failure message stands for, and its first sentence (written by this plugin, never the server)."""
    detail = message.split(". ")[0].rstrip(".") + "."
    if message.startswith("The code expired"):
        return "expired", detail
    if message.startswith("Sign-in was denied"):
        return "denied", detail
    if message.startswith("Signed in, but"):
        return "save_failed", detail
    return "failed", detail


# ---- the command --------------------------------------------------------------------------------------------------


def _minutes(seconds: float) -> str:
    m = max(1, -(-int(seconds) // 60))
    return f"{m} {'minute' if m == 1 else 'minutes'}"


def _link_lines(url: str, user_code: str, seconds: float, afterwards: str) -> str:
    return "\n".join(
        [
            "Sign in to connect Sentrook:",
            "",
            url,
            "",
            "Open the link on any device, sign in or create a free FIDU account, and check the code matches: "
            + user_code,
            f"The code expires in {_minutes(seconds)}. {afterwards}",
            f"To stop: {CMD} cancel",
        ]
    )


def _afterwards(run: ChatLoginRun) -> str:
    if run.tell is not None:
        return "Sentrook says here when it is connected."
    return f"Once you have approved, send {run.status_cmd} here to check it is connected."


def _cancel(key: str, run: ChatLoginRun) -> str:
    with _lock:
        flow = _active.get(key)
        if flow is None:
            return NOTHING_WAITING
        flow.stop.set()
        if flow.phase in ("polling", "answered"):
            # The identity service may be handing the credentials over right now; once it has, the earlier ones are
            # gone. No poll starts after this, and the one out is answered in full.
            flow.cancel_late = True
            where = "here" if flow.tell is not None else f"in {run.status_cmd}"
            return (
                "The identity service is answering this sign-in right now, so it can no longer be cancelled. If you "
                f"approved it, Sentrook keeps the new credentials and says so {where}; if not, nothing is changed."
            )
        del _active[key]
    flow.record({"kind": "login", "route": "chat", "outcome": "cancelled"})
    _save_outcome(flow.state_dir, "cancelled", None)
    return CANCELLED


def chat_login(rest: str, run: ChatLoginRun) -> str:
    """`/sentrook login [cancel]` for the owner; returns the reply."""
    op = rest.strip().lower()
    cfg = resolve_config(run.settings, run.env)
    key = _home_key(cfg.state_dir)
    if op == "cancel":
        return _cancel(key, run)
    if op:
        return USAGE
    if login.serves_routed_profile():
        return ROUTED

    deps = run.deps
    save = deps.save
    if save is None:
        if not login.hermes_can_save():
            return BY_HAND
        save = login.save_with_hermes
    issuer = cfg.endpoints.issuer
    if not issuer.ok:
        return f"Sign-in failed: the OIDC issuer setting is not usable ({issuer.reason})."
    name = login.clean_device_name(None, deps.hostname())
    record = run.record or (lambda _r: None)

    with _lock:
        waiting = _active.get(key)
        if (
            waiting is not None
            and waiting.phase == "waiting"
            and waiting.deadline - waiting.now() <= 0
        ):
            waiting.stop.set()
            del _active[key]
            waiting = None
        if waiting is not None:
            if waiting.phase == "starting":
                return STARTING
            left = max(waiting.deadline - waiting.now(), 1)
            return "A sign-in is already waiting for approval.\n\n" + _link_lines(
                waiting.url, waiting.user_code, left, waiting.afterwards
            )
        # The slot is taken before the first request, so two at once never start two sign-ins.
        flow = _Flow(cfg.state_dir, run.tell, _afterwards(run), record, now=deps.now)
        _active[key] = flow

    def flow_http(url: str, **kw: Any) -> tuple[int, Any, dict[str, str]]:
        with _lock:
            if flow.stop.is_set() and flow.phase in ("starting", "waiting"):
                raise _Cancelled
            if flow.phase == "waiting":
                flow.phase = "polling"
        try:
            status, body, headers = deps.http(url, **kw)
        except Exception:
            with _lock:
                if flow.phase == "polling":
                    flow.phase = "waiting"
            raise
        with _lock:
            if flow.phase == "polling":
                flow.phase = "answered" if status == 200 else "waiting"
        return status, body, headers

    def flow_sleep(seconds: float) -> None:
        if deps.sleep is time.sleep:
            flow.stop.wait(seconds)
        else:
            deps.sleep(seconds)
        if flow.stop.is_set():
            raise _Cancelled

    flow_deps = login.LoginDeps(
        http=flow_http, sleep=flow_sleep, now=deps.now, hostname=deps.hostname, timeout=deps.timeout
    )

    def release() -> None:
        with _lock:
            if _active.get(key) is flow:
                del _active[key]

    try:
        pending = login.start_sign_in(
            issuer.url.rstrip("/"), name, login.device_id(cfg.state_dir), flow_deps, RETRY
        )
    except _Cancelled:
        release()
        return CANCELLED
    except login.LoginError as exc:
        release()
        return str(exc)
    except OSError as exc:
        release()
        return f"Sign-in failed: could not reach the identity service ({type(exc).__name__}). Try again later."

    with _lock:
        if flow.stop.is_set() or _active.get(key) is not flow:
            return CANCELLED
        flow.url, flow.user_code = pending.url, pending.user_code
        flow.deadline = deps.now() + pending.expires_in
        flow.phase = "waiting"
    record({"kind": "login", "route": "chat", "outcome": "started"})

    def finished(outcome: str, text: str | None, detail: str | None = None) -> None:
        release()
        record({"kind": "login", "route": "chat", "outcome": outcome})
        _save_outcome(flow.state_dir, outcome, detail)
        if text is not None and flow.tell is not None:
            flow.tell(text)

    def work() -> None:
        try:
            signed_in = pending.finish()
        except _Cancelled:
            # Cancelled between polls: the cancel already said so, unless it came while a poll was out.
            if flow.cancel_late:
                finished("cancelled", None)
            else:
                release()
            return
        except login.LoginError as exc:
            finished(*_told(str(exc)))
            return
        except Exception as exc:  # noqa: BLE001 - told to the owner, never raised into Hermes
            finished(
                *_told(
                    f"Sign-in failed: could not reach the identity service ({type(exc).__name__}). {RETRY(True)}"
                )
            )
            return
        # The credentials are handed over: the identity service has replaced this machine's earlier ones, so they
        # are stored even after a late cancel. A cancel that answered "nothing was changed" never gets here: no poll
        # starts after it.
        with _lock:
            if _active.get(key) is not flow and not flow.cancel_late:
                return
        try:
            save(signed_in.values)
        except login.SaveFailed as exc:
            finished(*_told(str(exc), "save_failed"))
            return
        except Exception as exc:  # noqa: BLE001
            finished(
                *_told(
                    f"Signed in, but the credentials could not be stored ({type(exc).__name__}). "
                    + (
                        "Set them in Hermes by hand (see the install guide)."
                        if skill_review.host_isolated(run.env)
                        else f"{RETRY(True)} Or run hermes sentrook login on the machine Hermes runs on."
                    )
                )
            )
            return
        run.apply(signed_in.values)
        # New credentials: a later withdrawal of consent is announced again.
        consent.reset(cfg.state_dir)
        login.save_account(
            cfg.state_dir, signed_in.account, datetime.now(UTC), signed_in.values.get(CLIENT_ID_VAR)
        )
        finished(
            "connected",
            "\n".join(
                [
                    *([APPROVED_BEFORE_CANCEL] if flow.cancel_late else []),
                    f'Sentrook is connected as "{name}"{login.account_phrase(signed_in.account)}. {NO_RESTART}',
                    "",
                    *consent.signed_in_lines(signed_in.terms),
                    *consent.feedback_invite(cfg.state_dir, in_chat=True),
                ]
            ),
        )

    # The command's context carries Hermes's secret scope for this profile: the writer publishes into it.
    context = contextvars.copy_context()
    _threads[:] = [t for t in _threads if t.is_alive()]
    t = threading.Thread(target=context.run, args=(work,), name="sentrook-chat-login", daemon=True)
    _threads.append(t)
    t.start()
    return _link_lines(pending.url, pending.user_code, pending.expires_in, flow.afterwards)


def _told(message: str, outcome: str | None = None) -> tuple[str, str, str]:
    """`finished` arguments for a failure told to the owner."""
    kind, detail = _failure_of(message)
    return outcome or kind, message, detail
