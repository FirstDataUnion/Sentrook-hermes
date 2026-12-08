"""File-backed plugin state under `<hermes home>/sentrook/`, so episodes survive gateway restarts and
the separate `hermes cron run` process.

- `sessions/<sid>.json`: step counter, input sequence, state token, history, input buffer
- `turns/<turn_id>.json`: turn context from `pre_llm_call` and `post_api_request`
- `conversations/<sid>.json`: the session's recent messages and tool results, redacted, for a background
  save's `self_edit` block (see `conversation`). Each entry is stamped with when it was added (`_at`, never
  sent); only the `CONVERSATION_KEEP` most recently modified logs are kept
- `reviews.json`: rule_key → the reviews waiting under it (session, request id), for joining approval answers
- `grants.json`: grants and channel bindings set by command (see `grants`)
- `snooze.json`: snoozes set by command (see `snooze`)
- `holds.json`: unattended reviews held for the owner's approval (see `hold`)
- `passes.json`: the passes and denials the owner's answers to held calls set (see `passes`)
- `settings.json`: where notices go and the extra attended platforms, set by command (see `owner_settings`)
- `session-keys/<hash>.json`: the session a Hermes session key (a chat) last ran a turn of its own agent in, so `allow`
  posts its retry note only while that chat is still in the conversation the call was held in (see `hold`). The file
  is named by a salted hash of the key and holds only the session id
- `salt`: per-install key for placeholder refs and hashed ids

Retention (`Store.prune`): a file in `sessions/`, `turns/`, `conversations/` or `session-keys/` not modified for more than
`KEEP_DAYS` days is deleted, and so is a conversation entry added longer ago; expired grants go from
`grants.json` and Always answers past `ALWAYS_MAX_AGE_S` from `always-allows.json`. It runs at startup and at
most once every `PRUNE_EVERY_S` per process when a session, turn or conversation is written. The OpenClaw plugin
keeps the same rule (shared fixture `integrations/fixtures/local-retention`).

Writes are atomic (temp file then replace). One process-wide re-entrant lock serialises
read-modify-write; `session_lock` serialises a whole scan per session. `holds.json`, `passes.json`, `grants.json`,
`snooze.json` and `settings.json` are also changed under `file_lock`, because the gateway and a separate process (`hermes cron run`,
`hermes sentrook`) can change them at the same time.
"""

from __future__ import annotations

import calendar
import hashlib
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

#: The only time form read back from `grants.json` and `snooze.json`; both plugins accept exactly this.
_ISO = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]+)?)?"
    r"(?:Z|[+-]([0-9]{2}):([0-9]{2}))?"
)


def read_time(raw: Any) -> datetime | None:
    """A time from a state file: ISO with a `T`, no offset meaning UTC; anything else is unreadable.

    A field out of range (`24:00`, `12:30:60`, `02-30`, year 0, offset `+24:00`) is unreadable too, as
    it is to the OpenClaw plugin, on every Python version: `fromisoformat` alone accepts `24:00` on 3.14.
    So is a time whose UTC year is not 1-9999. Only ASCII spaces, tabs and line breaks around it are
    ignored.
    """
    text = raw.strip(" \t\r\n") if isinstance(raw, str) else ""
    m = _ISO.fullmatch(text)
    if not m:
        return None
    y, mo, d, h, mi, s, oh, om = (int(v or 0) for v in m.groups())
    if not (
        1 <= y
        and 1 <= mo <= 12
        and 1 <= d <= calendar.monthrange(y, mo)[1]
        and h <= 23
        and mi <= 59
        and s <= 59
        and oh <= 23
        and om <= 59
    ):
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    except (ValueError, OverflowError):
        return None


#: How long to wait for another process's lock before giving up. Short: a scan waits on it.
LOCK_WAIT_S = 2.0

try:  # POSIX
    import fcntl as _fcntl

    _msvcrt = None
except ImportError:  # Windows
    _fcntl = None
    import msvcrt as _msvcrt  # type: ignore[no-redef]


class LockTimeout(TimeoutError):
    """Another process held a state file's lock for longer than `LOCK_WAIT_S`."""


def _try_lock(fd: int) -> bool:
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        else:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False


def _unlock(fd: int) -> None:
    if _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_UN)
    else:
        os.lseek(fd, 0, os.SEEK_SET)
        _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)


@contextmanager
def file_lock(path: Path) -> Iterator[None]:
    """Holds an OS lock on `<path>.lock` for a read-modify-write of `path`, so it is safe across
    processes (the gateway and a separate `hermes cron run` or `hermes sentrook` process), not only
    across threads. The operating system releases the lock when its process dies, so a crash leaves
    nothing to clean up; the lock file itself is kept. Raises `LockTimeout` when another process holds
    it for longer than `LOCK_WAIT_S`. The write inside stays atomic (temp file, then rename)."""
    lock = path.with_name(path.name + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + LOCK_WAIT_S
        while not _try_lock(fd):
            if time.monotonic() > deadline:
                raise LockTimeout(f"{lock} is held by another process")
            time.sleep(0.005)
        try:
            yield
        finally:
            _unlock(fd)
    finally:
        os.close(fd)


#: Retention of local state: files in `AGED_FOLDERS` not modified for longer than this, and conversation
#: entries added longer ago, are deleted.
KEEP_DAYS = 7
KEEP_S = KEEP_DAYS * 86_400
#: The folders of per-session and per-turn files, some holding raw conversation text, deleted by age.
AGED_FOLDERS = ("sessions", "turns", "conversations", "session-keys")
#: How often a write prunes, at most, per process and state directory (`Store.prune`).
PRUNE_EVERY_S = 3_600
#: How long one Always answer lets later calls through (`always_allow`); older answers are deleted.
ALWAYS_MAX_AGE_S = 30 * 86_400
#: Conversation logs: deleted when not modified for `KEEP_DAYS`; at most 100 kept.
CONVERSATION_MAX_AGE_S = KEEP_S
CONVERSATION_KEEP = 100
CONVERSATION_PRUNE_EVERY_S = PRUNE_EVERY_S
#: When this process last pruned each state directory.
_PRUNED_AT: dict[str, float] = {}


def grant_expired(entry: dict[str, Any], now: datetime) -> bool:
    """A grant past its expiry. An expiry that cannot be read counts as past, so it never widens relief."""
    if "expires_at" not in entry:
        return False
    at = read_time(entry["expires_at"])
    return at is None or at <= now


def live_always_answers(entry: dict[str, Any], now: datetime) -> list[dict[str, Any]]:
    """The answers of an Always entry still in force at `now` (`ALWAYS_MAX_AGE_S` from each)."""
    out = []
    for a in entry.get("answers") or []:
        at = read_time(a.get("at")) if isinstance(a, dict) else None
        if at is not None and (now - at).total_seconds() <= ALWAYS_MAX_AGE_S:
            out.append(a)
    return out


_FKEY_OK = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def _fkey(s: Any) -> str:
    return "".join(c if c in _FKEY_OK else "_" for c in str(s))[:120]


def empty_session() -> dict[str, Any]:
    return {
        "next_step": 1,
        "input_seq": 0,
        "token": None,
        "turns": [],
        "seen_call_ids": [],
        "history": [],
        "buffer": [],
        "last_turn_id": None,
        "last_request_turn_id": None,
    }


#: Reviews of one action waiting at once, per rule key (one per session).
REVIEWS_PER_KEY = 20


def _review_entries(value: Any) -> list[dict[str, Any]]:
    """The waiting reviews stored under one key: a list of entries (a single entry from before keys were shared
    across sessions reads as a list of one)."""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [e for e in value if isinstance(e, dict)]
    return []


#: One lock per session in this process, shared by every `Store` of the same directory: a scan holds it for the
#: whole scan, and an answer to a held call takes it to set the held call's history (`hold`), so neither overwrites
#: the other's copy of the session.
_SESSION_LOCKS: dict[tuple[str, str], threading.Lock] = {}
_SESSION_LOCKS_GUARD = threading.Lock()


class Store:
    def __init__(self, directory: Path) -> None:
        self.dir = Path(directory)
        self.lock = threading.RLock()
        self._salt: str | None = None

    def _read(self, path: Path, default: Any) -> Any:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return default

    def _write(self, path: Path, value: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, ensure_ascii=False, default=str)
        tmp.replace(path)

    def salt(self) -> str:
        if self._salt:
            return self._salt
        path = self.dir / "salt"
        with self.lock:
            try:
                value = path.read_text(encoding="utf-8").strip()
            except OSError:
                value = ""
            if not value:
                self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                value = secrets.token_hex(32)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(value)
            self._salt = value
            return value

    @contextmanager
    def session_lock(self, sid: str) -> Iterator[None]:
        with _SESSION_LOCKS_GUARD:
            lock = _SESSION_LOCKS.setdefault((str(self.dir), sid), threading.Lock())
        with lock:
            yield

    def load_session(self, sid: str) -> dict[str, Any]:
        with self.lock:
            s = self._read(self.dir / "sessions" / f"{_fkey(sid)}.json", None)
            return s if isinstance(s, dict) else empty_session()

    def save_session(self, sid: str, s: dict[str, Any], history_keep: int) -> None:
        s["history"] = s["history"][-history_keep:]
        s["seen_call_ids"] = s["seen_call_ids"][-2000:]
        s["turns"] = s["turns"][-2000:]
        with self.lock:
            self._write(self.dir / "sessions" / f"{_fkey(sid)}.json", s)
        self._prune_soon()

    def _session_key_path(self, key: str) -> Path:
        digest = hashlib.sha256(f"{self.salt()}|session-key|{key}".encode()).hexdigest()[:32]
        return self.dir / "session-keys" / f"{digest}.json"

    def note_session_key(self, key: str, sid: str) -> None:
        """Remembers that Hermes's session key `key` now runs session `sid`; written only when that changes."""
        if not key or not sid:
            return
        path = self._session_key_path(key)
        with self.lock:
            cur = self._read(path, None)
            if isinstance(cur, dict) and cur.get("sid") == sid:
                return
            self._write(path, {"sid": sid})

    def session_of_key(self, key: str) -> str | None:
        """The session Hermes's session key `key` last ran (`note_session_key`), or None when not known."""
        if not key:
            return None
        with self.lock:
            cur = self._read(self._session_key_path(key), None)
        sid = cur.get("sid") if isinstance(cur, dict) else None
        return sid if isinstance(sid, str) and sid else None

    def merge_turn(
        self, turn_id: Any, patch: dict[str, Any], keep_empty: tuple[str, ...] = ()
    ) -> None:
        """Adds `patch` to the turn's record. An empty value leaves the stored one, except for a key in
        `keep_empty`, which is always written (a field that describes only the latest message)."""
        if not turn_id:
            return
        path = self.dir / "turns" / f"{_fkey(turn_id)}.json"
        with self.lock:
            cur = self._read(path, {"turn_id": turn_id})
            cur.update(
                {k: v for k, v in patch.items() if k in keep_empty or v not in (None, "", [], {})}
            )
            self._write(path, cur)
        self._prune_soon()

    def load_turn(self, turn_id: Any) -> dict[str, Any]:
        if not turn_id:
            return {}
        with self.lock:
            t = self._read(self.dir / "turns" / f"{_fkey(turn_id)}.json", {})
            return t if isinstance(t, dict) else {}

    def _conversation_entries(self, path: Path) -> list[dict[str, Any]]:
        """A conversation log's entries; one from before entries were stamped takes the log's own time."""
        data = self._read(path, None)
        entries = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            return []
        out = [e for e in entries if isinstance(e, dict)]
        if any(not isinstance(e.get("_at"), int | float) for e in out):
            try:
                mtime = path.stat().st_mtime
            except OSError:
                mtime = time.time()
            out = [e if isinstance(e.get("_at"), int | float) else {**e, "_at": mtime} for e in out]
        return out

    def load_conversation(self, sid: str) -> list[dict[str, Any]]:
        with self.lock:
            return self._conversation_entries(self.dir / "conversations" / f"{_fkey(sid)}.json")

    def update_conversation(
        self, sid: str, change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]
    ) -> None:
        """Read-modify-write of a session's conversation log under the store lock. A new entry is stamped
        with the time it is added; entries added more than `KEEP_DAYS` days ago are dropped."""
        now = time.time()
        path = self.dir / "conversations" / f"{_fkey(sid)}.json"
        with self.lock:
            new = not path.exists()
            entries = [
                e if isinstance(e.get("_at"), int | float) else {**e, "_at": now}
                for e in change(self.load_conversation(sid))
            ]
            self._write(
                path, {"version": 1, "entries": [e for e in entries if now - e["_at"] <= KEEP_S]}
            )
            if new:
                self._cap_conversation_logs()
        self._prune_soon()

    def _prune_soon(self) -> None:
        """`prune` after a write, never raising: a write's caller must not fail because an old file could
        not go."""
        try:
            self.prune()
        except Exception:  # noqa: BLE001 - best effort: the next prune tries again
            pass

    def prune(self, now: float | None = None, force: bool = False) -> None:
        """Deletes what local retention no longer keeps: files in `AGED_FOLDERS` not modified for more than
        `KEEP_DAYS` days, conversation entries added longer ago (and logs past `CONVERSATION_KEEP`), expired
        grants and Always answers past `ALWAYS_MAX_AGE_S`. On a write it runs at most once every
        `PRUNE_EVERY_S` per process and state directory; `force` (at startup) runs it now. A clock that has stepped
        back since the last prune makes it due, so a corrected clock never holds retention back."""
        now = time.time() if now is None else now
        key = str(self.dir)
        if not force:
            last = _PRUNED_AT.get(key)
            if last is not None and 0 <= now - last < PRUNE_EVERY_S:
                return
            _PRUNED_AT[key] = now
        with self.lock:
            for folder in AGED_FOLDERS:
                d = self.dir / folder
                try:
                    paths = list(d.iterdir())
                except OSError:
                    continue
                for path in paths:
                    try:
                        if path.is_file() and now - path.stat().st_mtime > KEEP_S:
                            path.unlink(missing_ok=True)
                    except OSError:
                        continue
            self._prune_conversation_logs(now)
        at = datetime.fromtimestamp(now, UTC)
        self._drop_stale(
            "grants.json", "grants", lambda g: not (isinstance(g, dict) and grant_expired(g, at))
        )

        def keep_always(e: Any) -> bool:
            if not isinstance(e, dict):
                return True
            live = live_always_answers(e, at)
            if live and isinstance(e.get("answers"), list) and len(live) != len(e["answers"]):
                e["answers"] = live
            return bool(live)

        self._drop_stale("always-allows.json", "allows", keep_always)

    def _prune_conversation_logs(self, now: float) -> None:
        """Drops conversation entries added more than `KEEP_DAYS` days ago (a log they all leave goes), then
        all but the `CONVERSATION_KEEP` most recently modified logs. Under the store lock."""
        for path in (self.dir / "conversations").glob("*.json"):
            entries = self._conversation_entries(path)
            kept = [e for e in entries if now - e["_at"] <= KEEP_S]
            try:
                if entries and not kept:
                    path.unlink(missing_ok=True)
                elif len(kept) != len(entries):
                    self._write(path, {"version": 1, "entries": kept})
            except OSError:
                continue
        self._cap_conversation_logs()

    def _cap_conversation_logs(self) -> None:
        """Deletes all but the `CONVERSATION_KEEP` most recently modified conversation logs."""
        logs = []
        for path in (self.dir / "conversations").glob("*.json"):
            try:
                logs.append((path.stat().st_mtime, path))
            except OSError:
                continue
        logs.sort(reverse=True)
        for _mtime, path in logs[CONVERSATION_KEEP:]:
            path.unlink(missing_ok=True)

    def _drop_stale(self, name: str, key: str, keep: Callable[[Any], bool]) -> None:
        """Rewrites `name` (under its cross-process lock) without the entries of its `key` list that `keep`
        refuses; `keep` may also trim an entry in place. The file is left as it is when it cannot be read or
        nothing changes."""
        path = self.dir / name

        def changed(data: Any) -> bool:
            if not isinstance(data, dict) or not isinstance(data.get(key), list):
                return False
            before = json.dumps(data[key], sort_keys=True, default=str)
            data[key] = [e for e in data[key] if keep(e)]
            return json.dumps(data[key], sort_keys=True, default=str) != before

        try:
            if not path.exists() or not changed(self._read(path, None)):
                return
            with file_lock(path):
                data = self._read(path, None)
                if changed(data):
                    self._write(path, data)
        except Exception:  # noqa: BLE001 - another process holds it, or it cannot be written: next time
            pass

    def delete_conversations(self) -> bool:
        """Deletes every conversation log; True when there were any."""
        d = self.dir / "conversations"
        with self.lock:
            if not d.exists():
                return False
            for path in d.iterdir():
                path.unlink(missing_ok=True)
            d.rmdir()
            return True

    def put_review(self, rule_key: str, value: dict[str, Any]) -> None:
        """Record a review waiting for its answer under the rule key its prompt carries. The same action can be
        under review in several chats at once with one key (a key holds no session), so each key keeps a short list,
        one entry per waiting review; a newer review from the same session replaces its older one."""
        path = self.dir / "reviews.json"
        with self.lock:
            cur = self._read(path, {})
            waiting = [
                e for e in _review_entries(cur.get(rule_key)) if e.get("sid") != value.get("sid")
            ]
            cur.pop(rule_key, None)
            cur[rule_key] = [*waiting, value][-REVIEWS_PER_KEY:]
            if len(cur) > 500:
                cur = dict(list(cur.items())[-500:])
            self._write(path, cur)

    def pop_review(self, rule_key: str, sid: str | None = None) -> dict[str, Any] | None:
        """Take the waiting review an answer under `rule_key` belongs to: the one from session `sid` when the host
        names the answering session, else the oldest waiting one."""
        path = self.dir / "reviews.json"
        with self.lock:
            cur = self._read(path, {})
            waiting = _review_entries(cur.get(rule_key))
            if not waiting:
                return None
            idx = next((i for i, e in enumerate(waiting) if sid and e.get("sid") == sid), 0)
            value = waiting.pop(idx)
            if waiting:
                cur[rule_key] = waiting
            else:
                cur.pop(rule_key, None)
            self._write(path, cur)
            return value

    def load_grants(self) -> dict[str, Any] | None:
        """`grants.json`, empty when absent; None when it exists but cannot be read, so a change never
        overwrites entries it could not see."""
        path = self.dir / "grants.json"
        with self.lock:
            if not path.exists():
                return {"version": 1, "grants": [], "bindings": []}
            data = self._read(path, None)
        if not isinstance(data, dict):
            return None
        data.setdefault("grants", [])
        data.setdefault("bindings", [])
        # A key that is present must hold a list (null included): otherwise it is unreadable.
        if not isinstance(data["grants"], list) or not isinstance(data["bindings"], list):
            return None
        return data

    def save_grants(self, value: dict[str, Any]) -> None:
        with self.lock:
            self._write(self.dir / "grants.json", value)

    def load_snooze(self) -> dict[str, Any] | None:
        """`snooze.json`, empty when absent; None when it exists but cannot be read."""
        path = self.dir / "snooze.json"
        with self.lock:
            if not path.exists():
                return {"version": 1, "snoozes": []}
            data = self._read(path, None)
        if not isinstance(data, dict):
            return None
        data.setdefault("snoozes", [])
        return data if isinstance(data["snoozes"], list) else None

    def save_snooze(self, value: dict[str, Any]) -> None:
        with self.lock:
            self._write(self.dir / "snooze.json", value)

    def load_scan_failure_notices(self) -> dict[str, Any]:
        """When each job or session last had a scan-failure notice; empty when absent or unreadable."""
        with self.lock:
            data = self._read(self.dir / "scan-failure-notices.json", None)
        sent = data.get("sent") if isinstance(data, dict) else None
        return sent if isinstance(sent, dict) else {}

    def save_scan_failure_notices(self, sent: dict[str, str]) -> None:
        with self.lock:
            self._write(self.dir / "scan-failure-notices.json", {"version": 1, "sent": sent})

    def load_notice_retries(self) -> Any:
        """`notice-retries.json` as written (`notice_retry` checks it); None when absent or unreadable."""
        with self.lock:
            return self._read(self.dir / "notice-retries.json", None)

    def save_notice_retries(self, value: dict[str, Any]) -> None:
        with self.lock:
            self._write(self.dir / "notice-retries.json", value)

    def load_holds(self) -> dict[str, Any] | None:
        """`holds.json`, empty when absent; None when it exists but cannot be read."""
        path = self.dir / "holds.json"
        with self.lock:
            if not path.exists():
                return {"version": 1, "holds": []}
            data = self._read(path, None)
        if not isinstance(data, dict):
            return None
        data.setdefault("holds", [])
        return data if isinstance(data["holds"], list) else None

    def save_holds(self, value: dict[str, Any]) -> None:
        with self.lock:
            self._write(self.dir / "holds.json", value)

    def load_passes(self) -> dict[str, Any] | None:
        """`passes.json`, empty when absent; None when it exists but cannot be read."""
        path = self.dir / "passes.json"
        with self.lock:
            if not path.exists():
                return {"version": 1, "passes": []}
            data = self._read(path, None)
        if not isinstance(data, dict):
            return None
        data.setdefault("passes", [])
        return data if isinstance(data["passes"], list) else None

    def save_passes(self, value: dict[str, Any]) -> None:
        with self.lock:
            self._write(self.dir / "passes.json", value)

    def load_settings(self) -> dict[str, Any] | None:
        """`settings.json`, empty when absent; None when it exists but cannot be read."""
        path = self.dir / "settings.json"
        with self.lock:
            if not path.exists():
                return {"version": 1, "notify": None, "attended": []}
            data = self._read(path, None)
        if not isinstance(data, dict):
            return None
        data.setdefault("notify", None)
        data.setdefault("attended", [])
        if not isinstance(data["attended"], list) or not (
            data["notify"] is None or isinstance(data["notify"], dict)
        ):
            return None
        return data

    def save_settings(self, value: dict[str, Any]) -> None:
        with self.lock:
            self._write(self.dir / "settings.json", value)

    def load_proposals(self) -> dict[str, Any] | None:
        """`proposals.json` (the agent's setup proposals), empty when absent; None when it cannot be read."""
        path = self.dir / "proposals.json"
        with self.lock:
            if not path.exists():
                return {"version": 1, "proposals": []}
            data = self._read(path, None)
        if not isinstance(data, dict):
            return None
        data.setdefault("proposals", [])
        return data if isinstance(data["proposals"], list) else None

    def save_proposals(self, value: dict[str, Any]) -> None:
        with self.lock:
            self._write(self.dir / "proposals.json", value)

    def load_setup(self) -> dict[str, Any]:
        """`setup.json`: the setup list last shown, its code and items; empty when absent or unreadable."""
        with self.lock:
            data = self._read(self.dir / "setup.json", None)
        return data if isinstance(data, dict) else {}

    def save_setup(self, value: dict[str, Any]) -> None:
        with self.lock:
            self._write(self.dir / "setup.json", value)
