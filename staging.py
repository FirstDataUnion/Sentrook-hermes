"""Held background saves, and the one kind Sentrook leaves to Hermes's own approval gate.

A background save (see `skill_review`) that Sentrook reviews and does not let through is held: the agent is told it
was not saved, and the owner gets a notice. The plugin never writes Hermes's pending-approval store (no staging,
no changes to its files): Hermes has no public hook for a plugin to stage a save, so a held save stays held.

The exception is a memory `patch` or `remove` (alone or in a batch with adds) from Hermes's unattended background
review, which Hermes's own gate stages for the owner instead of making it. Only on a Hermes build whose gate the
plugin has verified (`VERIFIED_GATES`, `host_stages`) does the plugin let the call through to that gate; it reads
what Hermes did in `post_tool_call` (`host_outcome`). On any other build such a change stays held, and after one
was saved without the owner, for the rest of the process. What Hermes staged is left exactly as Hermes wrote it.

Never left to Hermes's gate, and held (`refusal`, `plan`):
- a block, and a score at the block line that a retry rule capped at review;
- a save the plugin did not declare with its `self_edit` block (`skill_review: review`);
- a save whose scan says it adds a secret (`self_edit.adds` has `secret`), or that the plugin's own redaction changed:
  a staged record would keep the secret in plain text;
- a save larger than the copy the scanner was sent (`input_cap_bytes`): the scan did not see all of it.

Earlier versions of the plugin staged held saves in Hermes's pending store themselves. History, status and the
dashboard still show what became of those (`outcome`), by reading Hermes's store through its public `get_pending`;
reading never changes the store.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SKILLS = "skills"
MEMORY = "memory"
MEMORY_TARGETS = frozenset({"memory", "user"})
#: Memory actions Hermes's unattended-review gate stages itself (`replace` is no longer offered by Hermes).
DESTRUCTIVE_MEMORY = frozenset({"patch", "remove"})
#: A batch longer than this is never left to Hermes's gate (Hermes caps batches lower still).
MAX_BATCH_OPS = 50
_PENDING_ID = re.compile(r"[0-9a-f]{8}")
#: A skill name an earlier version showed in a summary, and looks up to tell approve from reject (`outcome`).
_SHOWN_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
#: Why a held save is not left to Hermes's gate when it is not a destructive memory change.
NOT_STAGED = "not_staged"


@dataclass(frozen=True)
class Plan:
    """A held save left to Hermes's own gate, which stages it in `store` for the owner."""

    store: str
    what: str
    by: str = "hermes"


# ---- what may be left to Hermes's gate ---------------------------------------------------------------


def refusal(
    resp: dict[str, Any], *, declared: bool, redacted: bool, whole: bool, block_at: float
) -> str | None:
    """Why a reviewed background save must stay held whatever it saves, or None. `declared`: the plugin sent the
    save with its `self_edit` block; `redacted`: the plugin's own redaction changed the call's arguments (a secret
    the scanner may not have seen, if it was cut from the scanned copy); `whole`: the scanner was sent the whole
    call, not a copy cut to the input cap, so what it reports covers everything Hermes would stage."""
    if not declared:
        return "not_declared"
    if redacted:
        return "redacted"
    if not whole:
        return "too_large"
    risk = resp.get("risk")
    if isinstance(risk, bool) or not isinstance(risk, (int, float)) or risk >= block_at:
        return "block_level"
    if resp.get("enforced") == "block":
        return "block_level"
    block = resp.get("self_edit")
    if block is None:
        # an older scanner: it does not say whether the save carries a secret; the plugin's redaction found none
        return None
    adds = block.get("adds") if isinstance(block, dict) else None
    if not isinstance(adds, list):
        return "self_edit_unreadable"
    return "secret" if "secret" in adds else None


def plan(tool: str, args: Any) -> Plan | str:
    """The held save left to Hermes's own gate, or why it stays held (a short reason)."""
    if tool != "memory" or not isinstance(args, dict):
        return NOT_STAGED
    target = args.get("target")
    if target not in MEMORY_TARGETS:
        return "target"
    ops = args.get("operations")
    if ops:  # Hermes takes the batch shape whenever `operations` is non-empty
        if not isinstance(ops, list) or len(ops) > MAX_BATCH_OPS:
            return "batch"
        actions = [op.get("action") if isinstance(op, dict) else None for op in ops]
        if any(a in DESTRUCTIVE_MEMORY for a in actions) and all(
            a == "add" or a in DESTRUCTIVE_MEMORY for a in actions
        ):
            return _host_plan({"action": "batch", "target": target, "operations": ops}, target)
        return NOT_STAGED
    action = args.get("action")
    if action in DESTRUCTIVE_MEMORY:
        content = args.get("content") or args.get("new_text")
        return _host_plan(
            {
                "action": action,
                "target": target,
                "content": content if isinstance(content, str) and content else None,
                "old_text": args.get("old_text"),
            },
            target,
        )
    return NOT_STAGED


def _memory_where(target: str) -> str:
    return "the user profile" if target == "user" else "memory"


def _host_plan(payload: dict[str, Any], target: str) -> Plan | str:
    if not host_stages(payload):
        return "destructive_memory"
    return Plan(MEMORY, f"change or remove entries in {_memory_where(target)}")


#: The functions of Hermes's `tools.memory_tool` that decide whether an unattended background review's destructive
#: memory change is staged instead of made, in the order `gate_build` hashes them.
GATE_FUNCTIONS = ("_background_delete_gate", "_memory_tool", "memory_tool", "destructive_ops")
#: Hermes builds whose gate the plugin has verified stages those changes (`gate_build`'s digest -> what it covers).
#: Any other build holds them. A Hermes bump that changes these functions must add its digest here on purpose, after
#: checking the gate still stages every destructive change of an unattended review; the host compatibility check
#: fails until it does.
VERIFIED_GATES = {
    # Hermes 0.23.0 to 0.23.5: the four functions are the same text in all of them. 0.22.4 differs.
    "821d3b9ff07b7bbf021d9310b7b23c8f1165b14992a7f83b46225b3cb2b70b34": "Hermes 0.23.0 to 0.23.5",
    # Hermes 0.23.6, and main as of 2026-12-06: Hermes moved `tools.write_approval` to `approval.write_approval`
    # (the old name is a shim that hands back the new module), and `_background_delete_gate` imports it from there.
    # That import is the only change to the four functions, and the moved module's code is unchanged.
    "fc34244e065178573b2b5c1160cf9db436b6267d5f6b964271537841250e94c0": "Hermes 0.23.6",
}
#: Set once a change left to Hermes's gate was saved, or may have been, without the owner: from then on this process
#: holds such changes, whatever the build.
_gate_distrusted = False


def distrust_gate() -> None:
    """Stops leaving destructive memory changes to Hermes's gate for the rest of this process."""
    global _gate_distrusted
    _gate_distrusted = True


def _future_flags(module: Any) -> int:
    import __future__

    flags = 0
    for name in __future__.all_feature_names:
        feature = getattr(__future__, name)
        if getattr(module, name, None) is feature:
            flags |= feature.compiler_flag
    return flags


def _same_code(a: types.CodeType, b: types.CodeType) -> bool:
    """Two code objects use the same names, variables and constants (nested code compared the same way). Not the
    bytecode itself: the compiler emits slightly different bytecode for the same function depending on the module
    around it, so only what the source names and states is compared."""
    if (a.co_name, a.co_names, a.co_varnames, a.co_freevars, a.co_cellvars) != (
        b.co_name,
        b.co_names,
        b.co_varnames,
        b.co_freevars,
        b.co_cellvars,
    ) or len(a.co_consts) != len(b.co_consts):
        return False
    for x, y in zip(a.co_consts, b.co_consts, strict=True):
        if isinstance(x, types.CodeType) or isinstance(y, types.CodeType):
            if not (
                isinstance(x, types.CodeType) and isinstance(y, types.CodeType) and _same_code(x, y)
            ):
                return False
        elif type(x) is not type(y) or x != y:
            return False
    return True


def _source_of(module: Any, name: str) -> str:
    """The source of `module.name`, a plain function, checked against the code that is running: the source file can
    change on disk under a running Hermes (an upgrade in place), and then it no longer describes what runs."""
    fn = getattr(module, name)
    if not isinstance(fn, types.FunctionType) or fn.__module__ != module.__name__:
        raise ValueError(f"{name} is not a plain function of {module.__name__}")
    text = inspect.getsource(fn).replace("\r\n", "\n")
    compiled = compile(text, "<gate>", "exec", flags=_future_flags(module), dont_inherit=True)
    code = next(
        c for c in compiled.co_consts if isinstance(c, types.CodeType) and c.co_name == fn.__name__
    )
    if not _same_code(code, fn.__code__):
        raise ValueError(f"{name}'s source on disk is not the code that runs")
    return text


def gate_build(module: Any) -> str:
    """The digest of Hermes's gate in `module` (`tools.memory_tool`): sha256 over each of `GATE_FUNCTIONS`' name and
    the sha256 of its source text as `inspect.getsource` reads it (line endings made `\\n`). Raw source text, not an
    AST dump: an AST dump's format changes between Python versions, so the same Hermes would hash differently on
    another interpreter, while the text is the same wherever it runs; a change to a comment or docstring changes the
    digest too, so it must be checked again, which is the safe direction. Raises when any function is missing, not
    a plain function, or its source cannot be read or does not match the running code."""
    return gate_digest({name: _source_of(module, name) for name in GATE_FUNCTIONS})


def gate_digest(sources: dict[str, str]) -> str:
    """`gate_build`'s digest from each of `GATE_FUNCTIONS`' source text."""
    parts = [
        f"{name} {hashlib.sha256(sources[name].encode('utf-8')).hexdigest()}"
        for name in GATE_FUNCTIONS
    ]
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def host_stages(payload: dict[str, Any]) -> bool:
    """Hermes's own gate will stage this destructive memory change instead of making it.

    Only on a Hermes build the plugin has verified (`VERIFIED_GATES`, by `gate_build`'s digest of the running gate's
    source), never from a version string or from what the source seems to say: the call is in an unattended
    background review (the gate's own condition), `tools.write_approval.stage_write` exists, and the gate's own
    `destructive_ops` counts this change. Not once this process saw such a change saved without the owner
    (`distrust_gate`). Anything missing, unreadable, unknown or raising means no: the save stays held."""
    if _gate_distrusted:
        return False
    try:
        from tools import memory_tool as mt
        from tools import write_approval as wa
        from tools.skill_provenance import is_unattended_review

        if is_unattended_review() is not True:
            return False
        if not callable(getattr(wa, "stage_write", None)):
            return False
        if gate_build(mt) not in VERIFIED_GATES:
            return False
        return bool(mt.destructive_ops(payload))
    except Exception:  # noqa: BLE001 - an older, newer or different host: held
        return False


# ---- what became of a save an earlier version staged --------------------------------------------------

PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"
RESOLVED = "resolved"


def _still_pending(store: str, pending_id: str) -> bool:
    """Whether Hermes's pending store still holds the record, through its public `get_pending` (or `list_pending`).
    Raises when neither can be read."""
    from tools import write_approval as wa

    get = getattr(wa, "get_pending", None)
    if callable(get):
        return get(store, pending_id) is not None
    rows = wa.list_pending(store)
    return any(isinstance(r, dict) and r.get("id") == pending_id for r in rows)


def outcome(record: Any) -> str | None:
    """What became of a save an earlier version of the plugin staged, from its scan's `staging` record: `pending`
    while its record is in Hermes's pending store (or when that cannot be read), else `approved` or `rejected` for a
    skill create (the skill is there or not) and `resolved` for anything else, where approve and reject cannot be
    told apart. None for a record the plugin did not stage (held, or staged by Hermes's own gate). Only reads; never
    raises."""
    if (
        not isinstance(record, dict)
        or record.get("status") != "staged"
        or record.get("by") != "sentrook"
    ):
        return None
    store, pending_id = record.get("store"), record.get("id")
    if store not in (SKILLS, MEMORY) or not isinstance(pending_id, str):
        return None
    if not _PENDING_ID.fullmatch(pending_id):
        return None
    try:
        if _still_pending(store, pending_id):
            return PENDING
        creates = record.get("creates")
        if store != SKILLS or not isinstance(creates, str) or not _SHOWN_NAME.fullmatch(creates):
            return RESOLVED
        return APPROVED if skill_exists(creates) else REJECTED
    except Exception:  # noqa: BLE001 - cannot tell: shown as it was
        return PENDING


def skill_exists(name: str) -> bool:
    """Whether Hermes's skills folder has a skill of this name (`skill_turn.installed_skills`). Raises when the
    Hermes home cannot be read."""
    from hermes_constants import get_hermes_home

    from .skill_turn import installed_skills

    return bool(installed_skills(Path(get_hermes_home()), name))


# ---- what Hermes's own gate did ------------------------------------------------------------------------


def host_outcome(status: str, result: Any) -> dict[str, Any]:
    """What happened to a destructive memory change the plugin left to Hermes's gate, from the tool's result:
    {"result": "staged", "id"}, "saved" (Hermes made the change), "not_saved" (refused or failed, nothing written)
    or "unknown" (the result does not say)."""
    data = result
    if isinstance(result, str):
        try:
            data = json.loads(result)
        except ValueError:
            data = None
    if not isinstance(data, dict):
        # a blocked call never ran; a cancelled one may still finish in Hermes, so it is unknown
        return {"result": "not_saved" if status == "blocked" else "unknown"}
    pending_id = data.get("pending_id")
    staged = data.get("staged") is True or data.get("proposal_staged") is True
    if (
        status == "ok"
        and data.get("success") is True
        and staged
        and isinstance(pending_id, str)
        and _PENDING_ID.fullmatch(pending_id)
    ):
        return {"result": "staged", "id": pending_id}
    if status == "ok" and data.get("success") is True and not staged:
        return {"result": "saved"}
    if data.get("success") is False or status == "blocked":
        return {"result": "not_saved"}
    return {"result": "unknown"}
