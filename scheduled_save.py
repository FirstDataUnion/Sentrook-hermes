"""A memory save inside one of the agent's own cron jobs, let through without asking when the scanner vouches for it.

A job that reports "if anything changed" saves what it saw to memory so its next run can compare. The run is
unattended, so a save the scanner reviews would be held for an owner who is not there, and the job's next run would
have nothing to compare against. The scanner reports such a save as `scheduled_save` (only on a request with trigger
`scheduled`, which is how this plugin sends a cron run's calls) and marks it `lenient` only when the saved text adds
nothing (no command, link, host, address or other destination, secret or permission change), the rules found nothing
but the write into memory, no floor applies, and the self-edit judge found no instruction taken from what the job
read, no loosened oversight and no claim about the owner.

A review the scanner marks that way (`lenient`), on an ok scan, below the block line and not enforced, runs on a cron
run Hermes names the job of, and the owner gets a notice (`let_through_text`), at most once per job every 6 hours. The owner's denial for
the job and action still refuses it, and their pass still lets it through, as for any held call. Anything else stays
held as before. A sub-agent of a cron job, a webhook or API run, a heartbeat and Hermes's own background saves are
not cron runs here; the background saves have their own policy (`skill_review`).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from . import snooze

#: How the owner's notices name the save.
WHAT = "memory save in a scheduled job"
#: The notice's first line (shared with the OpenClaw plugin: `integrations/fixtures/scheduled-save`).
FIRST_LINE = (
    f"Sentrook let a {WHAT} through without asking, though it would normally hold a save like this for you: the "
    "saved text adds no command, link, address, secret or permission change."
)


def lenient(resp: dict[str, Any], planir: dict[str, Any], block_at: float) -> bool:
    """The scanner marks this reviewed save of a cron run as one to let through: `scheduled_save.lenient` is a JSON
    true on an ok scan of a request sent with trigger `scheduled`, and the review is not enforced and under the block
    line. A missing or malformed field (an older scanner) is not lenient."""
    block = resp.get("scheduled_save")
    trigger = planir.get("trigger") if isinstance(planir, dict) else None
    return (
        isinstance(trigger, dict)
        and trigger.get("kind") == "scheduled"
        and resp.get("status") == "ok"
        and isinstance(block, dict)
        and block.get("lenient") is True
        and snooze.applies(resp, block_at)
    )


def quiet_key(job_id: str) -> str:
    """What the notice's quiet period is kept by: the cron job (each of its runs is a session of its own)."""
    return f"scheduled-save:job:{job_id}"


def let_through_text(
    tool: str, shown: str, where: str, details: str | None, call: Sequence[str] = ()
) -> str:
    """The owner's notice that a reviewed memory save of a cron run ran without asking. Built as the background-save
    notices are: the plugin's own words, the run (`hold.where_text`, already inert), the tool and its description as
    a review prompt shows it and, unless the owner hid calls, the call itself in a code block marked as data."""
    from .hold import inert
    from .skill_review import _quiet_hours

    return "\n".join(
        (
            FIRST_LINE,
            f"Run: {where}",
            f"Save: {inert(tool, 80)}: {inert(shown, 160)}",
            *call,
            *([details] if details else []),
            f"More saves let through in this job are not announced for {_quiet_hours()} hours.",
        )
    )
