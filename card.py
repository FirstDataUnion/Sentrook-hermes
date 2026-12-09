"""The review card: what a person reads when Sentrook asks before a tool call.

One fact per line, in this order:
- the header: Sentrook's mark, the kind of question and the risk (`🪶 Sentrook security check · risk 62/100`);
- what the call does, from the scan's tool description (`Sends ~/notes/q3-plan.md to paste.example.net.`);
- for a write to the agent's memory, skills or configuration, what it saves: the start of it, redacted, and a host
  it names past that start (`SAVES_*`);
- why, in plain words: the first two reasons whose `text` the scanner filled, or the block category when none has;
- that only content the agent read asked for the call, not the owner (`ORIGIN_LINE`), when the scanner's leading
  reasons say so;
- what an answer does, only where the host's buttons would not say it: a suggested grant, what Hermes's Session
  answer covers, a block a snooze turned into a question (one with a strong signal says why with "Would be blocked
  because", and warns to allow it only for exactly the call the owner asked for), a call that would run without a
  scan;
- that the scan ran without some of its checks, so protection was weaker (`DEGRADED_LINE`), on a degraded scan;
- where to read more (`Details: /sentrook why 3f9c2a1b`), when the traffic log is on.

Every line is a sentence, so a surface that joins lines (the OpenClaw terminal UI) still reads. The text is plain:
no markdown, which some surfaces escape and others render.

Each host bounds the text, and a card over the bound is cut by the host (Hermes on Discord, at 300 characters) or
refused (OpenClaw, over 80 for the title or 512 for the description, which blocks the call). The card is fitted
to the host's budget, measured the way the strictest surface measures it. When it does not fit, what the call
does gives way first (long files and addresses are shortened in the middle, then the line is cut or dropped), then
the second reason, then a suggested grant's command (pointing to `why`, which lists it); what a write saves is
quoted shorter as files and addresses are. The header, what an answer does, the line saying only content the agent
read asked for the call and the degraded-scan line are kept.

Values the agent can influence (entity displays, the tool name, scanner reason text) lose characters that some host
escapes into visible codes or that would start a new line, and chat markup that would make a link or a mention.

The OpenClaw plugin builds the same card (`card.ts`); `integrations/fixtures/review-card/cases.json` holds both.
"""

from __future__ import annotations

import html
import math
import re
import unicodedata
from typing import Any

from . import grants
from .decision import BLOCK_CATEGORIES, DEGRADED_LINE, block_category, degraded
from .redact import Redactor

MARK = "🪶 Sentrook"
GRANT_DAYS = 30

#: Per host: the budget, how commands are typed, and the host's word for the approve-always button.
HOSTS: dict[str, dict[str, Any]] = {
    "hermes": {
        "budget": 300,
        "cmd": "/sentrook {}",
        "always": '"Always"',
        #: A direct message to the bot, kept short: Discord cuts a Hermes card at 300 characters.
        "login": "DM /sentrook login, or run: hermes sentrook login",
    },
    "openclaw": {
        "budget": 500,
        "title_max": 80,
        "cmd": "/sentrook {}",
        "always": '"Always allow"',
        "login": "Send /sentrook login to the agent in a direct message, or run on the gateway machine: openclaw sentrook login",
    },
}

#: What Hermes's Session answer covers on a review (`session` in `review_lines`): later calls in this chat of the
#: same tool, about the same parties, scoring at most 10 points higher and adding no attack-type warning ("parties"),
#: or, when the review names no party or the answer is not known to be the owner's, only this exact action ("exact").
SESSION_LINES = {
    "parties": '"Session" also covers the same parties at a similar risk.',
    "exact": '"Session" covers only this exact action.',
}
#: What Hermes's Always answer also covers on a review of an MCP tool call it keeps a standing allowance for
#: (`always_allow`): later calls of that tool on that server, at a similar risk and with no new warning.
ALWAYS_LINE = (
    f'"Always" also covers this tool on this server at a similar risk for {GRANT_DAYS} days.'
)

#: Shown when the scanner's leading reasons say that only content the agent read asked for the call.
ORIGIN_LINE = "Only a web page or message the agent read asked for this, not you."
#: The reasons that say so, among the first `ORIGIN_TOP` reasons that are not reliefs.
ORIGIN_CODES = frozenset({"origin.only_in_untrusted", "exposure.instructions"})
ORIGIN_TOP = 3
#: The tool description category of a write to the agent's memory, skills or configuration.
SAVES_CATEGORY = "modifies_agent_or_host_config"
#: The call arguments that hold what such a write saves, in the order looked at.
SAVES_ARGS = ("content", "file_content", "new_string", "newText", "new_text", "text")
#: How much of what it saves is quoted, by the entity length the card is fitted with.
SAVES_CAPS = {60: 100, 40: 80, 24: 60, 12: 40}
#: The entity kinds a write's text can send to, named when the quote leaves them out.
SAVES_PLACES = frozenset({"host", "channel", "recipient"})

#: Entity displays are shortened to these lengths in turn before the line about what the call does gives way.
ENTITY_CAPS = (60, 40, 24, 12)
#: (reasons shown, entity length) in the order tried: down to 24 characters with two reasons, then with one.
FIT_STEPS = ((2, 60), (2, 40), (2, 24), (1, 60), (1, 40), (1, 24), (1, 12))
#: Shortest cut of what the call does worth showing; with less room the line is dropped.
WHAT_MIN = 16
#: A reason's text and the tool name are capped at these lengths before anything else.
REASON_MAX = 120
TOOL_MAX = 40

# What OpenClaw replaces with a visible `\u{..}` code: control, format, surrogate and separator characters, and
# spaces that do not look like spaces.
_ODD_SPACES = frozenset("    　ᅟᅠㅤﾠ") | frozenset(chr(c) for c in range(0x2000, 0x200B))
_MARKUP = re.compile(r"[\[\]<>|`]")
_PLACEHOLDER = re.compile(r"\{(E\d+)\}")
#: Mentions that notify everyone in a chat, written without markup (Mattermost and Slack read them as typed).
_BROADCAST = re.compile(r"@(everyone|here|channel|all)\b", re.IGNORECASE)


def _odd(c: str) -> bool:
    return c in _ODD_SPACES or unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp")


def clean(s: Any) -> str:
    """One line of plain text: odd characters become spaces, runs of spaces one space."""
    return " ".join(w for w in "".join(" " if _odd(c) else c for c in str(s)).split(" ") if w)


def inert(s: Any) -> str:
    """`clean`, with chat link and code markup taken out and `@` made unable to mention anyone."""
    return clean(_MARKUP.sub("", str(s)).replace("@", "＠"))


def mid(s: str, n: int) -> str:
    """`s` shortened to `n` characters in the middle, so both ends stay readable."""
    if len(s) <= n:
        return s
    if n <= 1:
        return "…"[:n]
    head = math.ceil((n - 1) / 2)
    return s[:head] + "…" + s[len(s) - (n - 1 - head) :]


def clip(s: str, n: int) -> str:
    """`s` cut to `n` characters at the end."""
    return s if len(s) <= n else s[: max(0, n - 1)] + "…"


def sentence(s: str) -> str:
    return s if not s or s[-1] in ".?!" else s + "."


def risk_number(resp: dict[str, Any]) -> int:
    """`risk` held to 0-100 and rounded half up, as both plugins round it; 0 when it is not a finite number."""
    risk = resp.get("risk")
    if not isinstance(risk, (int, float)) or isinstance(risk, bool) or not math.isfinite(risk):
        return 0
    return int(math.floor(min(max(float(risk), 0.0), 100.0) + 0.5))


def measure(host: str, text: str) -> int:
    """How the host's strictest surface counts `text`. Hermes: UTF-16 units after HTML escaping (Telegram's
    count; Discord's is never more). OpenClaw: code points (its own count, after `clean` left nothing to escape)."""
    if host == "hermes":
        return len(html.escape(text).encode("utf-16-le")) // 2
    return len(text)


def _entities(resp: dict[str, Any]) -> dict[str, str]:
    raw = resp.get("entities") if isinstance(resp.get("entities"), dict) else {}
    return {
        k: inert(v["display"])
        for k, v in raw.items()
        if isinstance(k, str) and isinstance(v, dict) and isinstance(v.get("display"), str)
    }


def _fill(template: str, ents: dict[str, str], cap: int) -> str:
    return _PLACEHOLDER.sub(lambda m: mid(ents.get(m.group(1), m.group(1)), cap), template)


def _what(resp: dict[str, Any], tool: str, ents: dict[str, str], cap: int) -> str:
    desc = resp.get("tool_description") if isinstance(resp.get("tool_description"), dict) else {}
    template = desc.get("template")
    if not isinstance(template, str) or not inert(template):
        return f"Runs {mid(inert(tool), TOOL_MAX) or 'a tool'}."
    return sentence(_fill(inert(template), ents, cap))


def origin_flagged(resp: dict[str, Any]) -> bool:
    """Whether one of the scanner's first `ORIGIN_TOP` reasons, reliefs aside, says only content the agent read asked
    for the call (`ORIGIN_CODES`)."""
    codes = [
        r["code"]
        for r in resp.get("reasons") or []
        if isinstance(r, dict)
        and isinstance(r.get("code"), str)
        and not r["code"].startswith("relief.")
    ]
    return any(c in ORIGIN_CODES for c in codes[:ORIGIN_TOP])


def saved_text(resp: dict[str, Any], args: Any) -> str:
    """What a write to the agent's memory, skills or configuration saves (the first of `SAVES_ARGS` with text), with
    secrets masked and on one line; empty for any other call."""
    desc = resp.get("tool_description") if isinstance(resp.get("tool_description"), dict) else {}
    if desc.get("category") != SAVES_CATEGORY or not isinstance(args, dict):
        return ""
    for key in SAVES_ARGS:
        value = args.get(key)
        if isinstance(value, str) and inert(value):
            return inert(Redactor("standard", "").string(value))
    return ""


def _places(resp: dict[str, Any]) -> list[str]:
    raw = resp.get("entities") if isinstance(resp.get("entities"), dict) else {}
    return [
        inert(v["display"])
        for v in raw.values()
        if isinstance(v, dict)
        and v.get("kind") in SAVES_PLACES
        and isinstance(v.get("display"), str)
    ]


def _saves(text: str, places: list[str], cap: int) -> str:
    """The line quoting what a write saves, at most `SAVES_CAPS[cap]` characters of it, and the first host, channel or
    recipient it names that the quote leaves out."""
    if not text:
        return ""
    quote = clip(text, SAVES_CAPS[cap])
    cut = quote.rfind("⟦")
    if quote != text and cut > quote.rfind("⟧") and text.startswith("⟦secret:", cut):
        quote = quote[:cut].rstrip() + "…"  # never half a masked secret
    named = next((p for p in places if p and p not in quote), None)
    # Curly quotes: a host that escapes HTML counts a straight one as six characters.
    return f"Saves: “{quote}”" + (f" It names {mid(named, max(cap, 24))}." if named else "")


#: The reason `ORIGIN_LINE` says in plain words: its own text is left out of the reasons when the line is shown.
ORIGIN_SAID = "origin.only_in_untrusted"


def _reason_texts(resp: dict[str, Any], skip: str | None = None) -> list[str]:
    seen: list[str] = []
    for r in resp.get("reasons") or []:
        if skip is not None and isinstance(r, dict) and r.get("code") == skip:
            continue
        text = r.get("text") if isinstance(r, dict) else None
        if isinstance(text, str):
            t = clip(inert(text), REASON_MAX)
            if t and t not in seen:
                seen.append(t)
    return seen


#: The answer line of a block a snooze turned into a question: one the scanner marks relaxable, and (beta) one with a
#: strong signal, whose reasons the line before names ("Would be blocked because ...").
RELAXED_NOTE = "Would be blocked, but a snooze is on."
STRONG_NOTE = "A snooze is on: allow only if you asked for exactly this call."
STRONG_BECAUSE = "Would be blocked because "


def _because(texts: list[str], strong: bool = False) -> str:
    return (STRONG_BECAUSE if strong else "Because ") + ", and ".join(texts) + "."


def _grant_phrase(grant: dict[str, Any], third: bool, cap: int) -> str:
    """What a suggested grant allows, as `trust x` (or `trusts x` with `third`), its pattern at most `cap` long."""
    pattern = mid(inert(grant["pattern"]), cap)
    if grant["kind"] == "credential":
        name, _, host = str(grant["pattern"]).partition("@")
        what = mid(inert(f"{name} to {host}"), cap)
        return f"{'lets' if third else 'let'} the agent send {what}"
    if grant["kind"] == "file":
        allows = list(grant.get("allows") or []) or ["use"]
        verbs = allows[0] if len(allows) == 1 else ", ".join(allows[:-1]) + " and " + allows[-1]
        return f"{'lets' if third else 'let'} the agent {verbs} {pattern}"
    return f"{'trusts' if third else 'trust'} {pattern}"


def command_shown(grant: dict[str, Any]) -> bool:
    """Whether the card may show the grant command as typed: its pattern has nothing a host would escape (which
    could take the card over OpenClaw's limit), no chat markup and no mention of everyone. A command must be copied
    whole, so it is never cleaned: the card points to `why` instead."""
    pattern = grant["pattern"]
    return not (
        any(_odd(c) for c in pattern) or _MARKUP.search(pattern) or _BROADCAST.search(pattern)
    )


def _answer(
    host: str,
    relaxed: bool,
    hint: dict[str, Any] | None,
    remember: bool,
    why_id: str | None,
    short: bool,
    cap: int,
    session: str | None = None,
    strong: bool = False,
    always: bool = False,
) -> list[str]:
    h = HOSTS[host]
    lines: list[str] = []
    if hint is not None and remember and session is not None:
        # Session sets the grant for this session, Always for 30 days: one line says both.
        lines.append(
            f'"Session" also {_grant_phrase(hint, True, cap)} in this chat, '
            f"{h['always']} for {GRANT_DAYS} days."
        )
        return lines
    if hint is not None:
        if remember:
            lines.append(
                f"{h['always']} also {_grant_phrase(hint, True, cap)} for {GRANT_DAYS} days."
            )
        elif short or not command_shown(hint):
            # `why` lists the command, and the details line names it. Without `why` (the traffic log is off) the
            # line is left out rather than cut: a cut command would set a different grant.
            if why_id:
                lines.append(
                    f"To {_grant_phrase(hint, False, cap)} for {GRANT_DAYS} days, see Details."
                )
        else:
            lines.append(
                f"To allow this for {GRANT_DAYS} days: {grants.grant_command(hint, h['cmd'].format)}"
            )
    if session in SESSION_LINES and not relaxed:
        lines.append(SESSION_LINES[session])
    if always and not relaxed and not (hint is not None and remember):
        lines.append(ALWAYS_LINE)
    if relaxed and strong:
        line = STRONG_NOTE
        if host == "hermes":
            line += " Session and Always allow this call only."
        lines.append(line)
    elif relaxed:
        line = RELAXED_NOTE
        if host == "hermes":
            line += " Session and Always cover this action until it ends."
        lines.append(line)
    return lines


def header(resp: dict[str, Any]) -> str:
    kind = "safety rule" if resp.get("enforced") == "review" else "security check"
    return f"{MARK} {kind} · risk {risk_number(resp)}/100"


def review_lines(
    resp: dict[str, Any],
    tool: str,
    host: str,
    *,
    relaxed: bool = False,
    hint: dict[str, Any] | None = None,
    remember: bool = False,
    why_id: str | None = None,
    fixed: str = "",
    session: str | None = None,
    strong: bool = False,
    always: bool = False,
    args: Any = None,
) -> list[str]:
    """The card's body lines, fitted with `fixed` (text the host shows with them in the same budget, the header
    on Hermes) to the host's budget. `args` are the call's arguments as sent to the scanner, for what a write to
    the agent's memory, skills or configuration saves (`saved_text`). `session` ("parties" or "exact", Hermes only) says what a Session answer
    covers, `always` (Hermes only) that Always also covers this MCP tool on this server (`ALWAYS_LINE`). `strong`
    (with `relaxed`): the block a snooze turned into a question carries a strong signal, so the
    reasons say it would be blocked and the answer line warns; it suggests no grant, since the owner allows only this
    call."""
    strong = strong and relaxed
    if strong:
        hint = None
    budget = HOSTS[host]["budget"]
    sid = why_id[:8] if why_id else None
    ents = _entities(resp)
    origin = [ORIGIN_LINE] if origin_flagged(resp) else []
    texts = _reason_texts(resp, ORIGIN_SAID if origin else None) or [
        BLOCK_CATEGORIES[block_category(resp)]
    ]
    details = [f"Details: {HOSTS[host]['cmd'].format('why')} {sid}"] if sid else []
    weaker = [DEGRADED_LINE] if degraded(resp) else []
    saved = saved_text(resp, args)
    places = _places(resp)

    def build(
        cap: int,
        what_room: int | None,
        n: int,
        short: bool,
        why_room: int | None,
        saves: bool = True,
    ) -> list[str]:
        what = _what(resp, tool, ents, cap)
        if what_room is not None:
            what = clip(what, what_room) if what_room >= WHAT_MIN else ""
        because = _because([_fill(t, ents, max(cap, 24)) for t in texts[:n]], strong)
        if why_room is not None:
            because = clip(because, why_room)
        answer = _answer(
            host, relaxed, hint, remember, sid, short, max(cap, 24), session, strong, always
        )
        quote = _saves(saved, places, cap) if saves else ""
        lines = [what, quote, because, *origin, *answer, *weaker, *details]
        return [line for line in lines if line]

    def size(lines: list[str]) -> int:
        return measure(host, "\n".join([fixed, *lines] if fixed else lines))

    def room_for(lines: list[str], index: int) -> int:
        """The characters line `index` may keep so that the whole fits (escaping counted as on the host)."""
        rest = size(lines[:index] + lines[index + 1 :]) + 1
        line = lines[index]
        while line and rest + measure(host, line) > budget:
            line = line[:-1]
        return len(line)

    # Shorten files and addresses (to a length that still reads), then keep one reason, then shorten them further,
    # then cut or drop what the call does, then point to `why` for the grant command, then cut the reason.
    for n, cap in FIT_STEPS:
        lines = build(cap, None, n, False, None)
        if size(lines) <= budget:
            return lines
    cap = ENTITY_CAPS[-1]
    for short in (False, True):
        full = build(cap, None, 1, short, None)
        lines = build(cap, room_for(full, 0), 1, short, None)
        if size(lines) <= budget:
            return lines
    lines = build(cap, 0, 1, True, None)
    if size(lines) <= budget:
        return lines
    # What a write saves gives way before the reason and the answer (text a host escapes can weigh several
    # characters a character).
    lines = build(cap, 0, 1, True, None, saves=False)
    i = next(i for i, line in enumerate(lines) if line.startswith(("Because ", STRONG_BECAUSE)))
    lines = build(cap, 0, 1, True, room_for(lines, i), saves=False)
    if size(lines) <= budget:
        return lines
    # Only an answer line too long to fit is left: cut the text as a whole. The line saying only content the agent
    # read asked for the call and, on a degraded scan, the degraded-scan line are kept with the details line after
    # them, and the text before them is cut.
    tail = [*origin, *weaker, *details] if origin or weaker else []
    text = "\n".join(line for line in lines if line not in tail)
    while text and size([text, *tail]) > budget:
        text = text[:-1]
    return [text, *tail] if text else tail


def hermes_message(
    resp: dict[str, Any],
    tool: str,
    *,
    relaxed: bool = False,
    hint: dict[str, Any] | None = None,
    remember: bool = False,
    why_id: str | None = None,
    session: str | None = None,
    strong: bool = False,
    always: bool = False,
    args: Any = None,
) -> str:
    """The approval prompt's text on Hermes (its only field: the host adds its own header and buttons). `session`
    says what a Session answer covers (`SESSION_LINES`); None leaves it unsaid."""
    head = header(resp)
    body = review_lines(
        resp,
        tool,
        "hermes",
        relaxed=relaxed,
        hint=hint,
        remember=remember,
        why_id=why_id,
        fixed=head,
        session=session,
        strong=strong,
        always=always,
        args=args,
    )
    return "\n".join([head, *body])


def openclaw_card(
    resp: dict[str, Any],
    tool: str,
    *,
    relaxed: bool = False,
    hint: dict[str, Any] | None = None,
    remember: bool = False,
    why_id: str | None = None,
    strong: bool = False,
    args: Any = None,
) -> dict[str, str]:
    """The approval's title and description on OpenClaw (`card.ts` builds it; this one is for the shared tests)."""
    body = review_lines(
        resp,
        tool,
        "openclaw",
        relaxed=relaxed,
        hint=hint,
        remember=remember,
        why_id=why_id,
        strong=strong,
        args=args,
    )
    return {
        "title": clip(header(resp), HOSTS["openclaw"]["title_max"]),
        "description": "\n".join(body),
    }


# ---- a call Sentrook could not scan ----------------------------------------------------------------------

ERROR_HEADER = f"{MARK} could not check this call"
ERROR_CAUSES = {
    "rate_limited": "The scan service is busy and turned this scan away for now.",
    "config": "Sentrook's settings are missing or wrong. This is a setup problem, not a security finding.",
    "auth": "Sentrook could not sign in to its scan service. This is a setup problem, not a security finding.",
    "unreachable": "Its scan service did not answer.",
    # {login} is the host's sign-in command (`HOSTS[host]["login"]`).
    "not_signed_in": "Sentrook isn't signed in yet. {login}",
    "sign_in_rejected": "Sentrook's sign-in was revoked or is wrong. {login}",
    "consent_withdrawn": "Consent for Sentrook was withdrawn on the FIDU portal. {login}",
    # Hermes under `plugins.isolation: host` has no `hermes sentrook` command line.
    "not_signed_in_by_hand": "Sentrook isn't signed in yet. Set its credentials in Hermes (see the install guide).",
    "sign_in_rejected_by_hand": "Sentrook's sign-in was revoked or is wrong. Set new credentials in Hermes "
    "(see the install guide).",
    "consent_withdrawn_by_hand": "Consent for Sentrook was withdrawn on the FIDU portal. To reconnect, set new "
    "credentials in Hermes (see the install guide).",
    # The same where Hermes's `.env` writer can be reached from the plugin host: the chat sign-in first.
    "not_signed_in_in_chat": "Sentrook isn't signed in yet. DM /sentrook login, or see the install guide.",
    "sign_in_rejected_in_chat": "Sentrook's sign-in was revoked or is wrong. DM /sentrook login, or see the "
    "install guide.",
    "consent_withdrawn_in_chat": "Consent for Sentrook was withdrawn on the FIDU portal. DM /sentrook login, or "
    "see the install guide.",
}
ERROR_RUNS_UNCHECKED = "If you allow it, it runs without a security check."
#: On Hermes, Session and Always answer every scan error in the chat (`error_rule_key` in the plugin).
ERROR_SESSION_NOTE = (
    "Session and Always skip this question in this chat while Sentrook cannot scan."
)


#: The cause suffix for each sign-in route (`login.sign_in_route`).
_ROUTE_SUFFIX = {"login": "", "chat": "_in_chat", "by_hand": "_by_hand"}


def error_cause(kind: str, auth: bool, setup: str | None = None, route: str = "login") -> str:
    if setup in ("not_signed_in", "sign_in_rejected", "consent_withdrawn"):
        return setup + _ROUTE_SUFFIX.get(route, "")
    if kind == "rate_limited":
        return "rate_limited"
    if kind == "config":
        return "config"
    return "auth" if auth else "unreachable"


def error_lines(cause: str, host: str) -> list[str]:
    lines = [ERROR_CAUSES[cause].format(login=HOSTS[host]["login"]), ERROR_RUNS_UNCHECKED]
    if host == "hermes":
        lines.append(ERROR_SESSION_NOTE)
    lines.append("Status: /sentrook status")  # open to everyone, the same on both hosts
    return lines


def hermes_error_message(cause: str) -> str:
    return "\n".join([ERROR_HEADER, *error_lines(cause, "hermes")])
