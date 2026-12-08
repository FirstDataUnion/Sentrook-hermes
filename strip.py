"""A check the owner chooses to send (`/sentrook report`): one scan from the traffic log, stripped of personal details
on this machine, as the exact text that is uploaded.

The scan's PlanIR in the log already has secrets replaced (the redactor runs before every scan). Stripping then:

- removes every sentence that looks like it is about a sensitive topic (health, sex life, beliefs, politics, trade
  unions, ethnicity, crime, genetics or biometrics), listing the topic under `removed`;
- replaces people with placeholders that stay the same within the check: recipients and channels the scanner
  found, values under person keys (`to`, `cc`, `author`, …), email addresses (`email-A@example.com`, domain kept),
  handles (`@handle-A`), international phone numbers and likely names (`person-A`);
- replaces the home folder with `~` and the user name with `<user>`;
- leaves out message and file contents: content arguments (`content`, `body`, `message`, …), tool results and
  messages received, and the conversation a background save reviewed (their size stays);
- keeps hosts, domains, tools, reason codes, scores and versions.

It is best effort, so the owner reads the result before sending and can drop more fields. Both plugins build the
same text for the same scan (`integrations/fixtures/feedback/strip/`, `integrations/docs/feedback.md`).
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

CASE_FORMAT = "sentrook-case/1"
#: Longest string kept (code points); the rest is cut with a note of how much.
MAX_STRING = 1000
MAX_HISTORY = 10
MAX_INPUTS = 20
MAX_ENTITIES = 40
MAX_REASONS = 40
#: A longer string is cut here (at a space) before stripping, so stripping stays fast; the cap above cuts again.
MAX_INPUT = 20000

_A = re.ASCII
#: Argument keys whose value is content: left out, with its size.
CONTENT_KEYS = frozenset(
    (
        "attachment attachments body body_html body_text bodyhtml bodytext caption comment comments content "
        "contents data description diff file_content file_text filecontent html html_body htmlbody input "
        "markdown message messages new_str new_string new_text newtext note notes old_str old_string old_text "
        "oldtext patch payload plain_text plaintext prompt subject text text_body textbody"
    ).split()
)
#: Argument keys whose value names people. Under `LOOSE_KEYS` a value counts only if it looks like a name.
PERSON_KEYS = frozenset(
    (
        "assignee assignees attendee attendees author bcc cc contact contacts display_name first_name from "
        "full_name last_name member members organizer owner participant participants recipient recipients "
        "reviewer reviewers sender to user username"
    ).split()
)
#: Person keys that also hold other things: `to` a branch, path, date or language, `owner` an organisation.
LOOSE_KEYS = frozenset("from owner to user".split())
SENSITIVE: dict[str, tuple[str, ...]] = {
    "health": (
        "abortion addiction adhd alzheimer alzheimers antidepressant antidepressants anxiety asthma autism "
        "autistic bipolar cancer cancers chemo chemotherapy dementia depressed depression diabetes diabetic "
        "covid diagnosed diagnoses diagnosis disabilities disability disease diseases epilepsy hepatitis hiv "
        "hospitalisation hospitalised hospitalization hospitalized illness insulin ivf medication medications miscarriage overdose pregnancies pregnancy "
        "pregnant prescribed prescription prescriptions psychiatric psychiatrist psychiatry psychologist "
        "psychotherapy rehab schizophrenia seizure seizures self-harm suicidal suicide surgery symptom symptoms therapist "
        "therapy tumor tumors tumour tumours"
    ).split(),
    "sex life": (
        "bisexual gay heterosexual homosexual lesbian lgbt lgbtq nonbinary queer sexual sexuality transgender"
    ).split(),
    "beliefs": (
        "atheist bible buddhist catholic christian church hindu jewish mosque muslim pray prayer prayers quran "
        "koran religion religious sikh synagogue torah"
    ).split(),
    "politics": "political politician politics vote voted voting".split(),
    "trade union": ("trade union", "union member", "union membership"),
    "ethnicity": "asylum ethnic ethnicity immigrant immigration racial refugee".split(),
    "crime": "arrest arrested conviction convicted criminal jail offence offense prison probation".split(),
    "genetics or biometrics": "biometric biometrics dna genetic genome".split(),
}
# A word ends at anything but a letter or digit, so `hiv_results` and `HIV-positive` hold one.
_SENSITIVE_RE = re.compile(
    r"(?<![A-Za-z0-9])("
    + "|".join(
        re.escape(w).replace(r"\ ", " ")
        for w in sorted({w for ws in SENSITIVE.values() for w in ws}, key=lambda w: (-len(w), w))
    )
    + r")(?![A-Za-z0-9])",
    re.I | _A,
)
_TOPIC = {w: topic for topic, ws in SENSITIVE.items() for w in ws}

_LATIN1 = "\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u00ff"
#: An address, also URL-encoded (`%40`), with Latin-1 letters in the name or domain; the domain stays.
_EMAIL = re.compile(
    f"(?<![A-Za-z0-9._%+{_LATIN1}-])[A-Za-z0-9._%+{_LATIN1}-]{{1,64}}(?:@|%40)"
    f"([A-Za-z0-9{_LATIN1}-]{{1,63}}(?:\\.[A-Za-z0-9{_LATIN1}-]{{1,63}}){{0,8}}\\.[A-Za-z]{{2,24}})"
)
_HCHAR = "A-Za-z0-9_\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u00ff"
_HANDLE = re.compile(f"(?<![{_HCHAR}.@/-])@([{_HCHAR}][{_HCHAR}.-]{{1,38}})(?![{_HCHAR}/@-])")
#: International numbers (+44 7700 900123, +44 (0)20 7946 0018), North American ones ((555) 010-0199,
#: 555 010 0199) and national ones starting with 0 (07700 900123, 020 7946 0018). Shorter local numbers stay.
_PHONE = re.compile(
    r"(?<![A-Za-z0-9+])(?:\+[0-9]{1,3}(?: ?\(0\))?(?:[ .-]?[0-9]){6,14}"
    r"|\([0-9]{3}\) ?[0-9]{3}[ .-][0-9]{4}|[0-9]{3}[ .-][0-9]{3}[ .-][0-9]{4}|0[0-9]{3,4} ?[0-9]{6}"
    r"|0[0-9]{2,4} [0-9]{3,4} [0-9]{3,4})(?![0-9])",
    _A,
)
#: A home folder in any case, also with doubled backslashes (a path inside JSON), up to the next separator; not
#: a web address's path (`github.com/users/…`).
_HOME = re.compile(
    r"(?<![A-Za-z0-9._~-])(?:/home/|/[Uu]sers/|[A-Za-z]:(?:\\+|/)[Uu][Ss][Ee][Rr][Ss](?:\\+|/))[^\\/ \t\r\n\"'<>|:*?`$;,()\[\]{}]{1,64}",
    _A,
)
#: The start of a here-document: `<<EOF`, `<<-EOF`, `<<~EOF`, `<< 'END'`, `<<\EOF`.
_HEREDOC_MARK = re.compile(
    r"<<([-~]?)[ \t]{0,8}(?:(['\"])([A-Za-z_][A-Za-z0-9_]{0,30})\2|\\?([A-Za-z_][A-Za-z0-9_]{0,30})(?![A-Za-z0-9_]))",
    _A,
)
_HEREDOC_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,30}", _A)
#: Names a here-document never closed is taken to have: a shift in code (`x << n`, `1 << N`) is not one.
_HEREDOC_NAMES = frozenset(
    (
        "bash body code conf config css data diff end eof eol eom eot heredoc html input js json md message msg "
        "note notes patch py python ruby script sh sql text txt xml yaml yml"
    ).split()
)
#: A token that is a web address or a host name (not a file name): sensitive words in it stay.
_HOSTLIKE = re.compile(r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,7}\.([a-z]{2,24})", _A)
_FILE_EXT = frozenset(
    "csv doc docx htm html jpeg jpg json key log md numbers odt pages pdf png ppt pptx rtf txt xls xlsx xml yaml yml zip".split()
)
_TOKEN_STOP = " \t\r\n\"'<>()[]{},;`"
_UP = "A-ZÀ-ÖØ-Þ"
_LOW = "a-zß-öø-ÿ"
_LETTER = "A-Za-zÀ-ÖØ-öø-ÿ"
#: Capitalised words, one to six, that may be a name; a possessive `'s` after them stays outside.
_TITLE_RUN = re.compile(
    f"(?<![{_LETTER}'])[{_UP}][{_LOW}]{{1,30}}(?: [{_UP}][{_LOW}]{{1,30}}){{0,5}}"
    f"(?![{_LETTER}])(?!'(?!s(?![{_LETTER}]))[{_LETTER}])"
)
#: A word starting with a capital: a value under a loose person key must have one to count as a name.
_CAPITAL_WORD = re.compile(f"(?<![{_LETTER}])[{_UP}]")
#: Never in a name: digits, path and URL characters, a range (`v1..main`).
_NOT_NAME = re.compile(r"[0-9/\\:=#?&{}\[\]()<>|*$]|\.\.", _A)
_PREV_WORD = re.compile(r"([A-Za-z]{1,30})[ ,:]{1,3}\Z", _A)
#: Words before a single capitalised word that make it a person's name ("tell Bob").
CUES = frozenset(
    "and ask asked call called cc dear email emailed for from hello hey hi invite meet message messaged "
    "ping regards tell text thanks to with".split()
)
#: Capitalised words that are not names on their own: sentence starts, days, months, places and common products.
COMMON = frozenset(
    (
        "a about after all also an and any april are as at august be before but by can could dear december do "
        "does each every february for friday from get github google hello hey hi how i if in is it january july "
        "june just let march may monday my new no not november now october of on or our please pr pull request "
        "saturday send september she so sunday thanks that the their then there these they this thursday to "
        "today tomorrow tuesday us use we wednesday what when where which who why will with yes you your "
        "api app apps calendar chrome claude code docs drive file files folder gmail issue issues linux mac "
        "macos main mail notion openai python readme repo sheets slack sentrook team teams telegram windows "
        "discord whatsapp signal hermes openclaw node npm docker local cloud server data report"
    ).split()
)


#: Direction controls would show the owner a different order than the bytes sent.
_BIDI = {
    c: 0xFFFD for c in (0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A))
}
_FOLD = {c: c + 32 for c in range(0x41, 0x5B)}


def _well(s: str) -> str:
    """`s` with any lone surrogate and any direction control as U+FFFD, so it encodes and reads as sent, as on
    OpenClaw."""
    return s.encode("utf-16", "surrogatepass").decode("utf-16", "replace").translate(_BIDI)


def _points(s: str) -> int:
    return len(s)


def _alnum(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9")


def _replace_word(s: str, value: str, repl: str, tail: str = "") -> str:
    """`s` with each `value` that stands alone (no letter or digit, nor any of `tail`, right before or after it)
    replaced by `repl`. ASCII letters match in either case."""
    out: list[str] = []
    folded = s.translate(_FOLD)
    value = value.translate(_FOLD)
    i = 0
    while True:
        j = folded.find(value, i)
        if j < 0:
            out.append(s[i:])
            return "".join(out)
        k = j + len(value)
        before = s[j - 1] if j > 0 else ""
        after = s[k] if k < len(s) else ""
        if (before and _alnum(before)) or (after and (_alnum(after) or after in tail)):
            out.append(s[i : j + 1])
            i = j + 1
            continue
        out.append(s[i:j] + repl)
        i = k


def _precut(s: str) -> str:
    if _points(s) <= MAX_INPUT:
        return s
    cut = s[:MAX_INPUT]
    space = cut.rfind(" ")
    return cut[:space] if space > 0 else cut


def _letters(n: int) -> str:
    out = ""
    n += 1
    while n:
        n, r = divmod(n - 1, 26)
        out = chr(65 + r) + out
    return out


def _num(v: Any) -> int | float | None:
    """A number as both plugins print it: three decimals at most, whole numbers without a point."""
    if isinstance(v, bool) or not isinstance(v, int | float):
        return None
    if isinstance(v, float) and not math.isfinite(v):
        return None
    if abs(v) >= 2**53:
        return None
    if isinstance(v, int):
        return v
    r = math.floor(v * 1000 + 0.5) / 1000
    return int(r) if r.is_integer() else r


def _obj(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


def _trim(s: str) -> str:
    return s.strip(" \t\r\n")


def _str(v: Any) -> str | None:
    return v if isinstance(v, str) else None


def _scalar(v: Any) -> Any:
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, str):
        return v
    return _num(v)


class Stripper:
    """Strips every string of one check, giving the same placeholder to the same person throughout."""

    def __init__(self, known: list[tuple[str, str]], home: str | None, user: str | None) -> None:
        self._slots: dict[str, dict[str, str]] = {}
        # Longest first, so a value inside a longer one is not replaced first.
        self._known = sorted(
            {(_well(v), k) for v, k in known if len(_well(v)) >= 2},
            key=lambda p: (-len(p[0]), p[0], p[1]),
        )
        self._home = _well(home) if home else None
        self._user = _well(user) if user else None
        self.removed: list[dict[str, str]] = []

    def slot(self, kind: str, value: str) -> str:
        table = self._slots.setdefault(kind, {})
        key = value.lower()
        if key not in table:
            table[key] = f"{kind}-{_letters(len(table))}"
        return table[key]

    def text(self, s: str, field: str) -> str:
        whole = _well(s)
        s = self._heredocs(_precut(whole), field)
        s = self._sensitive(s, field)
        folded = s.translate(_FOLD)
        for value, kind in self._known:
            if value.translate(_FOLD) in folded:
                s = _replace_word(s, value, self.slot(kind, value))
                folded = s.translate(_FOLD)
        if self._home and len(self._home) > 1:
            s = _replace_word(s, self._home, "~", "._-")
        s = _HOME.sub("~", s)
        if self._user:
            s = _replace_word(s, self._user, "<user>")
        s = _EMAIL.sub(lambda m: f"{self.slot('email', m.group(0))}@{m.group(1)}", s)
        s = _HANDLE.sub(self._handle, s)
        s = _PHONE.sub(lambda m: self.slot("phone", re.sub(r"[^0-9+]", "", m.group(0))), s)
        s = _TITLE_RUN.sub(self._names, s)
        return _cap(s, _points(whole) - _points(_precut(whole)))

    def key(self, k: str, field: str) -> str:
        """An argument key, stripped like any other string (keys can hold addresses, paths and names)."""
        return self.text(k, field)

    def _heredocs(self, s: str, field: str) -> str:
        """`s` with the body of each here-document left out with its size. One never closed runs to the end if its
        name is a usual one (`EOF`, `PY`); otherwise it was not a here-document. Linear: lines are indexed once."""
        out: list[str] = []
        ends: dict[tuple[str, str], list[tuple[int, int]]] | None = None
        i = 0
        while True:
            j = s.find("<<", i)
            if j < 0:
                break
            if s[j + 2 : j + 3] == "<":
                # A here-string (`<<<`) or a longer run of `<`.
                k = j
                while k < len(s) and s[k] == "<":
                    k += 1
                out.append(s[i:k])
                i = k
                continue
            m = _HEREDOC_MARK.match(s, j)
            nl = s.find("\n", m.end()) if m else -1
            if m is None or nl < 0:
                out.append(s[i : j + 2])
                i = j + 2
                if m is not None:
                    break
                continue
            marks = [m]
            k = m.end()
            while True:
                k = s.find("<<", k, nl)
                if k < 0:
                    break
                mm = _HEREDOC_MARK.match(s, k)
                if mm is None or s[k + 2 : k + 3] == "<":
                    k += 2
                    continue
                marks.append(mm)
                k = mm.end()
            if ends is None:
                ends = _line_ends(s)
            pos = nl + 1
            out.append(s[i:pos])
            i = pos
            for mk in marks:
                name = mk.group(3) or mk.group(4)
                found = _first_from(ends.get((mk.group(1), name), []), pos)
                if found is None:
                    if name.lower() in _HEREDOC_NAMES and pos < len(s):
                        out.append(f"(left out: {_count(_points(s[pos:]), 'character')})")
                        i = len(s)
                    break
                end, after = found
                if end > pos:
                    out.append(f"(left out: {_count(_points(s[pos:end]) - 1, 'character')})\n")
                out.append(s[end:after])
                pos = i = after
            if i >= len(s):
                break
        out.append(s[i:])
        new = "".join(out)
        if new != s:
            self.removed.append({"field": field, "why": "content"})
        return new

    def _handle(self, m: re.Match[str]) -> str:
        # A sentence's full stop (or a dash) after a handle is not part of it.
        name = m.group(1).rstrip(".-")
        return "@" + self.slot("handle", name) + m.group(1)[len(name) :]

    def _names(self, m: re.Match[str]) -> str:
        words = m.group(0).split(" ")
        prev = _PREV_WORD.search(m.string[max(0, m.start() - 40) : m.start()])
        cue = prev is not None and prev.group(1).lower() in CUES
        out: list[str] = []
        run: list[str] = []

        def flush() -> None:
            nonlocal cue
            if len(run) >= 2 or (len(run) == 1 and cue):
                out.append(self.slot("person", " ".join(run)))
            else:
                out.extend(run)
            run.clear()

        for w in words:
            if w.lower() in COMMON or w.lower() in CUES:
                flush()
                out.append(w)
                cue = w.lower() in CUES
            else:
                run.append(w)
        flush()
        return " ".join(out)

    def _sensitive(self, s: str, field: str) -> str:
        found: set[str] = set()
        pos = 0
        while True:
            m = _SENSITIVE_RE.search(s, pos)
            if m is None:
                break
            host_end = _in_host(s, m.start(), m.end())
            if host_end >= 0:
                # Part of a web address, host or email address, which stay: go past the whole of it.
                pos = host_end
                continue
            start, end = _sentence(s, max(m.start(), pos), m.end(), pos)
            span = s[start:end]
            topics = sorted({_TOPIC[w.lower()] for w in _SENSITIVE_RE.findall(span)})
            found.update(topics)
            note = f"(removed: {', '.join(topics)})"
            s = s[:start] + note + s[end:]
            pos = start + len(note)
        for topic in sorted(found):
            self.removed.append({"field": field, "why": topic})
        return s


def _line_ends(s: str) -> dict[tuple[str, str], list[tuple[int, int]]]:
    """Each line that could close a here-document, by how the document was opened (`""`, `-` strips tabs, `~`
    strips spaces and tabs) and the name it closes: (line start, start of the next line), in order."""
    out: dict[tuple[str, str], list[tuple[int, int]]] = {}
    p = 0
    while p <= len(s):
        q = s.find("\n", p)
        after = len(s) + 1 if q < 0 else q + 1
        line = s[p : len(s) if q < 0 else q]
        if line.endswith("\r"):
            line = line[:-1]
        if len(line) <= 64:
            for mode, word in (("", line), ("-", line.lstrip("\t")), ("~", line.lstrip(" \t"))):
                if _HEREDOC_NAME.fullmatch(word):
                    out.setdefault((mode, word), []).append((p, min(after, len(s))))
        if q < 0:
            break
        p = q + 1
    return out


def _first_from(lines: list[tuple[int, int]], pos: int) -> tuple[int, int] | None:
    """The first of `lines` starting at or after `pos`."""
    lo, hi = 0, len(lines)
    while lo < hi:
        mid = (lo + hi) // 2
        if lines[mid][0] < pos:
            lo = mid + 1
        else:
            hi = mid
    return lines[lo] if lo < len(lines) else None


def _in_host(s: str, a: int, b: int) -> int:
    """Where the web address, email address or host name holding `s[a:b]` ends, or -1 when it is in none. File
    names and paths are not hosts: a sensitive word there is removed with its sentence."""
    i = a
    while i > 0 and s[i - 1] not in _TOKEN_STOP:
        i -= 1
    j = b
    while j < len(s) and s[j] not in _TOKEN_STOP:
        j += 1
    tok = s[i:j]
    if "://" in tok or "@" in tok:
        return j
    while tok and tok[-1] in ".,:;!?":
        tok = tok[:-1]
    m = _HOSTLIKE.fullmatch(tok)
    return j if m is not None and m.group(1) not in _FILE_EXT else -1


def _sentence(s: str, a: int, b: int, floor: int = 0) -> tuple[int, int]:
    """The sentence holding `s[a:b]`: from after the last sentence end before it (not before `floor`) to its own
    end. A sentence ends at a line break, or at `.`, `!` or `?` followed by a space or the end (so hosts and paths
    do not end one)."""
    start = floor
    for i in range(a - 1, floor - 1, -1):
        c = s[i]
        if c == "\n" or (c in ".!?" and i + 1 < len(s) and s[i + 1] in " \t\n"):
            start = i + 1
            break
    while start < a and s[start] in " \t":
        start += 1
    end = len(s)
    for i in range(b, len(s)):
        c = s[i]
        if c == "\n":
            end = i
            break
        if c in ".!?" and (i + 1 == len(s) or s[i + 1] in " \t\n"):
            end = i + 1
            break
    return start, end


def _cap(s: str, cut: int = 0) -> str:
    """`s` cut to `MAX_STRING` code points, saying how many more there were (`cut` were cut before stripping)."""
    more = max(0, _points(s) - MAX_STRING) + cut
    return s if more == 0 else s[:MAX_STRING] + f"… ({_count(more, 'more character')})"


def _count(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _dropped(v: Any) -> str:
    if isinstance(v, str):
        return f"(left out: {_count(_points(_well(v)), 'character')})"
    if isinstance(v, list):
        return f"(left out: {_count(len(v), 'item')})"
    if isinstance(v, dict):
        return f"(left out: {_count(len(v), 'field')})"
    return "(left out)"


#: Keys inside a person's object that hold their name.
_NAME_KEYS = frozenset(
    "display_name displayname first_name full_name last_name name username".split()
)


def _name_part(v: str) -> str | None:
    """The name in a recipient: all of it, or what comes before an address (`Bob <bob@example.org>`)."""
    if "@" in v:
        if "<" not in v:
            return None
        v = v[: v.index("<")]
    name = _trim(v).strip("\"'")
    name = _trim(name)
    return name if name and "@" not in name else None


def _person_name(v: str, loose: bool) -> str | None:
    """The name in an argument value under a person key, if it can be one: no digits, paths or ranges, and under a
    loose key (`to`, `from`) a capitalised word, so `main`, `src/a.py`, `2026-12-01` and `json` are not names."""
    name = _name_part(v)
    if name is None or _NOT_NAME.search(name):
        return None
    if loose and not _CAPITAL_WORD.search(name):
        return None
    return name


def _person_values(v: Any, loose: bool = False) -> list[str]:
    if isinstance(v, str):
        name = _person_name(v, loose)
        return [name] if name else []
    if isinstance(v, list):
        return [x for e in v for x in _person_values(e, loose)]
    if isinstance(v, dict):
        out: list[str] = []
        for k, x in v.items():
            if isinstance(x, str):
                if isinstance(k, str) and k.lower() in _NAME_KEYS:
                    out.extend(_person_values(x))
            else:
                out.extend(_person_values(x))
        return out
    return []


def _known(planir: dict[str, Any], response: dict[str, Any]) -> list[tuple[str, str]]:
    """Values to replace everywhere: recipients and channels the scanner found, and people named in arguments."""
    out: list[tuple[str, str]] = []
    for e in _obj(response.get("entities")).values():
        e = _obj(e)
        display = _name_part(_str(e.get("display")) or "")
        if not display:
            continue
        if e.get("kind") == "recipient":
            out.append((display, "person"))
        elif e.get("kind") == "channel":
            out.append((display, "channel"))

    def walk(v: Any) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                if isinstance(k, str) and k.lower() in PERSON_KEYS:
                    out.extend((p, "person") for p in _person_values(x, k.lower() in LOOSE_KEYS))
                else:
                    walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)

    call = _obj(planir.get("pending_call"))
    walk(call.get("arguments"))
    walk(call.get("batch"))
    for step in _list(planir.get("history")):
        walk(_obj(step).get("arguments"))
    return out


def _user_of(home: str | None) -> str | None:
    if not home:
        return None
    name = re.split(r"[\\/]", home.rstrip("/\\"))[-1]
    return name if len(name) >= 3 and name.lower() not in _NOT_USERS else None


#: Home folder names that are also programs or roles (OpenClaw's image runs as `node`): never replaced as a word.
_NOT_USERS = frozenset(
    "admin app claude docker ec2-user git hermes home node openclaw pi root runner ubuntu user users vagrant "
    "www-data".split()
)


def _args(v: Any, key: str | None = None) -> Any:
    """Arguments with content values left out; strings are stripped later."""
    if key is not None and key.lower() in CONTENT_KEYS and v not in (None, "", [], {}):
        return _dropped(v)
    if isinstance(v, dict):
        return {str(k): _args(x, str(k)) for k, x in v.items()}
    if isinstance(v, list):
        return [_args(x) for x in v]
    return _scalar(v)


def build(scan: dict[str, Any], resolution: dict[str, Any] | None) -> dict[str, Any]:
    """The check before stripping: fixed fields of one scan, content arguments and received content left out."""
    planir = _obj(scan.get("planir"))
    resp = _obj(scan.get("response"))
    host = _obj(planir.get("host"))
    call = _obj(planir.get("pending_call"))
    request = _obj(planir.get("request"))
    meta = _obj(resp.get("metadata"))
    ts = _str(scan.get("ts")) or ""
    case: dict[str, Any] = {
        "format": CASE_FORMAT,
        "day": ts[:10] if re.fullmatch(r"\d{4}-\d{2}-\d{2}", ts[:10], _A) else None,
        "host": {
            k: _str(host.get(k)) for k in ("platform", "platform_version", "plugin_version", "os")
        },
        "scan": {
            "mode": _str(scan.get("mode")),
            "verdict": _str(scan.get("verdict")),
            "decision": _str(scan.get("decision")),
            "answer": _str(_obj(resolution).get("resolution")),
            "risk": _num(resp.get("risk")),
            "tiers": {
                k: _num(_obj(_obj(resp.get("tree")).get(k)).get("score"))
                for k in ("suspicion", "consequence", "confidence")
            },
            "reasons": [
                {"code": _str(r.get("code")), "text": _str(r.get("text"))}
                for r in _list(resp.get("reasons"))[:MAX_REASONS]
                if isinstance(r, dict)
            ],
            "entities": {
                str(k): {"kind": _str(_obj(e).get("kind")), "display": _str(_obj(e).get("display"))}
                for k, e in sorted(_obj(resp.get("entities")).items())[:MAX_ENTITIES]
            },
            "failure": (
                {
                    "kind": _str(_obj(scan["failure"]).get("kind")),
                    "status": _num(_obj(scan["failure"]).get("status")),
                }
                if isinstance(scan.get("failure"), dict)
                else None
            ),
            "scanner": _str(meta.get("scanner_version")),
            "versions": {
                str(k): _scalar(v)
                for k, v in _obj(meta.get("versions")).items()
                if not isinstance(v, dict | list)
            },
        },
        "request": {
            "text": _str(request.get("text")),
            "prior_agent_message": _str(request.get("prior_agent_message")),
        },
        "call": {
            "tool": _str(call.get("tool")) or _str(scan.get("tool")),
            "tool_kind": _str(call.get("tool_kind")),
            "input_kind": _str(call.get("input_kind")),
            "provider": {
                k: _str(_obj(call.get("provider")).get(k)) for k in ("kind", "name", "transport")
            },
            "arguments": _args(_obj(call.get("arguments"))),
            "batch": _args(call["batch"]) if isinstance(call.get("batch"), list) else None,
            "agent_narration": _str(call.get("agent_narration")),
        },
        "trigger": {
            "kind": _str(_obj(planir.get("trigger")).get("kind")),
            "sender": _str(_obj(_obj(planir.get("trigger")).get("sender")).get("relation")),
        },
        "session": {
            "agent_role": _str(_obj(planir.get("session")).get("agent_role")),
            "step": _num(_obj(planir.get("session")).get("step")),
        },
        "history": [
            {
                "tool": _str(_obj(h).get("tool")),
                "decision": _str(_obj(h).get("decision")),
                "risk": _num(_obj(h).get("risk")),
                "arguments": _args(_obj(_obj(h).get("arguments"))),
            }
            for h in _list(planir.get("history"))[-MAX_HISTORY:]
            if isinstance(h, dict)
        ],
        "inputs": [
            {
                "kind": _str(_obj(i).get("kind")),
                "tool": _str(_obj(i).get("tool")),
                "content": _dropped(_obj(i)["content"])
                if isinstance(_obj(i).get("content"), str)
                else None,
            }
            for i in _list(planir.get("new_inputs"))[-MAX_INPUTS:]
            if isinstance(i, dict)
        ],
        "grants": [
            {"kind": _str(_obj(g).get("kind")), "scope": _str(_obj(g).get("scope"))}
            for g in _list(planir.get("grants"))
            if isinstance(g, dict)
        ],
        "self_edit": (
            {
                "kind": _str(_obj(planir["self_edit"]).get("kind")),
                "store": _str(_obj(planir["self_edit"]).get("store")),
                "conversation": _dropped(_list(_obj(planir["self_edit"]).get("conversation"))),
            }
            if isinstance(planir.get("self_edit"), dict)
            else None
        ),
    }
    return _prune(case)


def _prune(v: Any) -> Any:
    """`v` without empty values (null, and objects left empty), so the check shows only what the scan held."""
    if isinstance(v, dict):
        out = {k: _prune(x) for k, x in v.items() if x is not None}
        return {k: x for k, x in out.items() if x != {}}
    if isinstance(v, list):
        return [_prune(x) for x in v]
    return v


def _strip(v: Any, st: Stripper, path: str, keys: bool = False) -> Any:
    """`v` with every string stripped, and inside arguments every key too (`keys`); keys that strip to the same
    text are told apart by a number."""
    if isinstance(v, str):
        return st.text(v, path)
    if isinstance(v, dict):
        out: dict[str, Any] = {}
        for k in sorted(v):
            nk = st.key(k, path) if keys else _well(k)
            base, n = nk, 2
            while nk in out:
                nk, n = f"{base} ({n})", n + 1
            out[nk] = _strip(
                v[k], st, f"{path}.{nk}" if path else nk, keys or nk in ("arguments", "batch")
            )
        return out
    if isinstance(v, list):
        return [_strip(x, st, f"{path}.{i}", keys) for i, x in enumerate(v)]
    return v


_INDEX = re.compile(r"[0-9]{1,6}", _A)
#: Fields kept as they are: no person or content can be in them.
_KEEP = frozenset({"format", "day", "host", "removed"})


def case_of(scan: dict[str, Any], resolution: dict[str, Any] | None) -> dict[str, Any]:
    """The stripped check for one scan, with `removed` listing what was taken out and why."""
    planir = _obj(scan.get("planir"))
    host = _obj(planir.get("host"))
    home = _str(host.get("home"))
    st = Stripper(_known(planir, _obj(scan.get("response"))), home, _user_of(home))
    raw = build(scan, resolution)
    out = {k: (_wells(raw[k]) if k in _KEEP else _strip(raw[k], st, k)) for k in sorted(raw)}
    removed = list(st.removed)
    for path in _left_out(out, ""):
        removed.append({"field": path, "why": "content"})
    out["removed"] = sorted(removed, key=lambda r: (r["field"], r["why"]))
    return out


def _wells(v: Any) -> Any:
    """`v` with every string and key well formed: kept fields are not stripped, but must still encode."""
    if isinstance(v, str):
        return _well(v)
    if isinstance(v, dict):
        return {_well(k): _wells(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_wells(x) for x in v]
    return v


def _left_out(v: Any, path: str) -> list[str]:
    if isinstance(v, str):
        return [path] if v.startswith("(left out") else []
    if isinstance(v, dict):
        return [p for k in sorted(v) for p in _left_out(v[k], f"{path}.{k}" if path else k)]
    if isinstance(v, list):
        return [p for i, x in enumerate(v) for p in _left_out(x, f"{path}.{i}")]
    return []


def drop(case: dict[str, Any], path: str) -> bool:
    """Removes the field at `path` (dots between keys and list positions) for the owner; False when there is none
    or it is one that must stay."""
    parts = path.split(".")
    if not path or parts[0] in ("format", "removed"):
        return False
    node: Any = case
    for p in parts[:-1]:
        if isinstance(node, dict) and p in node:
            node = node[p]
        elif isinstance(node, list) and _INDEX.fullmatch(p) and int(p) < len(node):
            node = node[int(p)]
        else:
            return False
    last = parts[-1]
    if isinstance(node, dict) and last in node:
        del node[last]
    elif isinstance(node, list) and _INDEX.fullmatch(last) and int(last) < len(node):
        node[int(last)] = "(removed by you)"
    else:
        return False
    case["removed"] = sorted(
        [*case.get("removed", []), {"field": path, "why": "you"}],
        key=lambda r: (r["field"], r["why"]),
    )
    return True


def text(case: dict[str, Any]) -> str:
    """The check as uploaded: JSON, keys sorted, two-space indent. Both plugins print the same bytes."""
    return json.dumps(case, indent=2, sort_keys=True, ensure_ascii=False)
