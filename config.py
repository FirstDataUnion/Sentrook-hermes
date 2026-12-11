"""Plugin configuration: endpoints, decision policy, storage and grants.

Every value resolves as plugin settings (`plugins.entries.sentrook.settings` in config.yaml), then env
(the process env), then the default. The scan credentials are not settings: see `auth.py`.

Endpoints default to the hosted service. A non-default scan, Rookery or identity URL must be https on a
firstdataunion.org host: a scan URL the agent could redirect would send every tool call somewhere else.
`SENTROOK_DEV_ENDPOINTS=1` (env only) lifts that for local sandboxes and dev stacks. An endpoint that
fails these checks is a configuration error and scans fail closed.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlsplit

DEFAULT_SCAN_URL = "https://sentrook.firstdataunion.org"
DEFAULT_ROOKERY_URL = "https://rookery.firstdataunion.org"
DEFAULT_OIDC_ISSUER = "https://identity.firstdataunion.org"
TRUSTED_ENDPOINT_DOMAIN = "firstdataunion.org"

DEFAULT_REVIEW_AT = 45.0
DEFAULT_BLOCK_AT = 80.0
DEFAULT_SCAN_TIMEOUT_MS = 30_000
DEFAULT_HISTORY_LIMIT = 20
DEFAULT_INPUT_CAP_BYTES = 256 * 1024
DEFAULT_HISTORY_ARGS_CAP_BYTES = 4 * 1024
DEFAULT_TRAFFIC_LOG_MAX_BYTES = 50 * 1024 * 1024

ON_SCAN_ERROR = ("allow", "deny", "review")
SKILL_REVIEW = ("allow", "review")

#: A credential grant's pattern as Sentrook reads it: a name (or a prefix of three or more characters and `*`), `@`,
#: and a host (or `*.` and a domain of two or more labels), with no scheme, port or path.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
CREDENTIAL_PATTERN = re.compile(
    rf"(?:[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]{{2,}}\*)@(?:\*\.)?{_LABEL}(?:\.{_LABEL})+"
)
#: Second-level labels under which a two-letter country domain is shared by many owners (`co.uk`, `ne.jp`): a
#: wildcard there, or on part of a numeric address, covers strangers, and Sentrook refuses it.
SHARED_SECOND_LEVEL = frozenset(
    {"co", "com", "org", "net", "ac", "gov", "edu", "ne", "or", "go", "ed", "lg", "gr"}
)
#: Common shared-hosting and shared-registration suffixes, where anyone can get a name of their own
#: (`someone.github.io`, `someone.run.app`): a wildcard on one of these, or on a domain above one (`*.amazonaws.com`),
#: covers strangers, and Sentrook refuses it. Not every such suffix: the most common ones. Sentrook's own list also has
#: the tunnel services; the plugin leaves those to it (`integrations/fixtures/grants/shared-domains.json`).
SHARED_HOSTING = frozenset(
    {
        "github.io",
        "gitlab.io",
        "herokuapp.com",
        "vercel.app",
        "netlify.app",
        "pages.dev",
        "workers.dev",
        "web.app",
        "firebaseapp.com",
        "appspot.com",
        "cloudfunctions.net",
        "run.app",
        "azurewebsites.net",
        "azurestaticapps.net",
        "cloudapp.azure.com",
        "cloudfront.net",
        "s3.amazonaws.com",
        "storage.googleapis.com",
        "blob.core.windows.net",
        "onrender.com",
        "fly.dev",
        "glitch.me",
        "replit.dev",
        "repl.co",
        "blogspot.com",
        "wordpress.com",
        "myshopify.com",
        "supabase.co",
        "deno.dev",
        "uk.com",
        "us.com",
        "eu.com",
    }
)
#: Domains under which AWS names each customer's endpoint inside a service and a region
#: (`<bucket>.s3.amazonaws.com`, `<id>.execute-api.us-east-1.amazonaws.com`, `<id>.lambda-url.us-east-1.on.aws`).
AWS_DOMAINS = ("amazonaws.com", "amazonaws.com.cn", "on.aws")
#: Domains a cloud shares among all its services, where no API answers at the domain itself: a credential grant
#: matches its host exactly, so one on such a domain (`AWS_ACCESS_KEY_ID@amazonaws.com`) covers nothing, and the grant
#: command refuses it (`cloud_apex`). A wildcard directly on one (`*.googleapis.com`, `*.azure.com`) covers every
#: service and every customer's endpoint on that cloud, and Sentrook refuses it too.
CLOUD_APEXES = frozenset(
    {
        "amazonaws.com",
        "amazonaws.com.cn",
        "on.aws",
        "googleapis.com",
        "azure.com",
        "azure.net",
        "windows.net",
    }
)
#: An AWS region label (`us-east-1`, `eu-west-2`, `us-gov-west-1`).
_AWS_REGION = re.compile(r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]+")
#: Labels that name an AWS service in a customer's endpoint; a label starting `s3-` (`s3-website-us-east-1`) is one
#: too. Not every service: a wildcard under one missing here is refused, never taken. Sentrook keeps the same list.
AWS_SERVICES = frozenset(
    {
        "s3",
        "dualstack",
        "elb",
        "execute-api",
        "compute",
        "compute-1",
        "rds",
        "redshift",
        "es",
        "ecr",
        "dkr",
        "lambda-url",
    }
)
#: Names that never resolve on the public internet (local networks, reserved for tests and examples): a destination
#: wildcard over one reaches no one else's server.
PRIVATE_USE = frozenset(
    {"lan", "local", "internal", "localhost", "home.arpa", "test", "example", "invalid"}
)
#: Characters that are never the literal part of a pattern: glob characters and separators.
_NOT_LITERAL_CHARS = frozenset("*?/~.@:#_-")
_GLOB = re.compile(r"[*?\[\]]")
#: A chat platform in front of a channel (`discord:`, `channel:`), not a URL scheme.
_PLATFORM_PREFIX = re.compile(r"[a-z][a-z0-9_-]*:(?!//)")
#: Why a destination grant that `destination_ok` refuses, or a provider grant that `provider_ok` refuses, is never
#: sent.
TOO_BROAD = "too broad"
FOLDER_BY_COMMAND = "set folder grants with the grant command"


def credential_pattern_ok(pattern: str) -> bool:
    """`NAME@host` as Sentrook reads it (the host already lower-cased)."""
    if not CREDENTIAL_PATTERN.fullmatch(pattern):
        return False
    host = pattern.partition("@")[2]
    if not host.startswith("*."):
        return True
    base = host[2:]
    labels = base.split(".")
    if all(label.isdigit() for label in labels):
        return False
    if len(labels) == 2 and labels[0] in SHARED_SECOND_LEVEL and len(labels[1]) == 2:
        return False
    if any(s == base or s.endswith("." + base) for s in SHARED_HOSTING):
        return False
    if base in CLOUD_APEXES:
        return False  # every service and customer on that cloud: `*.googleapis.com`, `*.azure.com`
    # a region or service on AWS (`us-east-1.amazonaws.com`, `s3.eu-west-1.amazonaws.com`)
    return not _aws_wildcard_too_broad(base)


def cloud_apex(pattern: str) -> str | None:
    """The shared cloud domain (`CLOUD_APEXES`) a credential pattern `NAME@host` names as its whole host, as
    Sentrook reads it (lower case, no trailing dots); None for any other host."""
    host = pattern.partition("@")[2].lower().rstrip(".")
    return host if host in CLOUD_APEXES else None


def _aws_service(label: str) -> bool:
    return label in AWS_SERVICES or label.startswith("s3-")


def _aws_shared_label(label: str) -> bool:
    return _aws_service(label) or _AWS_REGION.fullmatch(label) is not None


def _aws_wildcard_too_broad(base: str) -> bool:
    """`base` (what follows `*.`) is on an AWS domain and does not name one customer: one name must come first that is
    not a service or region, then only service and region labels, at least one of them a service
    (`example-bucket.s3.amazonaws.com`). A region or service with nothing in front (`us-east-1.amazonaws.com`,
    `execute-api.us-east-1.amazonaws.com`) holds many customers' endpoints."""
    for domain in AWS_DOMAINS:
        if base == domain or base.endswith("." + domain):
            head = base[: -len(domain)].rstrip(".")
            labels = head.split(".") if head else []
            if not labels or _aws_shared_label(labels[0]):
                return True
            rest = labels[1:]
            return not (
                all(_aws_shared_label(lb) for lb in rest) and any(_aws_service(lb) for lb in rest)
            )
    return False


def wildcard_domain_ok(pattern: str) -> bool:
    """`pattern` is `*.` and one domain as a credential grant's host may name it: two or more labels, not a shared
    country second level (`*.co.uk`), a common shared-hosting suffix (`*.github.io`) or part of a numeric address.
    The rule is `credential_pattern_ok`'s, for the host alone."""
    return pattern.startswith("*.") and credential_pattern_ok("NAME@" + pattern.lower().rstrip("."))


def nothing_literal(pattern: str) -> bool:
    """Nothing literal is left once glob characters, `[...]` sets, separators, whitespace and `$HOME` are left out:
    the pattern matches everything, and the scanner ignores it. One pass, in time linear in the pattern."""
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "[":
            j = pattern.find("]", i + 1)
            if j < 0:
                return False  # a `[` that no `]` closes is literal
            i = j + 1
        elif pattern.startswith("$HOME", i):
            i += 5
        elif c in _NOT_LITERAL_CHARS or c.isspace():
            i += 1
        else:
            return False
    return True


def _host_glob_ok(host: str) -> bool:
    host = host.strip().lower().rstrip(".")
    if not _GLOB.search(host):
        return True
    return host.startswith("*.") and (host[2:] in PRIVATE_USE or wildcard_domain_ok(host))


def mail_domain_pattern(pattern: str) -> str:
    """A destination pattern written as `@` and a mail domain (`@example.com`) as Sentrook reads it,
    `*@example.com`: any address at that domain. A domain has a dot and no `:` or `/`: `@ops` and
    `@alice:matrix.org` are chat handles, kept as written, as is any other pattern."""
    pat = pattern.strip()
    domain = pat[1:]
    if (
        pat.startswith("@")
        and "." in domain
        and not any(c in domain for c in "@:/")
        and not any(c.isspace() for c in domain)
    ):
        return "*" + pat
    return pattern


#: Schemes whose URL names a host as a call's does: a grant written as such a URL is stored as its host.
WEB_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_URL = re.compile(r"([a-z][a-z0-9+.-]*)://(.*)", re.IGNORECASE | re.DOTALL | re.ASCII)
#: A host written out (no wildcard) and an optional port.
_HOST_PORT = re.compile(
    r"([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)(?::([0-9]{1,5}))?", re.IGNORECASE | re.ASCII
)
_AFTER_HOST = re.compile(r"[/?#]")


#: Storage buckets, by URL scheme: the host the provider serves a bucket on (`{bucket}` its name). Sentrook reads a copy
#: into `s3://b` as a send to `b.s3.amazonaws.com`, so a destination grant written as `s3://b` is stored as that host:
#: it covers that bucket, and no other.
BUCKET_HOSTS = {"s3": "{bucket}.s3.amazonaws.com", "gs": "{bucket}.storage.googleapis.com"}
#: A bucket's name, as both providers allow it.
_BUCKET_NAME = re.compile(r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?", re.IGNORECASE | re.ASCII)


def bucket_of(pattern: str) -> str | None:
    """The bucket a destination pattern names as its host (`b.s3.amazonaws.com` is `b`), or None."""
    pat = pattern.strip().lower()
    for form in BUCKET_HOSTS.values():
        suffix = form.replace("{bucket}", "")
        if pat.endswith(suffix):
            bucket = pat[: -len(suffix)]
            return bucket if _BUCKET_NAME.fullmatch(bucket) else None
    return None


class HostForm(NamedTuple):
    """A destination or provider pattern as Sentrook can match it (`host_form`)."""

    #: The pattern to store and send: the one written, or its host without the scheme or port.
    pattern: str
    #: Why the grant command refuses it, "" when it takes it: `destination_path`, `destination_scheme`,
    #: `provider_path` or `provider_url`.
    refusal: str = ""
    #: For a path refused, the pattern to write instead.
    write: str = ""
    #: Which of `grants.HOST_FORM_NOTES` tells the owner what was stored: `destination_bucket` for a bucket, "" for the
    #: kind's own.
    note: str = ""


def host_form(kind: str, pattern: str) -> HostForm:
    """A destination or provider pattern written as a URL or a host and port, as Sentrook can match it. Sentrook reads
    a call's host without its scheme or port and matches a destination pattern as written, so
    `homeassistant.home.arpa:8123` would cover nothing: it is stored as `homeassistant.home.arpa`, and
    `https://mcp.example.com` as a provider as `remote:mcp.example.com`. A scheme is dropped only for `WEB_SCHEMES`. A
    path or query after the host is refused, since the host alone covers more than was written; so is a destination URL
    with another scheme (`ftp://host`), and a URL whose host is not written out (a user name, a wildcard, an IPv6
    address). A bucket URL (`s3://bucket`, `gs://bucket`) is stored as the host the bucket is served on
    (`BUCKET_HOSTS`). A wildcard host, and without a scheme a name with no dot other
    than `localhost` (`telegram:-100123`, a chat platform and an id), are kept as written, as is any other pattern."""
    pat = pattern.strip()
    if kind == "provider":
        body = pat[7:] if pat[:7].lower() == "remote:" else pat
        url = _URL.fullmatch(body)
        if not url or url.group(1).lower() not in WEB_SCHEMES:
            return HostForm(pattern)
        rest = url.group(2)
    elif kind == "destination":
        url = _URL.fullmatch(pat)
        if url and url.group(1).lower() in BUCKET_HOSTS:
            return _bucket_form(pattern, url.group(1), url.group(2))
        if url and url.group(1).lower() not in WEB_SCHEMES:
            return HostForm(pattern, "destination_scheme")
        rest = url.group(2) if url else pat
    else:
        return HostForm(pattern)
    cut = _AFTER_HOST.search(rest)
    authority, tail = (rest[: cut.start()], rest[cut.start() :]) if cut else (rest, "")
    hp = _HOST_PORT.fullmatch(authority)
    if hp is None:
        if not url:
            return HostForm(pattern)
        return HostForm(pattern, "destination_scheme" if kind == "destination" else "provider_url")
    host, port = hp.group(1), hp.group(2)
    if not url and (port is None or ("." not in host and host.lower() != "localhost")):
        return HostForm(pattern)
    stored = "remote:" + host if kind == "provider" else host
    if tail not in ("", "/"):
        return HostForm(pattern, f"{kind}_path", stored)
    return HostForm(stored)


def _bucket_form(pattern: str, scheme: str, rest: str) -> HostForm:
    """A destination written as a bucket URL (`s3://b`, `gs://b`): stored as the host the provider serves the bucket
    on. A key or prefix after the bucket is refused as a path, and a bucket not written out (a wildcard) as a
    scheme."""
    bucket, slash, key = rest.partition("/")
    if not _BUCKET_NAME.fullmatch(bucket):
        return HostForm(pattern, "destination_scheme")
    host = BUCKET_HOSTS[scheme.lower()].replace("{bucket}", bucket.lower())
    if key:
        return HostForm(pattern, "destination_path", host)
    return HostForm(host, note="destination_bucket")


def destination_ok(pattern: str) -> bool:
    """A destination pattern Sentrook takes: something literal, and a wildcard that can reach a host or a mail domain
    only as `*.` and one registrable domain (`wildcard_domain_ok`), never over a suffix many owners share (`*.com`,
    `*.co.uk`, `*.github.io`), or as `*.` and a name that never resolves on the public internet (`PRIVATE_USE`). A channel's name or id after a platform prefix or `#` (`discord:#ops-*`), and the name before an `@`
    (`*@example.com`), may hold a wildcard. Sentrook ignores any other destination grant."""
    pat = pattern.strip().lower()
    if nothing_literal(pat):
        return False
    if not _GLOB.search(pat):
        return True
    prefix = _PLATFORM_PREFIX.match(pat)
    rest = pat[prefix.end() :] if prefix else pat
    if rest.startswith("#"):
        return True
    if "@" in rest:
        return _host_glob_ok(rest.rpartition("@")[2])
    if prefix and "." not in rest:
        return True  # a channel's name or id: `slack:C0B*`, `channel:ops-*`
    return _host_glob_ok(rest)


_REMOTE_PORT = re.compile(r"[^:]*:(?:[0-9]*|\*)")


def provider_pattern(pattern: str) -> str:
    """A provider grant's pattern read as identities are: a `remote:` one loses its port and IPv6
    brackets. One with no host written (`remote:*:8200`) is left as it is, so it never widens to
    every server."""
    if pattern[:7].lower() != "remote:":
        return pattern
    raw = pattern.strip().lower()
    host = raw[7:]
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif _REMOTE_PORT.fullmatch(host):
        host = host.rsplit(":", 1)[0]
    host = host.rstrip(".")
    return "remote:" + host if host.strip("*?[]") else raw


def provider_ok(pattern: str) -> bool:
    """A remote MCP server's provider pattern (`remote:<host>`, read without its port or IPv6 brackets) Sentrook
    takes: its host may use a wildcard only as a destination's host may (`remote:*.example.com`, never `remote:*.com`
    or `remote:*.vercel.app`). Other provider patterns are passed on as typed: Sentrook itself refuses one that
    would match everything."""
    pat = pattern.strip().lower()
    if not pat.startswith("remote:"):
        return True
    return _host_glob_ok(provider_pattern(pat)[7:])


def grant_too_broad(kind: str, pattern: str) -> bool:
    """A destination or provider grant Sentrook would ignore as too broad (`destination_ok`, `provider_ok`)."""
    return (kind == "destination" and not destination_ok(pattern)) or (
        kind == "provider" and not provider_ok(pattern)
    )


#: The setting that hides calls from `why`, notices and the dashboard. `dashboard_show_calls`, which only turned the
#: dashboard's on, is still accepted and does nothing: calls are shown unless this is set.
HIDE_SETTING = "hide_tool_calls"


@dataclass(frozen=True)
class Endpoint:
    ok: bool
    url: str = ""
    reason: str = ""


@dataclass(frozen=True)
class Endpoints:
    scan: Endpoint
    rookery: Endpoint
    issuer: Endpoint
    dev: bool


@dataclass(frozen=True)
class PluginConfig:
    endpoints: Endpoints
    mode: str
    review_at: float
    block_at: float
    on_scan_error: str
    timeout_ms: int
    state_dir: Path
    traffic_log_enabled: bool
    traffic_log_path: Path
    traffic_log_max_bytes: int
    history_limit: int
    input_cap_bytes: int
    history_args_cap_bytes: int
    packs: list[str]
    attended_platforms: frozenset[str] = frozenset()
    #: Hermes's self-improvement loop: `allow` declares its background skill and memory saves as self-edits,
    #: judged against the conversation the review read (see `skill_review.py`); `review` sends them like any
    #: other call.
    skill_review: str = "allow"
    #: The `skill_review` value as typed when it was neither allow nor review (it reads as allow).
    skill_review_unknown: str | None = None
    #: Grants from the settings; a scan also sends the bindings and the grants set by command.
    grants: list[dict[str, Any]] = field(default_factory=list)
    #: Settings grants that are never sent, by index in `grants`: why (`too broad`, `no session`,
    #: `unknown scope "x"`).
    unsent_grants: dict[int, str] = field(default_factory=dict)
    channel_bindings: list[str] = field(default_factory=list)
    #: The platform whose home channel gets the notice of a held call ("" for the only platform with a
    #: home channel); see `hold`.
    owner_channel: str = ""
    #: Hide the calls (redacted arguments) that `/sentrook why`, held-save notices and the dashboard show by
    #: default. Anyone who can open the dashboard or read the owner's chat reads them.
    hide_tool_calls: bool = False
    #: Trusted users (`platform:user id`) and chats (`platform:chat id`, or `{chat, owner_only}`) from the config,
    #: as given; `trust` reads them with the ones the owner set by command.
    trusted_senders: Any = None
    trusted_chats: Any = None


def hermes_home(env: dict[str, str]) -> Path:
    """The Hermes home this call is for, read on every call: `HERMES_STATE_DIR` when set; else the home of the
    profile Hermes is serving this turn, when that is not the process's own (`turn_home`); else `HERMES_HOME`; else
    `~/.hermes` (`/opt/data` in the Docker image sets `HERMES_HOME`).

    One Hermes process can serve several profiles, each turn scoped to its own home. Every file the plugin keeps
    (grants, held calls, logs, the install's keys) lives under this home, so each profile keeps its own and a grant
    made in one profile never applies in another."""
    pinned = (env.get("HERMES_STATE_DIR") or "").strip()
    if pinned:
        return Path(pinned)
    turn = turn_home()
    if turn is not None:
        return turn
    explicit = (env.get("HERMES_HOME") or "").strip()
    if explicit:
        return Path(explicit)
    return Path(env.get("HOME", "").strip() or str(Path.home())) / ".hermes"


def turn_home() -> Path | None:
    """The home of the profile Hermes is serving the current turn, from Hermes's own `get_hermes_home` (context-local,
    set per turn), when it is not this process's own home (`get_process_hermes_home`). None for a turn of the process's
    own profile, outside Hermes, or when Hermes cannot say: the plugin then reads `HERMES_HOME` as before."""
    try:
        from hermes_constants import get_hermes_home, get_process_hermes_home

        turn, own = get_hermes_home(), get_process_hermes_home()
        if os.path.realpath(turn) == os.path.realpath(own):
            return None
        return Path(turn)
    except Exception:  # noqa: BLE001 - outside Hermes, or an older Hermes: one home per process
        return None


def resolve_state_dir(env: dict[str, str], override: Any = None) -> Path:
    """`<hermes home>/sentrook`: every plugin-side file lives here (the scanner's guardrail list
    protects the segment)."""
    if isinstance(override, str) and override.strip():
        return Path(override.strip())
    return hermes_home(env) / "sentrook"


def _str(raw: Any) -> str | None:
    return raw.strip() if isinstance(raw, str) and raw.strip() else None


def resolve_skill_review(setting: Any, env_value: Any) -> tuple[str, str | None]:
    """`skill_review` as (allow | review, the value as given when it was not understood).

    Unset (or a blank string) falls back to the environment, then to allow. YAML reads `off`, `no` and
    `false` as False, which is review, and `on`, `yes` and `true` as True, which is allow. Any other value,
    string or not, reads as allow, so a typo never stops Hermes's self-improvement loop; status and the
    startup log name it. A setting of any type wins over the environment.
    """
    raw: Any = setting
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raw = _str(env_value) or "allow"
    if isinstance(raw, bool):
        return ("allow" if raw else "review"), None
    if isinstance(raw, str):
        value = raw.strip().lower()
        return (value, None) if value in SKILL_REVIEW else ("allow", raw.strip()[:40])
    return "allow", str(raw)[:40]


def _bool(raw: Any, fallback: bool) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        v = raw.strip().lower()
        if v in ("1", "true", "yes", "on"):
            return True
        if v in ("0", "false", "no", "off"):
            return False
    return fallback


def _num(raw: Any, fallback: float, lo: float = 0, hi: float = float("inf")) -> float:
    try:
        n = float(raw) if raw is not None and raw != "" else None
    except (TypeError, ValueError):
        n = None
    if n is None or n != n or n < lo or n > hi:
        return fallback
    return n


def _list(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple)):
        return [str(v).strip() for v in raw if str(v).strip()]
    if isinstance(raw, str) and raw.strip():
        return [v.strip() for v in raw.split(",") if v.strip()]
    return []


def _trusted_host(host: str) -> bool:
    h = host.lower()
    return h == TRUSTED_ENDPOINT_DOMAIN or h.endswith("." + TRUSTED_ENDPOINT_DOMAIN)


def parse_endpoint(raw: str, dev: bool) -> Endpoint:
    """Rebuild an endpoint from its URL components so config text is never used as a fetch target
    directly. Outside dev mode: https only, firstdataunion.org hosts only, no explicit port."""
    try:
        parts = urlsplit(raw.strip())
        port = parts.port
    except ValueError:
        # Not echoed: the text may hold a password, and `/sentrook status` shows this reason in a chat.
        return Endpoint(False, reason="invalid URL (could not be parsed)")
    if parts.scheme not in ("http", "https"):
        return Endpoint(False, reason=f"URL must be http or https (got {parts.scheme or 'none'})")
    if parts.username or parts.password:
        return Endpoint(False, reason="URL must not include credentials")
    host = parts.hostname or ""
    if not host or not all(c.isalnum() or c in "._-:" for c in host):
        return Endpoint(False, reason="URL hostname is invalid")
    if host in ("169.254.169.254", "fd00:ec2::254"):
        return Endpoint(False, reason="URL must not target a metadata address")
    if not dev:
        if parts.scheme != "https":
            return Endpoint(
                False, reason="URL must be https (set SENTROOK_DEV_ENDPOINTS=1 for a local stack)"
            )
        if not _trusted_host(host) or port is not None:
            return Endpoint(
                False,
                reason=f"URL host {host} is not a {TRUSTED_ENDPOINT_DOMAIN} host "
                "(set SENTROOK_DEV_ENDPOINTS=1 for a local stack)",
            )
    netloc = host if port is None else f"{host}:{port}"
    return Endpoint(True, url=f"{parts.scheme}://{netloc}{parts.path}".rstrip("/"))


def resolve_endpoints(cfg: dict[str, Any], env: dict[str, str]) -> Endpoints:
    # Env only: plugin settings are easier for an agent to reach than the gateway's environment.
    dev = _bool(env.get("SENTROOK_DEV_ENDPOINTS"), False)

    def pick(key: str, var: str, default: str) -> Endpoint:
        return parse_endpoint(_str(cfg.get(key)) or _str(env.get(var)) or default, dev)

    return Endpoints(
        scan=pick("scan_url", "SENTROOK_SCAN_URL", DEFAULT_SCAN_URL),
        rookery=pick("rookery_url", "SENTROOK_ROOKERY_URL", DEFAULT_ROOKERY_URL),
        issuer=pick("oidc_issuer", "SENTROOK_OIDC_ISSUER", DEFAULT_OIDC_ISSUER),
        dev=dev,
    )


def _scope(raw: Any) -> str:
    """No scope means a standing grant. Any value other than exactly `session` or `persistent` reads
    as `session`, so a typo never widens relief."""
    if raw is None:
        return "persistent"
    return raw if raw in ("session", "persistent") else "session"


def _unsent(raw: Any) -> str | None:
    """Why a settings grant with this scope is never sent: a settings grant names no session to bind a
    session grant to, and an unknown scope reads as session."""
    if raw is None or raw == "persistent":
        return None
    if raw == "session":
        return "no session"
    typed = json.dumps(raw, ensure_ascii=False, separators=(",", ":"), default=str)
    return f"unknown scope {typed}"


def parse_grants(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for g in raw if isinstance(raw, list) else []:
        if not isinstance(g, dict) or not _str(g.get("kind")) or not _str(g.get("pattern")):
            continue
        kind, pattern = g["kind"].strip(), g["pattern"].strip()
        form = host_form(kind, pattern)
        grant: dict[str, Any] = {
            # as the grant command would store it: the host alone (one it refuses is sent as written)
            "kind": kind,
            "pattern": pattern if form.refusal else form.pattern,
            "scope": _scope(g.get("scope")),
        }
        if isinstance(g.get("allows"), list):
            grant["allows"] = _list(g["allows"])
        if _str(g.get("granted_at")):
            grant["granted_at"] = g["granted_at"].strip()
        out.append(grant)
    return out


def parse_config_grants(raw: Any) -> tuple[list[dict[str, Any]], dict[int, str]]:
    """The settings' grants, and why each one that is never sent is not (see `PluginConfig`). A destination or provider
    grant Sentrook would ignore as too broad (`grant_too_broad`) is kept in the list, so the others keep their numbers, and is
    never sent."""
    grants: list[dict[str, Any]] = []
    unsent: dict[int, str] = {}
    for g in raw if isinstance(raw, list) else []:
        parsed = parse_grants([g])
        if not parsed:
            continue
        too_broad = grant_too_broad(parsed[0]["kind"], parsed[0]["pattern"])
        # trusting a folder records what it holds, which only the grant command and the setup list do
        folder = parsed[0]["kind"] == "folder"
        if why := (
            TOO_BROAD if too_broad else FOLDER_BY_COMMAND if folder else _unsent(g.get("scope"))
        ):
            unsent[len(grants)] = why
        grants.append(parsed[0])
    return grants, unsent


def resolve_config(
    settings: dict[str, Any] | None, env: dict[str, str] | None = None
) -> PluginConfig:
    cfg = settings or {}
    env = dict(os.environ) if env is None else env
    state_dir = resolve_state_dir(env, cfg.get("state_dir"))
    mode = (_str(cfg.get("mode")) or _str(env.get("SENTROOK_MODE")) or "enforce").lower()
    review_at = _num(cfg.get("review_at", env.get("SENTROOK_REVIEW_AT")), DEFAULT_REVIEW_AT, 0, 100)
    block_at = max(
        review_at, _num(cfg.get("block_at", env.get("SENTROOK_BLOCK_AT")), DEFAULT_BLOCK_AT, 0, 101)
    )
    on_error = (
        _str(cfg.get("on_scan_error")) or _str(env.get("SENTROOK_ON_SCAN_ERROR")) or "review"
    ).lower()
    traffic = cfg.get("traffic_log") if isinstance(cfg.get("traffic_log"), dict) else {}
    traffic_path = _str(traffic.get("path")) or _str(env.get("SENTROOK_TRAFFIC_LOG"))
    grants, unsent = parse_config_grants(cfg.get("grants"))
    skill_review, skill_review_unknown = resolve_skill_review(
        cfg.get("skill_review"), env.get("SENTROOK_SKILL_REVIEW")
    )
    return PluginConfig(
        endpoints=resolve_endpoints(cfg, env),
        mode="observe" if mode == "observe" else "enforce",
        review_at=review_at,
        block_at=block_at,
        on_scan_error=on_error if on_error in ON_SCAN_ERROR else "review",
        timeout_ms=int(
            _num(
                cfg.get("timeout_ms", env.get("SENTROOK_SCAN_TIMEOUT_MS")),
                DEFAULT_SCAN_TIMEOUT_MS,
                1000,
            )
        ),
        state_dir=state_dir,
        traffic_log_enabled=_bool(
            traffic.get("enabled", env.get("SENTROOK_TRAFFIC_LOG_ENABLED")), True
        ),
        traffic_log_path=Path(traffic_path) if traffic_path else state_dir / "traffic.jsonl",
        traffic_log_max_bytes=int(
            _num(traffic.get("max_bytes"), DEFAULT_TRAFFIC_LOG_MAX_BYTES, 1024)
        ),
        history_limit=int(_num(cfg.get("history_limit"), DEFAULT_HISTORY_LIMIT, 1, 200)),
        input_cap_bytes=int(_num(cfg.get("input_cap_bytes"), DEFAULT_INPUT_CAP_BYTES, 1024)),
        history_args_cap_bytes=int(
            _num(cfg.get("history_args_cap_bytes"), DEFAULT_HISTORY_ARGS_CAP_BYTES, 256)
        ),
        packs=_list(cfg.get("packs")) or ["tier1"],
        attended_platforms=frozenset(
            p.lower()
            for p in _list(cfg.get("attended_platforms") or env.get("SENTROOK_ATTENDED_PLATFORMS"))
        ),
        skill_review=skill_review,
        skill_review_unknown=skill_review_unknown,
        grants=grants,
        unsent_grants=unsent,
        channel_bindings=_list(cfg.get("channel_bindings")),
        owner_channel=(
            _str(cfg.get("owner_channel")) or _str(env.get("SENTROOK_OWNER_CHANNEL")) or ""
        ).lower(),
        hide_tool_calls=_bool(cfg.get(HIDE_SETTING, env.get("SENTROOK_HIDE_TOOL_CALLS")), False),
        trusted_senders=cfg.get("trusted_senders") or env.get("SENTROOK_TRUSTED_SENDERS"),
        trusted_chats=cfg.get("trusted_chats") or env.get("SENTROOK_TRUSTED_CHATS"),
    )
