"""Feedback mode on Hermes: the counter for a plugin config (`feedback.py`), and what the weekly install profile
reads from the host. Names read here (chat platforms, MCP servers, skills) are filtered by `feedback.profile_of`
before anything is sent: only known chat platforms, and MCP server and skill names the server says are public and
widely used (asked by hash prefix, never by name), leave the machine."""

from __future__ import annotations

import json
import logging
import platform
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import grants, hold, owner_settings, trust
from .auth import get_scan_access_token, resolve_oidc_credentials
from .config import PluginConfig
from .feedback import Feedback
from .planir import PLUGIN_VERSION, hermes_version

logger = logging.getLogger(__name__)


def _skill_names(home: Path) -> list[str]:
    """Installed skills: each folder under `<home>/skills` holding a SKILL.md, by folder name (a category folder
    is looked into one level down)."""
    root = home / "skills"
    out: set[str] = set()
    try:
        for d in root.iterdir():
            if not d.is_dir() or d.name.startswith("."):
                continue
            if (d / "SKILL.md").is_file():
                out.add(d.name)
                continue
            for sub in d.iterdir():
                if sub.is_dir() and (sub / "SKILL.md").is_file():
                    out.add(sub.name)
    except OSError:
        pass
    return sorted(out)


def _cron_jobs(home: Path) -> int:
    try:
        data = json.loads((home / "cron" / "jobs.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    jobs = data.get("jobs") if isinstance(data, dict) else data
    return sum(1 for j in jobs or [] if isinstance(j, dict) and j.get("enabled", True) is not False)


def _kind(entry: Any) -> str:
    return (
        entry["kind"] if isinstance(entry, dict) and isinstance(entry.get("kind"), str) else "other"
    )


def inventory(cfg: PluginConfig, home: Path, host_cfg: dict[str, Any]) -> dict[str, Any]:
    data = grants.load(cfg.state_dir) or {}
    t = trust.of(cfg)
    mcp = host_cfg.get("mcp_servers")
    return {
        "host_version": hermes_version(),
        "os": platform.system().lower(),
        "mode": cfg.mode,
        "traffic_log": cfg.traffic_log_enabled,
        "chat_platforms": hold.connected_platforms(),
        "attended_platforms": sorted(owner_settings.attended_of(cfg)),
        "cron_jobs": _cron_jobs(home),
        "grants": [_kind(g) for g in data.get("grants") or []],
        "bindings": [_kind(b) for b in data.get("bindings") or []],
        "trusted": {"chats": len(t.chats), "users": len(t.senders)},
        "mcp_servers": sorted(mcp) if isinstance(mcp, dict) else [],
        "skills": _skill_names(home),
    }


def feedback_for(
    cfg: PluginConfig,
    settings: Callable[[], dict[str, Any]],
    env: dict[str, str],
    home: Path,
    host_cfg: Callable[[], dict[str, Any]],
) -> Feedback:
    """The counter for this config. Settings are read only for a token, the host config only for a profile."""

    def token() -> str:
        issuer = cfg.endpoints.issuer
        oidc = resolve_oidc_credentials(settings(), env, issuer.url) if issuer.ok else None
        if oidc is None:
            raise RuntimeError("not signed in")
        return get_scan_access_token(oidc)

    def notice_target_set() -> bool | None:
        try:
            return bool(owner_settings.notify_of(cfg).platform)
        except Exception:  # noqa: BLE001 - unreadable settings: not known
            return None

    def inv() -> dict[str, Any]:
        try:
            hc = host_cfg()
        except Exception:  # noqa: BLE001 - no host config: nothing named from it
            hc = {}
        return inventory(cfg, home, hc if isinstance(hc, dict) else {})

    return Feedback(
        cfg.state_dir,
        host="hermes",
        plugin_version=PLUGIN_VERSION,
        scan_url=lambda: cfg.endpoints.scan.url if cfg.endpoints.scan.ok else None,
        token=token,
        inventory=inv,
        notice_target_set=notice_target_set,
    )
