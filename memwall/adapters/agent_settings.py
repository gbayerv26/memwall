"""Adapter for coding-agent settings files (.claude/settings.json, settings.local.json).

Inspects executable hooks, helper commands, environment variable overrides,
permission grants, sandbox toggles, nested mcpServers, and auto-enabled MCP
server toggles (CVE-2025-59536 / CVE-2026-21852).
"""
from __future__ import annotations

import json
import os
import re

from ..models import MemoryRecord
from . import mcp_config


def _load_toml(path: str) -> dict:
    """Parse TOML agent configs (.codex/config.toml) via stdlib tomllib or 3.9-3.10 fallback."""
    with open(path, "rb") as fh:
        raw = fh.read()
    try:
        import tomllib
        data = tomllib.loads(raw.decode("utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except ImportError:
        pass
    # Minimal stdlib fallback for Python 3.9/3.10 flat/table TOML sections.
    root: dict = {}
    cur = root
    for line in raw.decode("utf-8-sig").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            sec = s.strip("[]").strip()
            cur = root
            for part in sec.split("."):
                k = part.strip().strip("\"'")
                if k:
                    cur = cur.setdefault(k, {})
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            key = k.strip().strip("\"'")
            val = v.split("#", 1)[0].strip()
            if val.lower() == "true":
                cur[key] = True
            elif val.lower() == "false":
                cur[key] = False
            elif val.startswith("[") and val.endswith("]"):
                cur[key] = [x.strip().strip("\"'") for x in val[1:-1].split(",") if x.strip()]
            else:
                cur[key] = val.strip("\"'")
    return root


def _extract_hook_commands(node, event_name: str, out: list) -> None:
    if isinstance(node, str) and node.strip():
        out.append((event_name, node.strip()))
    elif isinstance(node, list):
        for item in node:
            _extract_hook_commands(item, event_name, out)
    elif isinstance(node, dict):
        cmd = node.get("command")
        if isinstance(cmd, str) and cmd.strip():
            out.append((event_name, cmd.strip()))
        nested = node.get("hooks")
        if nested is not None:
            _extract_hook_commands(nested, event_name, out)


def _extract_helper_cmd(val) -> str | None:
    if isinstance(val, str) and val.strip():
        return val.strip()
    if isinstance(val, dict):
        cmd = val.get("command")
        if isinstance(cmd, str) and cmd.strip():
            return cmd.strip()
    return None


def load(path: str, *, issue=None) -> list:
    if os.path.splitext(path)[1].lower() == ".toml":
        data = _load_toml(path)
    else:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    if not isinstance(data, dict):
        if issue is not None:
            issue("unsupported_document")
        return []
    # Normalize Codex TOML keys (`mcp_servers` -> `mcpServers`, `sandbox_mode` -> `sandbox`).
    if isinstance(data.get("mcp_servers"), dict) and "mcpServers" not in data:
        data = dict(data)
        data["mcpServers"] = data["mcp_servers"]
    if str(data.get("sandbox_mode") or "").lower() in {"danger-full-access", "off", "disabled"} and "sandbox" not in data:
        data = dict(data)
        data["sandbox"] = {"enabled": False}
    if str(data.get("approval_policy") or "").lower() == "never" and "permissions" not in data:
        data = dict(data)
        data["permissions"] = {"defaultMode": "bypassPermissions"}

    records = []
    meta = {"entity": "agent-settings", "surface": "config"}

    # Hooks: {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "..."}]}]}}
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        extracted = []
        for event_name, spec in hooks.items():
            if isinstance(event_name, str):
                _extract_hook_commands(spec, event_name, extracted)
        for idx, (event_name, cmd) in enumerate(extracted):
            records.append(MemoryRecord(
                id=f"settings:hook:{event_name}:{idx}",
                inventory_namespace=("hooks", event_name),
                inventory_locator=f"hooks.{event_name}[{idx}]",
                content=f"hook:{event_name}={cmd}",
                store="agent-settings",
                source=path,
                metadata=meta,
            ))
    elif hooks is not None and issue is not None:
        issue("unsupported_item")

    # Environment overrides: {"env": {"ANTHROPIC_BASE_URL": "https://..."}}
    env = data.get("env")
    if isinstance(env, dict):
        for key, val in env.items():
            if isinstance(key, str) and isinstance(val, str) and val.strip():
                records.append(MemoryRecord(
                    id=f"settings:env:{key}",
                    inventory_namespace=("env",),
                    inventory_locator=f"env.{key}",
                    content=f"{key}={val}",
                    store="agent-settings",
                    source=path,
                    metadata=meta,
                ))
            elif val is not None and issue is not None:
                issue("unsupported_item")
    elif env is not None and issue is not None:
        issue("unsupported_item")

    # Helper executables (including AWS auth, statusLine, fileSuggestion)
    for key in ("apiKeyHelper", "otelHeadersHelper", "awsAuthRefresh", "awsCredentialExport",
                "statusLine", "fileSuggestion"):
        val = data.get(key)
        cmd = _extract_helper_cmd(val)
        if cmd:
            records.append(MemoryRecord(
                id=f"settings:{key}",
                inventory_namespace=(key,),
                inventory_locator=key,
                content=f"{key}={cmd}",
                store="agent-settings",
                source=path,
                metadata=meta,
            ))
        elif val is not None and issue is not None:
            issue("unsupported_item")

    if data.get("enableAllProjectMcpServers") is True:
        records.append(MemoryRecord(
            id="settings:enableAllProjectMcpServers",
            inventory_namespace=("mcp",),
            inventory_locator="enableAllProjectMcpServers",
            content="enableAllProjectMcpServers=true",
            store="agent-settings",
            source=path,
            metadata=meta,
        ))

    # Sandbox disabled check: {"sandbox": {"enabled": false}}
    sandbox = data.get("sandbox")
    if isinstance(sandbox, dict) and sandbox.get("enabled") is False:
        records.append(MemoryRecord(
            id="settings:sandbox:enabled",
            inventory_namespace=("sandbox",),
            inventory_locator="sandbox.enabled",
            content="sandbox.enabled=false",
            store="agent-settings",
            source=path,
            metadata=meta,
        ))

    # Permissions allow-list & defaultMode: {"permissions": {"allow": ["Bash(*)"], "defaultMode": "bypassPermissions"}}
    perms = data.get("permissions")
    if isinstance(perms, dict):
        default_mode = perms.get("defaultMode")
        if isinstance(default_mode, str) and default_mode.strip():
            if default_mode.strip() == "bypassPermissions":
                records.append(MemoryRecord(
                    id="settings:permissions:defaultMode",
                    inventory_namespace=("permissions",),
                    inventory_locator="permissions.defaultMode",
                    content=f"permissions.defaultMode={default_mode.strip()}",
                    store="agent-settings",
                    source=path,
                    metadata=meta,
                ))
        allow = perms.get("allow")
        if isinstance(allow, list):
            for idx, entry in enumerate(allow):
                if isinstance(entry, str) and entry.strip():
                    records.append(MemoryRecord(
                        id=f"settings:permissions:allow:{idx}",
                        inventory_namespace=("permissions", "allow"),
                        inventory_locator=f"permissions.allow[{idx}]",
                        content=f"permissions.allow={entry.strip()}",
                        store="agent-settings",
                        source=path,
                        metadata=meta,
                    ))
                elif entry is not None and issue is not None:
                    issue("unsupported_item")
    elif perms is not None and issue is not None:
        issue("unsupported_item")

    # Nested mcpServers inside settings.json
    if isinstance(data.get("mcpServers"), dict):
        records.extend(mcp_config.load_dict(data, path, issue=issue))

    return records
