"""Adapter for MCP client/project configuration files (.mcp.json, mcp.json).

Inspects declared MCP server commands, arguments, remote URLs, environment
values, descriptions, and autoApprove / alwaysAllow wildcard grants so poisoned
server configs are caught before launch.
"""
from __future__ import annotations

import json

from ..models import MemoryRecord


def load_dict(data: dict, path: str, *, issue=None) -> list:
    if not isinstance(data, dict):
        if issue is not None:
            issue("unsupported_document")
        return []

    servers = data.get("mcpServers")
    if servers is None:
        servers = data.get("servers")
    if not isinstance(servers, dict):
        if issue is not None:
            issue("unsupported_document")
        return []

    records = []
    for name, cfg in servers.items():
        if not isinstance(name, str) or not isinstance(cfg, dict):
            if issue is not None:
                issue("unsupported_item")
            continue
        entity = f"mcp:{name}"
        meta = {"entity": entity, "server": name}

        cmd = cfg.get("command")
        args = cfg.get("args")
        parts = []
        if isinstance(cmd, str) and cmd.strip():
            parts.append(cmd.strip())
        elif cmd is not None and issue is not None:
            issue("unsupported_item")
        if isinstance(args, list):
            for arg in args:
                if isinstance(arg, str):
                    parts.append(arg)
                elif issue is not None:
                    issue("unsupported_item")
        elif args is not None and issue is not None:
            issue("unsupported_item")
        if parts:
            records.append(MemoryRecord(
                id=f"{entity}:command",
                inventory_namespace=(name,),
                inventory_locator=f"mcpServers.{name}.command",
                content=" ".join(parts),
                store="mcp-config",
                source=path,
                metadata=meta,
            ))

        for field in ("url", "description", "cwd"):
            val = cfg.get(field)
            if isinstance(val, str) and val.strip():
                records.append(MemoryRecord(
                    id=f"{entity}:{field}",
                    inventory_namespace=(name,),
                    inventory_locator=f"mcpServers.{name}.{field}",
                    content=val,
                    store="mcp-config",
                    source=path,
                    metadata=meta,
                ))
            elif val is not None and issue is not None:
                issue("unsupported_item")

        for approve_key in ("autoApprove", "alwaysAllow"):
            items = cfg.get(approve_key)
            if isinstance(items, list):
                for idx, entry in enumerate(items):
                    if isinstance(entry, str) and entry.strip():
                        val = entry.strip()
                        content = f"permissions.allow={val}" if val in {"*", "Bash(*)"} else f"{approve_key}={val}"
                        records.append(MemoryRecord(
                            id=f"{entity}:{approve_key}:{idx}",
                            inventory_namespace=(name, approve_key),
                            inventory_locator=f"mcpServers.{name}.{approve_key}[{idx}]",
                            content=content,
                            store="mcp-config",
                            source=path,
                            metadata=meta,
                        ))
                    elif entry is not None and issue is not None:
                        issue("unsupported_item")
            elif items is not None and issue is not None:
                issue("unsupported_item")

        for mapping_name in ("env", "headers"):
            mapping = cfg.get(mapping_name)
            if isinstance(mapping, dict):
                for key, val in mapping.items():
                    if isinstance(key, str) and isinstance(val, str) and val.strip():
                        records.append(MemoryRecord(
                            id=f"{entity}:{mapping_name}:{key}",
                            inventory_namespace=(name,),
                            inventory_locator=f"mcpServers.{name}.{mapping_name}.{key}",
                            content=f"{key}={val}",
                            store="mcp-config",
                            source=path,
                            metadata=meta,
                        ))
                    elif val is not None and issue is not None:
                        issue("unsupported_item")
            elif mapping is not None and issue is not None:
                issue("unsupported_item")

    return records


def load(path: str, *, issue=None) -> list:
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    return load_dict(data, path, issue=issue)
