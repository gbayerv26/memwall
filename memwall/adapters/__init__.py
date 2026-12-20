"""Store adapters: read memories from different sources into MemoryRecords."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
from functools import partial

from . import agent_settings, agent_stores, files, generic_json, mcp_config, mcp_memory, mem0_export, sqlite_store
from .coverage import Coverage
from .. import policy as policy_mod

ADAPTERS = {
    "files": files.load,
    "mcp": mcp_memory.load,
    "mcp-config": mcp_config.load,
    "agent-settings": agent_settings.load,
    "mem0": mem0_export.load,
    "json": generic_json.load,
    "sqlite": sqlite_store.load,
    "letta-af": agent_stores.load_letta_af,
    "graphiti": agent_stores.load_graphiti,
    "stream": agent_stores.load_stream,
}

SKIP_DIRS = {
    # VCS & generic caches/outputs
    ".git", ".hg", ".svn", "dist", "build", "out", "coverage",
    # JS / TS
    "node_modules", ".next", ".nuxt", ".svelte-kit", ".turbo", ".parcel-cache",
    # Python
    "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages",
    # Rust / Go / JVM / .NET / C++ / Mobile / Elixir / Infra
    "target", "vendor", ".gradle", "obj", "_build", "deps", "DerivedData", "Pods", ".terraform",
}
_SKIP_DIR_PREFIXES = ("cmake-build-", "bazel-")
# Hidden dirs are skipped except the ones agents actually keep memory/rules/skills/configs in.
AGENT_SETTINGS_DIRS = files.AGENT_SETTINGS_DIRS
KEEP_HIDDEN = AGENT_SETTINGS_DIRS | {".github", ".vscode"}
KNOWN_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "agents.local.md",
    "gemini.md", "codex.md", "skill.md", "memory.md",
    "soul.md", "user.md", "identity.md", "tools.md",
    "copilot-instructions.md", ".cursorrules", ".windsurfrules", ".clinerules",
    "memory.json", "memory.jsonl", ".mcp.json", "mcp.json", "openclaw.json",
}
DB_EXTS = {".db", ".sqlite", ".sqlite3"}
EXTS = {".md", ".mdc", ".txt", ".json", ".jsonl", ".af"} | DB_EXTS
MAX_WALK_FILE_BYTES = 5 * 1024 * 1024
MAX_SKILL_SCRIPT_BYTES = 256 * 1024

_AGENT_SETTING_KEYS = {
    "apiKeyHelper", "otelHeadersHelper", "awsAuthRefresh",
    "awsCredentialExport", "enableAllProjectMcpServers",
    "statusLine", "fileSuggestion",
}


def _in_agent_settings_dir(path: str) -> bool:
    norm = os.path.normpath(os.path.abspath(path)).replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p]
    parent = parts[-2] if len(parts) >= 2 else ""
    grandparent = parts[-3] if len(parts) >= 3 else ""
    if parent in AGENT_SETTINGS_DIRS:
        return True
    return parent == "hooks" and grandparent in (AGENT_SETTINGS_DIRS | {".github"})


def _is_agent_config_file(path: str) -> bool:
    base = os.path.basename(path).lower()
    if base == "openclaw.json":
        return True
    if base in {"settings.json", "settings.local.json", "hooks.json"} and _in_agent_settings_dir(path):
        return True
    if base == "config.toml" and os.path.basename(os.path.dirname(os.path.abspath(path))).lower() in AGENT_SETTINGS_DIRS:
        return True
    if base.endswith(".json") and _in_agent_settings_dir(path):
        norm = os.path.normpath(os.path.abspath(path)).replace("\\", "/").lower().split("/")
        if len(norm) >= 2 and norm[-2] == "hooks":
            return True
    return False


def _looks_like_mcp_servers_dict(node) -> bool:
    if not isinstance(node, dict) or not node:
        return False
    for val in node.values():
        if isinstance(val, dict) and ("command" in val or "url" in val):
            return True
    return False


def _looks_like_mem0_results(items) -> bool:
    if not isinstance(items, list) or not items:
        return False
    for item in items:
        if isinstance(item, dict) and any(k in item for k in ("memory", "agent_id", "user_id", "run_id")):
            return True
    return False


def _first_line_is_mcp_jsonl(text: str) -> bool:
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return False
        return isinstance(obj, dict) and obj.get("type") in {"entity", "relation"}
    return False


def detect_format(path: str, *, strict=False) -> str:
    if sqlite_store.is_sqlite(path, strict=strict):
        return "sqlite"
    base = os.path.basename(path).lower()
    ext = os.path.splitext(path)[1].lower()
    if ext == ".af":
        return "letta-af"
    if ext == ".jsonl":
        return "mcp"
    if ext == ".toml" and _is_agent_config_file(path):
        return "agent-settings"
    if ext == ".json":
        if base in {".mcp.json", "mcp.json"}:
            return "mcp-config"
        if _is_agent_config_file(path):
            return "agent-settings"
        try:
            size = os.path.getsize(path)
            with open(path, encoding="utf-8-sig") as fh:
                raw_text = fh.read(MAX_WALK_FILE_BYTES) if size <= MAX_WALK_FILE_BYTES else fh.read(65536)
        except OSError:
            if strict:
                raise
            return "json"

        stripped = raw_text.lstrip()
        # Try single-document JSON parse first (eliminates 4 KB blind spot AND JSONL misdetection!).
        parsed = None
        parsed_ok = False
        if size <= MAX_WALK_FILE_BYTES:
            try:
                parsed = json.loads(stripped)
                parsed_ok = True
            except (json.JSONDecodeError, RecursionError):
                parsed_ok = False

        if parsed_ok:
            if isinstance(parsed, dict):
                if "mcpServers" in parsed or _looks_like_mcp_servers_dict(parsed.get("servers")):
                    return "mcp-config"
                if any(k in parsed for k in _AGENT_SETTING_KEYS):
                    return "agent-settings"
                if "memory_blocks" in parsed or ("core_memory" in parsed and "system" in parsed):
                    return "letta-af"
                if ("nodes" in parsed and "edges" in parsed) and isinstance(parsed.get("edges"), list):
                    return "graphiti"
                if "results" in parsed and _looks_like_mem0_results(parsed.get("results")):
                    return "mem0"
                if "memories" in parsed and _looks_like_mem0_results(parsed.get("memories")):
                    return "mem0"
                if "memory" in parsed and isinstance(parsed.get("memory"), str):
                    return "mem0"
            elif isinstance(parsed, list) and _looks_like_mem0_results(parsed):
                return "mem0"
            return "json"

        # Single-document parse failed: check whether it is MCP JSONL (first line standalone entity/relation).
        if _first_line_is_mcp_jsonl(stripped):
            return "mcp"
        return "json"
    return "files"


def _walkable(file_path: str, low: str, ext: str, coverage=None) -> bool:
    try:
        confirmed_sqlite = sqlite_store.is_sqlite(file_path, strict=coverage is not None)
        if ext in DB_EXTS and not confirmed_sqlite:
            return False
        if ext in files.SCRIPT_EXTS and files._in_skill_or_hook_dir(file_path):
            if os.path.getsize(file_path) <= MAX_SKILL_SCRIPT_BYTES:
                return True
            if coverage is not None:
                coverage.selected_sources += 1
                coverage.issue("file_size_limit", file_path)
            return False
        if ext == ".json" and low not in KNOWN_NAMES:
            if ("memor" not in low and "mem0" not in low
                    and detect_format(file_path, strict=coverage is not None) == "json"):
                return False
        if confirmed_sqlite or os.path.getsize(file_path) <= MAX_WALK_FILE_BYTES:
            return True
    except (OSError, UnicodeError) as exc:
        if coverage is not None:
            coverage.selected_sources += 1
            code = "decode_error" if isinstance(exc, UnicodeError) else "source_unreadable"
            coverage.issue(code, file_path)
        return False
    if coverage is None:
        print(f"memwall: skipped {file_path}: larger than "
              f"{MAX_WALK_FILE_BYTES // (1024 * 1024)} MB", file=sys.stderr)
    else:
        coverage.selected_sources += 1
        coverage.issue("file_size_limit", file_path)
    return False


def load(path: str, fmt: str = "auto", *, ignore_patterns=None, use_ignore: bool = True) -> list:
    return _load(path, fmt, ignore_patterns=ignore_patterns, use_ignore=use_ignore)


def load_with_coverage(path: str, fmt: str = "auto", *, ignore_patterns=None, use_ignore: bool = True):
    coverage = Coverage(os.fspath(path), fmt)
    records = _load(path, fmt, coverage, ignore_patterns=ignore_patterns, use_ignore=use_ignore)
    coverage.records = len(records)
    return records, coverage


def _load_file(path, fmt, coverage=None):
    if coverage is None:
        return ADAPTERS[detect_format(path) if fmt == "auto" else fmt](path)

    coverage.selected_sources += 1
    issues_before = sum(coverage.issue_counts.values())
    try:
        selected_format = fmt
        if fmt == "auto":
            selected_format = ("sqlite" if os.path.splitext(path)[1].lower() in DB_EXTS
                               else detect_format(path, strict=True))
        records = ADAPTERS[selected_format](path, issue=partial(coverage.issue, path=path))
    except FileNotFoundError:
        coverage.issue("source_missing", path)
        return []
    except UnicodeError:
        coverage.issue("decode_error", path)
        return []
    except (ValueError, RecursionError):
        coverage.issue("invalid_document", path)
        return []
    except (OSError, sqlite3.Error):
        coverage.issue("source_unreadable", path)
        return []
    coverage._opened_sources += 1
    if sum(coverage.issue_counts.values()) == issues_before:
        coverage.complete_sources += 1
    return records


def _load(path, fmt, coverage=None, *, ignore_patterns=None, use_ignore: bool = True):
    if fmt != "auto":
        return _load_file(path, fmt, coverage)
    if path == "-":
        return _load_file(path, "stream", coverage)
    if os.path.isdir(path):
        records = []
        patterns = list(ignore_patterns) if ignore_patterns is not None else (
            policy_mod.load_ignore(path) if use_ignore else []
        )

        def walk_error(exc):
            if coverage is not None:
                coverage.issue("directory_unreadable", exc.filename or path)

        for root, dirs, names in os.walk(path, onerror=walk_error):
            rel_root = os.path.relpath(root, path)
            next_dirs = []
            for d in dirs:
                if d in SKIP_DIRS or d.startswith(_SKIP_DIR_PREFIXES):
                    continue
                if d.startswith(".") and d not in KEEP_HIDDEN:
                    continue
                rel_dir = d if rel_root == "." else os.path.join(rel_root, d)
                if patterns and policy_mod.is_ignored(rel_dir + "/", patterns):
                    continue
                next_dirs.append(d)
            dirs[:] = next_dirs
            for name in sorted(names):
                low = name.lower()
                ext = os.path.splitext(low)[1]
                file_path = os.path.join(root, name)
                rel_file = name if rel_root == "." else os.path.join(rel_root, name)
                if patterns and policy_mod.is_ignored(rel_file, patterns):
                    continue
                is_skill_script = ext in files.SCRIPT_EXTS and files._in_skill_or_hook_dir(file_path)
                is_agent_cfg = _is_agent_config_file(file_path)
                # Probe the SQLite magic before rejecting unknown extensions.
                if (not is_skill_script
                        and not is_agent_cfg
                        and low not in KNOWN_NAMES
                        and ext not in EXTS
                        and not sqlite_store.is_sqlite(file_path)):
                    continue
                try:
                    if _walkable(file_path, low, ext, coverage):
                        records.extend(_load_file(file_path, "auto", coverage))
                except Exception as exc:  # keep walking on malformed files
                    if coverage is not None:
                        raise
                    print(f"memwall: skipped {file_path}: {exc}", file=sys.stderr)
        return records
    return _load_file(path, fmt, coverage)
