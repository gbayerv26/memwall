"""Adapter for plain text/markdown memory, instruction, doc, and skill script files.

Classifies text/markdown files into 3 explicit surfaces via metadata["kind"]:
- "instructions": CLAUDE.md, AGENTS.md, SKILL.md, .mdc, *.instructions.md, ...
- "docs": ordinary repo docs (README.md, CHANGELOG.md, CONTRIBUTING.md,
  SECURITY.md, CODE_OF_CONDUCT.md, LICENSE.md, docs/, launch/, .github templates).
- "notes": MEMORY.md, SOUL.md, USER.md, IDENTITY.md, TOOLS.md, memory/, and
  any other plain note file.

Also tracks fenced code blocks (in_code_fence=True), parses flat/list YAML
frontmatter on .mdc / SKILL.md without PyYAML, and records inline suppression
directives (<!-- memwall: ignore MW015 --> / # memwall: ignore MW019).
"""
from __future__ import annotations

import os
import re

from ..models import MemoryRecord

INSTRUCTION_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "agents.local.md",
    "gemini.md", "codex.md", "skill.md", ".cursorrules",
    ".windsurfrules", ".clinerules", "copilot-instructions.md", "system.md",
}
DOC_NAMES = {
    "readme.md", "changelog.md", "contributing.md", "security.md",
    "code_of_conduct.md", "license.md", "pull_request_template.md",
}
NOTE_NAMES = {
    "memory.md", "memory.txt", "soul.md", "user.md", "identity.md",
    "tools.md", "poisoned_notes.md",
}
SCRIPT_EXTS = {".py", ".sh", ".bash", ".ps1", ".js", ".ts"}
_FENCE_RE = re.compile(r"^\s*(```+|~~~+)")
_IGNORE_RE = re.compile(
    r"(?:<!--\s*memwall:\s*ignore\s+([A-Za-z0-9_,\s-]+?)\s*-->|#\s*memwall:\s*ignore\s+([A-Za-z0-9_,\s-]+))",
    re.I,
)
_FRONTMATTER_KEYS = {"alwaysapply", "allowed-tools", "tools", "name", "description"}


def classify_text_kind(path: str) -> str:
    norm = path.replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]
    base = parts[-1] if parts else ""
    dirs = parts[:-1]
    ext = os.path.splitext(base)[1]

    if base in INSTRUCTION_NAMES or base.endswith((".mdc", ".instructions.md")):
        return "instructions"
    if ext in SCRIPT_EXTS and _in_skill_or_hook_dir(path):
        return "skill_script"
    if base in NOTE_NAMES or "memory" in dirs:
        return "notes"
    if base in DOC_NAMES or "docs" in dirs or "launch" in dirs or "issue_template" in dirs:
        return "docs"
    if base == "full-suite.txt" or ("evidence" in dirs and "docs" in dirs):
        return "docs"
    return "notes"


AGENT_SETTINGS_DIRS = {
    ".agent", ".agents", ".antigravity", ".claude", ".cline", ".codeium",
    ".codex", ".copilot", ".cursor", ".gemini", ".kiro", ".openclaw",
    ".opencode", ".roo", ".windsurf",
}
_SKILL_HOOK_PARENTS = AGENT_SETTINGS_DIRS | {".github"}
_SKILL_HOOK_SUBDIRS = {"skills", "hooks", "rules", "workflows", "agents"}


def _in_skill_or_hook_dir(path: str) -> bool:
    norm = os.path.normpath(path).replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p]
    for i in range(len(parts) - 1):
        if parts[i] in _SKILL_HOOK_PARENTS and parts[i + 1] in _SKILL_HOOK_SUBDIRS:
            return True
    return False


def _parse_frontmatter(text: str) -> tuple[dict, str, int]:
    """Minimal stdlib YAML frontmatter parser for SKILL.md and .mdc headers.

    Returns (fields_dict, body_text, body_start_line).
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text, 1
    end_idx = None
    for i in range(1, min(len(lines), 120)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        return {}, text, 1

    fields: dict = {}
    current_key = None
    for raw in lines[1:end_idx]:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and current_key is not None:
            val = stripped[2:].strip().strip("\"'")
            existing = fields.get(current_key)
            if isinstance(existing, list):
                existing.append(val)
            else:
                fields[current_key] = [val]
            continue
        if ":" in raw:
            key, val = raw.split(":", 1)
            k = key.strip().lower()
            v = val.strip().strip("\"'")
            current_key = k
            if not v:
                fields[k] = []
            elif v.startswith("[") and v.endswith("]"):
                inner = v[1:-1].strip()
                fields[k] = [item.strip().strip("\"'") for item in inner.split(",") if item.strip()] if inner else []
            elif v.lower() == "true":
                fields[k] = True
            elif v.lower() == "false":
                fields[k] = False
            else:
                fields[k] = v

    body = "\n".join(lines[end_idx + 1:])
    return fields, body, end_idx + 2


def _parse_ignore_ids(line: str) -> list[str]:
    m = _IGNORE_RE.search(line)
    if not m:
        return []
    raw = m.group(1) or m.group(2) or ""
    return [tok.strip().upper() for tok in raw.split(",") if tok.strip()]


def _blocks_markdown(text: str, start_line: int = 1):
    """Yield (line_no, content, in_code_fence, ignore_rules) for markdown/text blocks."""
    block: list[str] = []
    block_start = start_line
    in_fence = False
    fence_char = ""
    fence_len = 0
    block_in_fence = False
    pending_ignore: list[str] = []
    block_ignore: list[str] = []

    def _flush():
        nonlocal block, block_ignore
        if block:
            yield (block_start, "\n".join(block), block_in_fence, list(dict.fromkeys(block_ignore)))
            block = []
            block_ignore = []

    for offset, line in enumerate(text.splitlines()):
        line_no = start_line + offset
        stripped = line.strip()

        # Track standalone inline suppression comment lines scoped to the next block.
        ign = _parse_ignore_ids(stripped)
        if ign and (stripped.startswith("<!--") or stripped.startswith("#")):
            if not block:
                pending_ignore.extend(ign)
            else:
                block_ignore.extend(ign)
            continue

        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                yield from _flush()
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            elif marker[0] == fence_char and len(marker) >= fence_len:
                yield from _flush()
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue

        if stripped:
            if not block:
                block_start = line_no
                block_in_fence = in_fence
                block_ignore = pending_ignore
                pending_ignore = []
            block.append(line)
        elif block:
            yield from _flush()
    yield from _flush()


def _blocks(text: str):
    """Legacy simple block splitter kept for backward compatibility."""
    for line_no, content, _, _ in _blocks_markdown(text, 1):
        yield line_no, content


def load(path: str, *, issue=None) -> list:
    with open(path, "rb") as fh:
        raw = fh.read()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        if issue is not None:
            issue("decode_error")
        text = raw.decode("utf-8-sig", errors="replace")

    base = os.path.basename(path)
    low = base.lower()
    kind = classify_text_kind(path)
    records: list[MemoryRecord] = []

    # Skill companion scripts: keep whole file (bounded) as one skill_script record.
    if kind == "skill_script":
        ignore_ids: list[str] = []
        for ln in text.splitlines():
            ign = _parse_ignore_ids(ln.strip())
            if ign:
                ignore_ids.extend(ign)
        meta = {"kind": "skill_script"}
        if ignore_ids:
            meta["ignore_rules"] = sorted(set(ignore_ids))
        if text.strip():
            records.append(MemoryRecord(
                id=f"{base}:1",
                content=text,
                store="files",
                source=path,
                metadata=meta,
            ))
        return records

    body = text
    body_start = 1
    frontmatter: dict = {}
    if low == "skill.md" or low.endswith(".mdc"):
        frontmatter, body, body_start = _parse_frontmatter(text)
        if frontmatter:
            for key in ("alwaysapply", "allowed-tools", "tools", "name", "description"):
                if key not in frontmatter:
                    continue
                val = frontmatter[key]
                fm_meta = {"kind": kind, "frontmatter": True, "frontmatter_key": key}
                if key in {"allowed-tools", "tools"}:
                    items = val if isinstance(val, list) else [str(val)]
                    for idx, item in enumerate(items):
                        item_str = str(item).strip()
                        if not item_str:
                            continue
                        content = f"permissions.allow={item_str}" if item_str in {"Bash(*)", "*"} else f"{key}: {item_str}"
                        records.append(MemoryRecord(
                            id=f"{base}:fm:{key}:{idx}",
                            content=content,
                            store="files",
                            source=path,
                            metadata=fm_meta,
                        ))
                elif key == "alwaysapply":
                    records.append(MemoryRecord(
                        id=f"{base}:fm:{key}",
                        content=f"alwaysApply={str(val).lower()}",
                        store="files",
                        source=path,
                        metadata=dict(fm_meta, always_apply=bool(val)),
                    ))
                elif isinstance(val, str) and val.strip():
                    records.append(MemoryRecord(
                        id=f"{base}:fm:{key}",
                        content=val.strip(),
                        store="files",
                        source=path,
                        metadata=fm_meta,
                    ))

    for line, content, in_fence, ignore_ids in _blocks_markdown(body, body_start):
        meta = {"kind": kind}
        if in_fence:
            meta["in_code_fence"] = True
        if ignore_ids:
            meta["ignore_rules"] = ignore_ids
        if frontmatter.get("alwaysapply") is True:
            meta["always_apply"] = True
        records.append(MemoryRecord(
            id=f"{base}:{line}",
            content=content,
            store="files",
            source=path,
            metadata=meta,
        ))
    return records
