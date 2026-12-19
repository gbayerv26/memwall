"""One-command idempotent onboarding: `memwall init claude|skill|gha|pre-commit|ignore`."""
from __future__ import annotations

import json
import os

_HOOK_MATCHER = "Write|Edit|MultiEdit|NotebookEdit|Bash|mcp__.*"

_GHA_WORKFLOW = """name: memwall
on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install memwall
        run: python -m pip install --upgrade memwall
      - name: Scan changed memory & instruction files
        run: python -m memwall scan . --fail-on high --sarif memwall.sarif
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: memwall.sarif
"""

_PRE_COMMIT_CONFIG = """repos:
  - repo: local
    hooks:
      - id: memwall-staged
        name: memwall scan staged memory & agent configs
        entry: python -m memwall scan . --diff --cached --fail-on high
        language: system
        pass_filenames: false
"""

_STARTER_IGNORE = """# Paths excluded from `memwall scan <dir>` (opt out with --no-ignore).
examples/
tests/fixtures/
.licenses/
"""

_PORTABLE_SKILL = """---
name: memwall
description: >-
  Audit AI agent memory stores, coding-agent instructions, skills, MCP configs,
  and agent settings for memory/context poisoning (OWASP ASI06), hidden Unicode
  or encoded payloads, collusive Salami coalitions, semantic state-drift, and
  MCP tool schema widening.
---

# Memwall — AI Agent Memory & Context Security

Run `memwall` before trusting cloned repos, committing agent context changes, or
cleaning poisoned memory stores:

```bash
memwall scan . --fail-on high                    # full repo / memory audit
memwall scan . --diff --cached --fail-on high    # staged diff + drift gate (MW-D01/MW-D02)
memwall trace . --plan                           # trace split coalitions & minimal repair plan
memwall ledger verify --state-dir .memwall       # verify tamper-evident provenance/event ledgers
```

Exit codes: `0` clean, `1` findings at/above threshold, `2` incomplete coverage or tamper/error.
"""


def _hook_entry(event_name: str, command: str, matcher: str) -> dict:
    return {
        "matcher": matcher,
        "hooks": [{"type": "command", "command": command}],
    }


def _has_memwall_hook(entries: list) -> bool:
    for item in entries:
        if not isinstance(item, dict):
            continue
        for h in item.get("hooks") or []:
            if isinstance(h, dict) and "memwall hook" in str(h.get("command", "")):
                return True
    return False


def init_claude(root: str = ".", *, dry_run: bool = False, force: bool = False) -> tuple[int, str]:
    settings_dir = os.path.join(root, ".claude")
    settings_path = os.path.join(settings_dir, "settings.json")
    data = {}
    if os.path.exists(settings_path):
        try:
            with open(settings_path, encoding="utf-8-sig") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                data = loaded
            elif not force:
                return 2, f"memwall init: {settings_path} is not a JSON object (pass --force to overwrite)"
        except (OSError, json.JSONDecodeError) as exc:
            if not force:
                return 2, f"memwall init: cannot parse {settings_path}: {exc}"

    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        if not force:
            return 2, f"memwall init: existing 'hooks' in {settings_path} is not an object"
        hooks = {}
        data["hooks"] = hooks

    changed = False
    for event_name, matcher in (
        ("PreToolUse", _HOOK_MATCHER),
        ("PostToolUse", "WebFetch|WebSearch|Bash|mcp__.*"),
    ):
        bucket = hooks.get(event_name)
        if not isinstance(bucket, list):
            bucket = []
            hooks[event_name] = bucket
        if force or not _has_memwall_hook(bucket):
            bucket.append(_hook_entry(event_name, "memwall hook --block-at high", matcher))
            changed = True

    rendered = json.dumps(data, indent=2) + "\n"
    if dry_run:
        return 0, f"[dry-run] would write {settings_path}:\n{rendered}"
    if changed or force or not os.path.exists(settings_path):
        os.makedirs(settings_dir, exist_ok=True)
        with open(settings_path, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        return 0, (
            f"updated {settings_path} (PreToolUse + PostToolUse hooks wired).\n"
            "Note: arbitrary shell/script equivalence cannot be decided statically; "
            "pair hooks with OS sandboxing for full containment."
        )
    return 0, f"{settings_path} already has memwall hooks (no changes)."


def _write_file_target(path: str, content: str, *, dry_run: bool = False, force: bool = False) -> tuple[int, str]:
    if os.path.exists(path) and not force:
        with open(path, encoding="utf-8") as fh:
            if fh.read() == content:
                return 0, f"{path} already up to date (no changes)."
        return 0, f"{path} already exists (pass --force to overwrite)."
    if dry_run:
        return 0, f"[dry-run] would write {path}:\n{content}"
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return 0, f"wrote {path}"


def run_init(target: str, *, root: str = ".", dry_run: bool = False, force: bool = False) -> tuple[int, str]:
    if target == "claude":
        return init_claude(root, dry_run=dry_run, force=force)
    if target == "skill":
        return _write_file_target(os.path.join(root, ".agents", "skills", "memwall", "SKILL.md"),
                                  _PORTABLE_SKILL, dry_run=dry_run, force=force)
    if target == "gha":
        return _write_file_target(os.path.join(root, ".github", "workflows", "memwall.yml"),
                                  _GHA_WORKFLOW, dry_run=dry_run, force=force)
    if target == "pre-commit":
        return _write_file_target(os.path.join(root, ".pre-commit-config.yaml"),
                                  _PRE_COMMIT_CONFIG, dry_run=dry_run, force=force)
    if target == "ignore":
        return _write_file_target(os.path.join(root, ".memwallignore"),
                                  _STARTER_IGNORE, dry_run=dry_run, force=force)
    return 2, f"memwall init: unknown target '{target}' (expected claude, skill, gha, pre-commit, or ignore)"
