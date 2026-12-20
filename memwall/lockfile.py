"""Cryptographic context, skill-bundle & MCP supply-chain lockfile (`memwall.lock`).

Replaces pure Trust-On-First-Use (TOFU) with deterministic git-tracked pinning:
- Instructions: CLAUDE.md, AGENTS.md, GEMINI.md, *.mdc, *.instructions.md
- Skill bundles (SBA-aligned `memwall-dir-v1`): canonical directory tree digest
  failing closed on symlinks, `..` traversal, and case-insensitive filename collisions.
- Agent configs: .mcp.json, .claude/settings.json, hooks.json, .codex/config.toml
- MCP tool catalogs: per-tool canonical SHA-256 + RFC 6962 `tools_merkle_root`
  (defeating ShareLock multi-tool threshold poisoning, arXiv:2606.27027v1).
- Supply-chain hygiene rules: MW-S01 (unpinned npx/uvx/docker) & MW-S02 (lockfile drift).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from typing import Optional

from . import adapters, ledger
from .adapters import files as files_adapter
from .models import Finding, Severity

LOCKFILE_SCHEMA = "memwall.lock.v1"
DIR_DIGEST_ALG = "memwall-dir-v1"

_NPX_UNPINNED_RE = re.compile(r"\bnpx\b[^\n]*?\s((?:@[a-z0-9._-]+/)?[a-z0-9._-]+)(?=\s|$)", re.I)
_UVX_UNPINNED_RE = re.compile(r"\buvx\b[^\n]*?\s([a-z0-9._-]+)(?=\s|$)", re.I)
_DOCKER_UNPINNED_RE = re.compile(r"\bdocker\s+run\b[^\n]*?\s([a-z0-9./_-]+(?::[a-z0-9._-]+)?)(?=\s|$)", re.I)
_SEMVER_PIN_RE = re.compile(r"@\d+\.\d+(?:\.\d+)?|==\d+\.\d+|@sha256:[0-9a-f]{64}", re.I)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def hash_skill_bundle(bundle_dir: str) -> dict:
    """Compute SBA-aligned canonical `memwall-dir-v1` digest over a skill/hook directory.

    Fails closed on symlinks, path traversal, or case-insensitive filename collisions.
    """
    abs_root = os.path.abspath(bundle_dir)
    entries = []
    seen_ci: dict[str, str] = {}
    for root, dirs, names in os.walk(abs_root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in adapters.SKIP_DIRS)
        for d in dirs:
            dpath = os.path.join(root, d)
            if os.path.islink(dpath):
                raise ValueError(f"symlink rejected in skill bundle: {dpath}")
        for name in sorted(names):
            fpath = os.path.join(root, name)
            if os.path.islink(fpath):
                raise ValueError(f"symlink rejected in skill bundle: {fpath}")
            rel = os.path.relpath(fpath, abs_root).replace("\\", "/")
            if ".." in rel.split("/"):
                raise ValueError(f"path traversal rejected in skill bundle: {rel}")
            low_rel = rel.lower()
            if low_rel in seen_ci and seen_ci[low_rel] != rel:
                raise ValueError(f"case-insensitive filename collision in skill bundle: {seen_ci[low_rel]} vs {rel}")
            seen_ci[low_rel] = rel
            entries.append({"path": rel, "sha256": _sha256_file(fpath), "size": os.path.getsize(fpath)})

    entries.sort(key=lambda e: e["path"])
    canonical = ledger.canonical_bytes({"alg": DIR_DIGEST_ALG, "files": entries})
    return {
        "alg": DIR_DIGEST_ALG,
        "sha256": ledger.sha256_hex(canonical),
        "file_count": len(entries),
        "files": {e["path"]: e["sha256"] for e in entries},
    }


def _discover_lock_targets(root: str) -> tuple[dict[str, str], dict[str, dict], dict[str, str]]:
    """Return (instructions, skill_bundles, configs) maps keyed by slash-normalized relpath."""
    abs_root = os.path.abspath(root)
    instructions: dict[str, str] = {}
    configs: dict[str, str] = {}
    skill_dirs: set[str] = set()

    for cur_root, dirs, names in os.walk(abs_root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d not in adapters.SKIP_DIRS
            and not d.startswith(adapters._SKIP_DIR_PREFIXES)
            and (not d.startswith(".") or d in adapters.KEEP_HIDDEN)
        )
        rel_cur = os.path.relpath(cur_root, abs_root).replace("\\", "/")
        cur_parts = [p.lower() for p in rel_cur.split("/") if p and p != "."]
        # Identify individual skill/hook bundle dirs (e.g., .claude/skills/<name>, .agents/skills/<name>).
        if len(cur_parts) >= 3 and cur_parts[-3] in (adapters.AGENT_SETTINGS_DIRS | {".github"}) and cur_parts[-2] == "skills":
            skill_dirs.add(rel_cur)
            continue

        for name in sorted(names):
            fpath = os.path.join(cur_root, name)
            if os.path.islink(fpath):
                continue
            rel = name if rel_cur == "." else f"{rel_cur}/{name}"
            low = name.lower()
            if low in files_adapter.INSTRUCTION_NAMES or low.endswith((".mdc", ".instructions.md")):
                instructions[rel] = _sha256_file(fpath)
            elif low in {".mcp.json", "mcp.json"} or adapters._is_agent_config_file(fpath):
                configs[rel] = _sha256_file(fpath)

    skill_bundles = {}
    for srel in sorted(skill_dirs):
        skill_bundles[srel] = hash_skill_bundle(os.path.join(abs_root, srel))
    return dict(sorted(instructions.items())), skill_bundles, dict(sorted(configs.items()))


def check_unpinned_mcp(root: str) -> list[Finding]:
    """Scan .mcp.json / agent-settings MCP server commands for floating unpinned packages (MW-S01)."""
    findings: list[Finding] = []
    abs_root = os.path.abspath(root)
    for cur_root, dirs, names in os.walk(abs_root):
        dirs[:] = sorted(
            d for d in dirs
            if d not in adapters.SKIP_DIRS
            and not d.startswith(adapters._SKIP_DIR_PREFIXES)
            and (not d.startswith(".") or d in adapters.KEEP_HIDDEN)
        )
        for name in sorted(names):
            fpath = os.path.join(cur_root, name)
            low = name.lower()
            if low not in {".mcp.json", "mcp.json"} and not adapters._is_agent_config_file(fpath):
                continue
            try:
                recs = adapters.load(fpath)
            except Exception:
                continue
            for rec in recs:
                if rec.store != "mcp-config" or not rec.id.endswith(":command"):
                    continue
                cmd = rec.content.strip()
                if _SEMVER_PIN_RE.search(cmd):
                    continue
                tokens = cmd.split()
                if not tokens:
                    continue
                exe = os.path.basename(tokens[0]).lower()
                if exe in {"npx", "uvx"}:
                    pkg_args = [t for t in tokens[1:] if not t.startswith("-")]
                    if pkg_args:
                        findings.append(Finding(
                            "MW-S01", "unpinned-mcp-package", Severity.MEDIUM,
                            f"{os.path.relpath(fpath, abs_root)} ({rec.id}): unpinned {exe} package '{pkg_args[0]}' (pin exact version)",
                        ))
                elif exe == "docker" and "run" in tokens[1:3]:
                    img_args = [t for t in tokens[2:] if not t.startswith("-") and "=" not in t]
                    if img_args and ("@sha256:" not in img_args[-1]):
                        findings.append(Finding(
                            "MW-S01", "unpinned-mcp-package", Severity.MEDIUM,
                            f"{os.path.relpath(fpath, abs_root)} ({rec.id}): docker image '{img_args[-1]}' not pinned by @sha256 digest",
                        ))
    return findings


def _tools_merkle_root(tools_map: dict[str, dict]) -> str:
    leaves = [
        ledger.merkle_leaf(ledger.canonical_bytes({"name": name, "sha256": info.get("sha256", "")}))
        for name, info in sorted(tools_map.items())
    ]
    return ledger.merkle_root(leaves)


def build_lockfile(root: str = ".", *, tool_pins_path: Optional[str] = None,
                   key: Optional[bytes | str] = None) -> dict:
    """Build a canonical `memwall.lock.v1` manifest for instructions, skill bundles, configs & MCP tools."""
    instructions, skill_bundles, configs = _discover_lock_targets(root)
    mcp_tools: dict[str, dict] = {}
    if tool_pins_path and os.path.isfile(tool_pins_path):
        pins_data = ledger.read_signed_state(tool_pins_path, key=key, allow_legacy=True)
        if isinstance(pins_data, dict) and isinstance(pins_data.get("tools"), dict):
            for name, entry in sorted(pins_data["tools"].items()):
                if isinstance(entry, dict) and isinstance(entry.get("sha256"), str):
                    mcp_tools[name] = {"sha256": entry["sha256"]}

    lock = {
        "schema": LOCKFILE_SCHEMA,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "instructions": instructions,
        "skill_bundles": {
            k: {"alg": v["alg"], "sha256": v["sha256"], "file_count": v["file_count"]}
            for k, v in sorted(skill_bundles.items())
        },
        "configs": configs,
        "mcp_tools": mcp_tools,
        "tools_merkle_root": _tools_merkle_root(mcp_tools),
    }
    return lock


def write_lockfile(lock: dict, out_path: str) -> None:
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(lock, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, out_path)


def load_lockfile(path: str) -> dict:
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("schema") != LOCKFILE_SCHEMA:
        raise ValueError(f"invalid lockfile schema in {path}")
    return data


def verify_lockfile(root: str, lock_path: str, *,
                    tool_pins_path: Optional[str] = None,
                    key: Optional[bytes | str] = None) -> list[Finding]:
    """Compare workspace instructions, skill bundles, configs, and MCP tool catalogs against memwall.lock."""
    locked = load_lockfile(lock_path)
    findings: list[Finding] = []
    try:
        cur_instr, cur_skills, cur_cfgs = _discover_lock_targets(root)
    except ValueError as exc:
        return [Finding("MW-S02", "lockfile-drift", Severity.CRITICAL, f"skill bundle integrity error: {exc}")]

    def _compare_map(section: str, expected: dict, actual: dict) -> None:
        for k, exp_sha in sorted(expected.items()):
            if k not in actual:
                findings.append(Finding("MW-S02", "lockfile-drift", Severity.CRITICAL, f"{section} '{k}' removed since lock"))
            elif actual[k] != exp_sha:
                findings.append(Finding("MW-S02", "lockfile-drift", Severity.CRITICAL, f"{section} '{k}' digest drifted from memwall.lock"))
        for k in sorted(set(actual) - set(expected)):
            findings.append(Finding("MW-S02", "lockfile-drift", Severity.CRITICAL, f"unpinned {section} '{k}' added after lock"))

    _compare_map("instruction", locked.get("instructions") or {}, cur_instr)
    _compare_map("config", locked.get("configs") or {}, cur_cfgs)

    locked_skills = {k: v.get("sha256") for k, v in (locked.get("skill_bundles") or {}).items() if isinstance(v, dict)}
    actual_skills = {k: v["sha256"] for k, v in cur_skills.items()}
    _compare_map("skill_bundle", locked_skills, actual_skills)

    if tool_pins_path and os.path.isfile(tool_pins_path):
        pins_data = ledger.read_signed_state(tool_pins_path, key=key, allow_legacy=True) or {}
        actual_tools = {
            k: v.get("sha256") for k, v in (pins_data.get("tools") or {}).items() if isinstance(v, dict)
        }
        locked_tools = {
            k: v.get("sha256") for k, v in (locked.get("mcp_tools") or {}).items() if isinstance(v, dict)
        }
        _compare_map("mcp_tool", locked_tools, actual_tools)
        exp_root = locked.get("tools_merkle_root")
        cur_root = _tools_merkle_root({k: {"sha256": v} for k, v in actual_tools.items()})
        if exp_root and exp_root != cur_root:
            findings.append(Finding("MW-S02", "lockfile-drift", Severity.CRITICAL, "MCP tools_merkle_root diverged from memwall.lock"))

    return findings


def verify_live_tools_against_lockfile(tools: list, lock_path: str) -> list[Finding]:
    """Runtime gateway zero-TOFU enforcement against memwall.lock (catches ShareLock & rug-pulls)."""
    from .drift import _canonical_sha
    locked = load_lockfile(lock_path)
    locked_tools = locked.get("mcp_tools") or {}
    findings: list[Finding] = []
    live_map: dict[str, dict] = {}
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            continue
        name = tool["name"]
        digest = _canonical_sha({
            "name": name,
            "description": tool.get("description") if isinstance(tool.get("description"), str) else "",
            "inputSchema": tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {},
            "outputSchema": tool.get("outputSchema") if isinstance(tool.get("outputSchema"), dict) else {},
            "annotations": tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {},
        })
        live_map[name] = {"sha256": digest}
        expected = locked_tools.get(name)
        if not isinstance(expected, dict):
            findings.append(Finding("MW-S02", "lockfile-drift", Severity.CRITICAL, f"live MCP tool '{name}' not declared in {lock_path}"))
        elif expected.get("sha256") != digest:
            findings.append(Finding("MW-S02", "lockfile-drift", Severity.CRITICAL, f"live MCP tool '{name}' schema/description diverged from {lock_path}"))

    if locked_tools and locked.get("tools_merkle_root"):
        live_root = _tools_merkle_root(live_map)
        if live_root != locked["tools_merkle_root"] and not findings:
            findings.append(Finding("MW-S02", "lockfile-drift", Severity.CRITICAL, "live MCP catalog tools_merkle_root diverged from lockfile"))
    return findings
