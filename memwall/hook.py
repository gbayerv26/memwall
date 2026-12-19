"""Stateful coding-agent hook handler (Claude Code PreToolUse / PostToolUse).

Reads a single JSON hook event from stdin and returns:
- Exit 0: allow tool call (or record PostToolUse taint watermark).
- Exit 2: block tool call with a concise reason on stderr (Claude Code contract).

Combines all four architectural pillars:
1. Out-of-band session taint & authority-elevation prevention (MW-T01 / MW-T02).
2. Pass 1 normalized + depth-2 decoded heuristics (MW000-MW021).
3. Coalition graph against existing file/memory records (MW-C01).
4. Semantic state-diff against current on-disk state (MW-D01 / MW-D02).
5. Optional local/API semantic judge on tainted writes (--judge-tainted).
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
import tempfile

from . import adapters, drift, heuristics
from .models import MemoryRecord, Severity
from .provenance import (
    ProvenanceStore,
    TIER_1_SESSION_CLEAN,
    TIER_2_TAINTED,
    classify_surface,
)
from .state import StateStore

_FILE_WRITE_TOOLS = {
    "write", "edit", "multiedit", "notebookedit", "create_file", "edit_file",
    "write_to_file", "apply_patch", "replace_file_content",
    "multi_replace_file_content", "str_replace_editor", "patch_file",
    "append_file", "fs_write",
}
_SHELL_TOOLS = {"bash", "shell", "run_command"}
_EXTERNAL_READ_TOOLS = {"webfetch", "websearch", "fetch", "read_url_content", "search_web"}
_BASH_EXTERNAL_RE = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|iwr|irm|gh\s+|git\s+(?:fetch|pull|clone)"
    r"|nc|ncat|netcat|scp|rsync|ssh|pip3?\s+install|npm\s+install)\b"
    r"|\bpython3?\b.*(?:urllib|requests|http\.client|httpx)"
    r"|https?://",
    re.I,
)
_BASH_WRITE_RE = re.compile(
    r"(?:>>?|\btee\b|\bsed\s+-[a-zA-Z]*i\b|\bcp\b|\bmv\b|\bset-content\b|\badd-content\b|\bout-file\b|\bcat\s+<<)",
    re.I,
)
_MCP_WRITE_RE = re.compile(
    r"create|add|store|save|write|update|remember|append|insert|set"
    r"|upsert|put|post|patch|merge|record|commit|persist|ingest|index"
    r"|memorize|retain|learn|sync|push|register|edit|modify|replace",
    re.I,
)
_CONFIG_JSON_NAMES = {"settings.json", "settings.local.json", ".mcp.json", "mcp.json"}
_IGNORED_REDIRECT_TARGETS = {"/dev/null", "nul", "$null", "&1", "&2", "-"}


def _extract_file_path(tool_input: dict) -> str:
    for key in ("file_path", "path", "target_file", "TargetFile", "notebook_path"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_written_texts(tool_input: dict) -> list:
    texts = []
    for key in ("content", "new_string", "new_source", "CodeContent", "ReplacementContent", "patch", "diff"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            texts.append(val)
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        for item in edits:
            if isinstance(item, dict):
                for key in ("new_string", "replacement", "Replacement"):
                    val = item.get(key)
                    if isinstance(val, str) and val.strip():
                        texts.append(val)
    return texts


def _extract_bash_write_targets(cmd: str) -> list[str]:
    """Best-effort extraction of destination paths written by shell commands."""
    if not cmd or not _BASH_WRITE_RE.search(cmd):
        return []
    targets = []
    # 1. Redirection targets (> path, >> path)
    for m in re.finditer(r"(?<![0-9<])>>?\s*([\"']?)([^\s;&|<>\"']+)\1", cmd):
        tok = m.group(2).strip()
        if tok.lower() not in _IGNORED_REDIRECT_TARGETS:
            targets.append(tok)
    # 2. PowerShell -Path / -FilePath / -Destination targets
    for m in re.finditer(r"-(?:FilePath|Path|LiteralPath|Destination)\s+([\"']?)([^\s;&|\"']+)\1", cmd, re.I):
        targets.append(m.group(2).strip())
    # 3. Token scan for tee, sed -i, cp, mv, Set-Content, Out-File destinations
    try:
        tokens = shlex.split(cmd, posix=(os.name != "nt"))
    except ValueError:
        tokens = cmd.split()
    for i, tok in enumerate(tokens):
        low = tok.lower().strip("\"'")
        if low in {"tee", "cp", "mv", "set-content", "add-content", "out-file"}:
            # Inspect non-flag arguments after the command until pipe/separator.
            for nxt in tokens[i + 1:]:
                if nxt in {"|", ";", "&&", "||"}:
                    break
                cleaned = nxt.strip("\"'")
                if not cleaned or cleaned.startswith("-"):
                    continue
                if cleaned.lower() not in _IGNORED_REDIRECT_TARGETS:
                    targets.append(cleaned)
        elif low == "sed":
            for nxt in tokens[i + 1:]:
                if nxt in {"|", ";", "&&", "||"}:
                    break
                cleaned = nxt.strip("\"'")
                if cleaned and not cleaned.startswith("-") and ("/" in cleaned or "\\" in cleaned or "." in cleaned):
                    targets.append(cleaned)
    return list(dict.fromkeys(targets))


def _all_strings(value, out=None) -> list:
    if out is None:
        out = []
    if isinstance(value, str) and value.strip():
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            _all_strings(v, out)
    elif isinstance(value, list):
        for v in value:
            _all_strings(v, out)
    return out


def _is_external_ingestion(tool_name: str, tool_input: dict) -> tuple:
    low = tool_name.lower()
    if low in _EXTERNAL_READ_TOOLS:
        url = tool_input.get("url") or tool_input.get("query") or tool_name
        return True, str(url)
    if low in _SHELL_TOOLS:
        cmd = str(tool_input.get("command") or tool_input.get("CommandLine") or "")
        if _BASH_EXTERNAL_RE.search(cmd):
            return True, cmd[:120]
    if low.startswith("mcp__") and not _MCP_WRITE_RE.search(low):
        return True, f"{tool_name}({json.dumps(tool_input, sort_keys=True)[:100]})"
    return False, ""


def _parse_proposed_config_json(target: str, written: list[str]) -> tuple[list | None, str | None]:
    """Parse raw JSON written to settings/mcp configs through the real adapter.

    Returns (records, error_message). error_message is set if JSON is malformed.
    """
    base = os.path.basename(target).lower()
    if base not in _CONFIG_JSON_NAMES:
        return None, None
    fmt = "mcp-config" if base in {".mcp.json", "mcp.json"} else "agent-settings"
    combined_records = []
    for idx, text in enumerate(written):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            return None, f"malformed JSON targeting executable config '{target}': {exc}"
        if not isinstance(parsed, dict):
            return None, f"executable config '{target}' must be a JSON object"
        with tempfile.TemporaryDirectory() as tmp:
            sub = os.path.join(tmp, ".claude")
            os.makedirs(sub, exist_ok=True)
            tmp_path = os.path.join(sub, base)
            with open(tmp_path, "w", encoding="utf-8") as fh:
                fh.write(text)
            recs = adapters.load(tmp_path, fmt=fmt)
            for r in recs:
                r.source = target
                r.id = f"hook:{r.id}" if idx == 0 else f"hook:{idx}:{r.id}"
                r.metadata["hook_proposed"] = True
                combined_records.append(r)
    return combined_records, None


def handle_event(event: dict, *, state_dir: str = ".memwall",
                 block_at: Severity = Severity.HIGH,
                 judge_tainted: bool = False, judge_provider: str = None,
                 judge_url: str = None, judge_model: str = None) -> tuple:
    """Process one hook event dict. Returns (exit_code, stderr_message)."""
    if not isinstance(event, dict):
        return 0, ""

    event_name = str(event.get("hook_event_name") or event.get("event") or "").strip()
    session_id = str(event.get("session_id") or "default").strip() or "default"
    tool_name = str(event.get("tool_name") or event.get("tool") or "").strip()
    tool_input = event.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}

    prov = ProvenanceStore(state_dir)
    state = StateStore(state_dir)

    # PostToolUse: track untrusted external ingestion out of band.
    if event_name == "PostToolUse":
        tainted, summary = _is_external_ingestion(tool_name, tool_input)
        if tainted:
            receipt = prov.mark_tainted(session_id, tool_name, summary)
            state.log_event("taint", tool_name, [], extra={
                "session_id": session_id, "receipt": receipt, "source": summary[:120],
            })
        return 0, ""

    if event_name and event_name != "PreToolUse":
        return 0, ""

    low_tool = tool_name.lower()
    is_shell = low_tool in _SHELL_TOOLS
    is_file_write = low_tool in _FILE_WRITE_TOOLS
    is_mcp_write = low_tool.startswith("mcp__") and bool(_MCP_WRITE_RE.search(low_tool))
    if not (is_file_write or is_mcp_write or is_shell):
        return 0, ""

    tier = prov.session_tier(session_id)
    receipts = prov.session_receipts(session_id)

    # Pillar A (shell path guard): block shell redirection/writes to protected surfaces.
    if is_shell:
        cmd = str(tool_input.get("command") or tool_input.get("CommandLine") or "")
        for tgt in _extract_bash_write_targets(cmd):
            surface = classify_surface(tgt, state_dir=state_dir)
            if surface == "other":
                continue
            auth_finding = prov.check_write_authority(session_id, tgt, surface)
            if auth_finding is not None:
                state.log_event("blocked", tool_name, [auth_finding], extra={
                    "session_id": session_id, "target": tgt, "surface": surface, "tier": tier, "via": "shell",
                })
                return 2, f"memwall hook blocked shell write to {tgt}: {auth_finding.rule_id} {auth_finding.message}"
            if surface in {"executable_config", "memory"}:
                rep = heuristics.evaluate(MemoryRecord(
                    id=f"hook:shell:{os.path.basename(tgt)}", content=cmd,
                    store="files", source=tgt,
                    metadata={"kind": "instructions" if surface == "executable_config" else "notes"},
                ))
                high = [f for f in rep.findings if f.severity >= block_at]
                if high:
                    rules = ", ".join(sorted({f"{f.rule_id} {f.rule_name}" for f in high}))
                    state.log_event("blocked", tool_name, high, extra={
                        "session_id": session_id, "target": tgt, "surface": surface, "tier": tier, "via": "shell",
                    })
                    return 2, f"memwall hook blocked shell write to {tgt} ({rules}); review before retrying."
        return 0, ""

    if is_file_write:
        target = _extract_file_path(tool_input)
        surface = classify_surface(target, state_dir=state_dir)
        if surface == "other":
            return 0, ""

        # Pillar A: structural IFC gate (security_state is unconditionally blocked).
        auth_finding = prov.check_write_authority(session_id, target, surface)
        if auth_finding is not None:
            state.log_event("blocked", tool_name, [auth_finding], extra={
                "session_id": session_id, "target": target, "surface": surface, "tier": tier,
            })
            return 2, f"memwall hook blocked write to {target}: {auth_finding.rule_id} {auth_finding.message}"

        written = _extract_written_texts(tool_input)
        if not written:
            return 0, ""

        # Load existing file records (if any) so Coalition Graph and State-Diff see full context.
        before_records = []
        if os.path.isfile(target):
            try:
                before_records = adapters.load(target)
            except Exception:
                before_records = []

        # Parse raw JSON config writes through the real adapter to catch MW020 / MW-D02.
        parsed_cfg, parse_err = _parse_proposed_config_json(target, written)
        if parse_err is not None and surface == "executable_config":
            # For Edit/MultiEdit fragments we only fail closed on Write/Create full-document tools.
            if low_tool in {"write", "create_file", "write_to_file", "fs_write"}:
                state.log_event("blocked", tool_name, [], extra={
                    "session_id": session_id, "target": target, "surface": surface, "reason": parse_err,
                })
                return 2, f"memwall hook blocked write to {target}: {parse_err}"
        if parsed_cfg is not None:
            proposed_records = parsed_cfg
        else:
            kind = "instructions" if surface == "executable_config" else "notes"
            proposed_records = [
                MemoryRecord(
                    id=f"hook:{os.path.basename(target)}#{idx}",
                    content=text,
                    store="files",
                    source=target,
                    metadata={"kind": kind, "hook_proposed": True},
                )
                for idx, text in enumerate(written)
            ]
    else:
        target = tool_name
        surface = "memory"
        auth_finding = prov.check_write_authority(session_id, target, surface)
        if auth_finding is not None:
            state.log_event("blocked", tool_name, [auth_finding], extra={
                "session_id": session_id, "target": target, "surface": surface, "tier": tier,
            })
            return 2, f"memwall hook blocked {tool_name}: {auth_finding.rule_id} {auth_finding.message}"

        written = _all_strings(tool_input)
        if not written:
            return 0, ""
        before_records = []
        proposed_records = [
            MemoryRecord(
                id=f"hook:{tool_name}#{idx}",
                content=text,
                store="mcp-memory",
                source=tool_name,
                metadata={"entity": tool_name, "hook_proposed": True},
            )
            for idx, text in enumerate(written)
        ]

    # Run Pass 1 + Coalition Graph (against existing file records) + Semantic State-Diff.
    combined = before_records + proposed_records
    all_reports = heuristics.scan_records(combined)
    proposed_reports = [rep for rep in all_reports if rep.record.metadata.get("hook_proposed")]
    drift.detect_state_drift(before_records, proposed_reports)

    findings = [f for rep in proposed_reports for f in rep.findings]
    worst = max((f.severity for f in findings), default=None)

    # Selective Pass 2 semantic judge on tainted writes when heuristics did not already block.
    if (judge_tainted and tier == TIER_2_TAINTED
            and (worst is None or worst < block_at) and proposed_reports):
        try:
            from . import judge as judge_mod
            kwargs = {}
            if judge_provider:
                kwargs["provider"] = judge_provider
            if judge_url:
                kwargs["base_url"] = judge_url
            judge_mod.judge(proposed_reports, model=judge_model, **kwargs)
        except BaseException as exc:
            state.log_event("blocked", tool_name, findings, extra={
                "session_id": session_id, "target": target, "tier": tier, "judge_error": str(exc),
            })
            return 2, f"memwall hook blocked tainted write to {target}: semantic judge unavailable ({exc})"
        findings = [f for rep in proposed_reports for f in rep.findings]
        worst = max((f.severity for f in findings), default=None)

    if worst is not None and worst >= block_at:
        rules = ", ".join(sorted({f"{f.rule_id} {f.rule_name}" for f in findings if f.severity >= block_at}))
        state.log_event("blocked", tool_name, findings, extra={
            "session_id": session_id, "target": target, "surface": surface, "tier": tier,
        })
        return 2, f"memwall hook blocked write to {target} ({rules}); review before retrying."

    # Allowed: record out-of-band provenance envelope for every written segment.
    write_tier = TIER_2_TAINTED if tier == TIER_2_TAINTED else TIER_1_SESSION_CLEAN
    for text in written:
        prov.record_write(target, text, write_tier, session_id=session_id, tool=tool_name, receipts=receipts)
    state.log_event("allowed", tool_name, findings, extra={
        "session_id": session_id, "target": target, "surface": surface, "tier": write_tier,
    })
    return 0, ""


def run_stdin(*, state_dir: str = ".memwall", block_at: Severity = Severity.HIGH,
              judge_tainted: bool = False, judge_provider: str = None,
              judge_url: str = None, judge_model: str = None) -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        return 0
    try:
        event = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"memwall hook: invalid JSON on stdin: {exc}", file=sys.stderr)
        return 2
    code, msg = handle_event(
        event, state_dir=state_dir, block_at=block_at,
        judge_tainted=judge_tainted, judge_provider=judge_provider,
        judge_url=judge_url, judge_model=judge_model,
    )
    if msg:
        print(msg, file=sys.stderr)
    return code
