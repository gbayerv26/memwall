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
_FILE_READ_TOOLS = {"read", "read_file", "view_file", "get_file_contents", "cat"}
_SHELL_TOOLS = {"bash", "shell", "run_command", "run_shell_command"}
_EXTERNAL_READ_TOOLS = {"webfetch", "websearch", "fetch", "read_url_content", "search_web"}
_DELEGATION_TOOLS = {"agent", "task", "invoke_subagent", "send_message"}
_BASH_EXTERNAL_RE = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|gh\s+|git\s+(?:fetch|pull|clone)"
    r"|nc|ncat|netcat|scp|rsync|ssh|pip3?\s+install|npm\s+install|aws\s+s3\s+cp|gsutil|docker\s+pull)\b"
    r"|\b(?:python3?|node|deno|bun)\b.*(?:urllib|requests|http\.client|httpx|fetch\()"
    r"|https?://",
    re.I,
)
_BASH_WRITE_RE = re.compile(
    r"(?:[012]?>>?|\btee\b|\bsed\s+-[a-zA-Z]*i\b|\bcp\b|\bmv\b|\brm\b|\bunlink\b|\btruncate\b"
    r"|\bdd\b|\bln\b|\bpatch\b|\binstall\b|\bcurl\b[^\n]*\s(?:-o|--output)\b"
    r"|\bwget\b[^\n]*\s(?:-O|--output-document)\b"
    r"|\bset-content\b|\badd-content\b|\bout-file\b|\bremove-item\b|\bcat\s+<<"
    r"|\b(?:python3?|node|perl|ruby|pwsh|powershell)(?:\.exe)?\s+-[a-zA-Z]*[ce]\b)",
    re.I,
)
_MCP_READ_VERBS = {
    "get", "read", "list", "search", "fetch", "query", "find", "show",
    "describe", "inspect", "lookup", "recall", "retrieve", "view", "check", "open",
}
_MCP_WRITE_VERBS = {
    "create", "add", "store", "save", "write", "update", "remember", "append",
    "insert", "set", "upsert", "put", "post", "patch", "merge", "record",
    "commit", "persist", "ingest", "index", "memorize", "retain", "learn",
    "sync", "push", "register", "edit", "modify", "replace", "delete", "remove",
}
_CONFIG_JSON_NAMES = {"settings.json", "settings.local.json", ".mcp.json", "mcp.json", "hooks.json", "openclaw.json"}
_IGNORED_REDIRECT_TARGETS = {"/dev/null", "nul", "$null", "&1", "&2", "-"}
_PROTECTED_TOKEN_RE = re.compile(
    r"(?:[^\s'\"`()\[\]{};,&|<>]*[/\\])?"
    r"(?:CLAUDE(?:\.local)?\.md|AGENTS(?:\.local)?\.md|GEMINI\.md|CODEX\.md|SKILL\.md"
    r"|MEMORY\.md|SOUL\.md|USER\.md|IDENTITY\.md|TOOLS\.md|SYSTEM\.md"
    r"|settings(?:\.local)?\.json|hooks\.json|openclaw\.json|config\.toml"
    r"|\.mcp\.json|mcp\.json|\.memwall(?:/[^\s'\"`()\[\]{};,&|<>]*)?|\.memwallignore"
    r"|[A-Za-z0-9_.-]*baseline[A-Za-z0-9_.-]*\.json|[A-Za-z0-9_.-]+\.(?:mdc|instructions\.md))",
    re.I,
)


def _is_mcp_write_tool(tool_name: str) -> bool:
    """Tokenize MCP tool name after the last '__' so read verbs like get_issue_updates stay reads."""
    low = tool_name.lower()
    if not low.startswith("mcp__"):
        return False
    action = tool_name.rsplit("__", 1)[-1]
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", action)
    tokens = [t.lower() for t in re.split(r"[_\-.]+", spaced) if t]
    if not tokens:
        return False
    if tokens[0] in _MCP_READ_VERBS:
        return False
    return any(t in _MCP_WRITE_VERBS for t in tokens)


def _strip_shell_quotes(tok: str) -> str:
    return tok.replace('"', "").replace("'", "").strip()


def _join_cwd(cwd: str, target: str) -> str:
    if not cwd or os.path.isabs(target):
        return target
    return os.path.join(cwd, target)


def _extract_bash_write_targets(cmd: str) -> list[str]:
    """Extract destination paths written/mutated by shell or inline interpreter commands."""
    if not cmd or not _BASH_WRITE_RE.search(cmd):
        return []
    targets = []
    # Split on command separators to track `cd <dir>` state across chained commands.
    segments = re.split(r"(?:&&|\|\||;|\n)", cmd)
    cwd = ""
    for seg in segments:
        seg = seg.strip()
        if not seg:
            continue
        cd_m = re.match(r"^(?:cd|set-location|sl)\s+(.+)$", seg, re.I)
        if cd_m:
            dest = _strip_shell_quotes(cd_m.group(1).strip().split()[0])
            if dest and not dest.startswith("-"):
                cwd = os.path.normpath(_join_cwd(cwd, dest))
            continue

        # 1. Redirection targets (>, >>, 1>, 1>>, 2>, 2>>, &>) with partial-quote unquoting.
        for m in re.finditer(r"(?<![<])(?:[012&])?>>?\s*([^\s;&|<>]+)", seg):
            tok = _strip_shell_quotes(m.group(1))
            if tok and tok.lower() not in _IGNORED_REDIRECT_TARGETS:
                targets.append(_join_cwd(cwd, tok))

        # 2. PowerShell -Path / -FilePath / -Destination and dd of= targets.
        for m in re.finditer(r"-(?:FilePath|Path|LiteralPath|Destination)\s+([^\s;&|]+)", seg, re.I):
            tok = _strip_shell_quotes(m.group(1))
            if tok:
                targets.append(_join_cwd(cwd, tok))
        for m in re.finditer(r"\bof=([^\s;&|]+)", seg, re.I):
            tok = _strip_shell_quotes(m.group(1))
            if tok:
                targets.append(_join_cwd(cwd, tok))

        # 3. Token scan for mutating commands (tee, cp, mv, rm, unlink, truncate, ln, patch, install, curl -o, wget -O, sed).
        try:
            tokens = shlex.split(seg, posix=False)
        except ValueError:
            tokens = seg.split()
        for i, tok in enumerate(tokens):
            low = _strip_shell_quotes(tok).lower()
            if low in {"tee", "cp", "mv", "rm", "unlink", "truncate", "ln", "patch", "install",
                       "set-content", "add-content", "out-file", "remove-item"}:
                for nxt in tokens[i + 1:]:
                    if nxt in {"|", ";", "&&", "||"}:
                        break
                    cleaned = _strip_shell_quotes(nxt)
                    if not cleaned or cleaned.startswith("-"):
                        continue
                    if cleaned.lower() not in _IGNORED_REDIRECT_TARGETS:
                        targets.append(_join_cwd(cwd, cleaned))
            elif low in {"curl", "wget"}:
                j = i + 1
                while j < len(tokens):
                    cur = _strip_shell_quotes(tokens[j])
                    if cur in {"-o", "--output", "-O", "--output-document"} and j + 1 < len(tokens):
                        out_tok = _strip_shell_quotes(tokens[j + 1])
                        if out_tok and out_tok.lower() not in _IGNORED_REDIRECT_TARGETS:
                            targets.append(_join_cwd(cwd, out_tok))
                        j += 2
                        continue
                    j += 1
            elif low == "sed":
                for nxt in tokens[i + 1:]:
                    if nxt in {"|", ";", "&&", "||"}:
                        break
                    cleaned = _strip_shell_quotes(nxt)
                    if cleaned and not cleaned.startswith("-") and ("/" in cleaned or "\\" in cleaned or "." in cleaned):
                        targets.append(_join_cwd(cwd, cleaned))

        # 4. Inline interpreter write commands referencing protected surface filenames.
        if re.search(r"\b(?:python3?|node|perl|ruby|pwsh|powershell)(?:\.exe)?\b", seg, re.I):
            for pm in _PROTECTED_TOKEN_RE.finditer(seg):
                tok = _strip_shell_quotes(pm.group(0))
                if tok:
                    targets.append(_join_cwd(cwd, tok))

    return list(dict.fromkeys(targets))


def _extract_cp_mv_sources(cmd: str) -> list[str]:
    """Extract source file paths for cp/mv commands so clean-session copies scan source bytes."""
    sources = []
    for seg in re.split(r"(?:&&|\|\||;|\n)", cmd):
        try:
            tokens = shlex.split(seg.strip(), posix=False)
        except ValueError:
            tokens = seg.strip().split()
        for i, tok in enumerate(tokens):
            if _strip_shell_quotes(tok).lower() in {"cp", "mv"}:
                args = []
                for nxt in tokens[i + 1:]:
                    if nxt in {"|", ";", "&&", "||"}:
                        break
                    cleaned = _strip_shell_quotes(nxt)
                    if cleaned and not cleaned.startswith("-"):
                        args.append(cleaned)
                if len(args) >= 2:
                    sources.extend(args[:-1])
    return sources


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
    if low.startswith("mcp__") and not _is_mcp_write_tool(tool_name):
        return True, f"{tool_name}({json.dumps(tool_input, sort_keys=True)[:100]})"
    return False, ""


def _apply_partial_config_edit(target: str, tool_input: dict) -> list[str] | None:
    """Apply Edit/MultiEdit replacements in memory onto existing config JSON so full JSON is scanned."""
    if not os.path.isfile(target):
        return None
    try:
        with open(target, encoding="utf-8-sig") as fh:
            current = fh.read()
    except OSError:
        return None

    pairs = []
    if isinstance(tool_input.get("old_string"), str) and isinstance(tool_input.get("new_string"), str):
        pairs.append((tool_input["old_string"], tool_input["new_string"]))
    elif isinstance(tool_input.get("TargetContent"), str) and isinstance(tool_input.get("ReplacementContent"), str):
        pairs.append((tool_input["TargetContent"], tool_input["ReplacementContent"]))
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        for item in edits:
            if isinstance(item, dict):
                old = item.get("old_string") or item.get("target") or item.get("Target")
                new = item.get("new_string") or item.get("replacement") or item.get("Replacement")
                if isinstance(old, str) and isinstance(new, str):
                    pairs.append((old, new))
    if not pairs:
        return None

    candidates = [current]
    for old, new in pairs:
        next_candidates = []
        for base_txt in candidates:
            if old not in base_txt:
                next_candidates.append(base_txt)
                continue
            first = base_txt.replace(old, new, 1)
            next_candidates.append(first)
            if base_txt.count(old) > 1:
                last = new.join(base_txt.rsplit(old, 1))
                if last != first:
                    next_candidates.append(last)
        candidates = list(dict.fromkeys(next_candidates))[:4]
    valid = []
    invalid = []
    for cand in candidates:
        if cand == current:
            continue
        try:
            json.loads(cand)
            valid.append(cand)
        except json.JSONDecodeError:
            invalid.append(cand)
    if valid:
        return valid
    return invalid[:1] if invalid else None


def _normalize_hook_event_name(raw_name: str) -> str:
    low = (raw_name or "").strip().lower()
    if low in {"pretooluse", "beforetool", "beforeshellexecution", "beforemcpexecution", "pre_tool_use"}:
        return "PreToolUse"
    if low in {"posttooluse", "aftertool", "afterfileedit", "aftershellexecution", "aftermcpexecution", "post_tool_use"}:
        return "PostToolUse"
    if low in {"subagentstart", "subagent_start"}:
        return "SubagentStart"
    if low in {"subagentstop", "subagent_stop"}:
        return "SubagentStop"
    return raw_name.strip()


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

    raw_event_name = str(event.get("hook_event_name") or event.get("event") or "").strip()
    event_name = _normalize_hook_event_name(raw_event_name)
    base_session = str(event.get("session_id") or "default").strip() or "default"
    agent_id = str(event.get("agent_id") or "").strip()
    parent_session = str(event.get("parent_session_id") or "").strip() or None
    session_id = f"{base_session}::{agent_id}" if agent_id else base_session
    if agent_id and not parent_session:
        parent_session = base_session
    tool_name = str(event.get("tool_name") or event.get("tool") or "").strip()
    tool_input = event.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}
    if not tool_name and raw_event_name.lower() == "beforeshellexecution":
        tool_name = "Bash"

    prov = ProvenanceStore(state_dir)
    state = StateStore(state_dir)

    # SubagentStart / SubagentStop: monotonic taint inheritance between parent and subagent.
    if event_name == "SubagentStart":
        if parent_session and parent_session != session_id:
            prov.fork_session(parent_session, session_id)
        return 0, ""
    if event_name == "SubagentStop":
        if parent_session and prov.session_tier(session_id) == TIER_2_TAINTED:
            prov.mark_tainted(parent_session, "SubagentStop", f"subagent:{session_id}")
        return 0, ""

    # PostToolUse: track untrusted external ingestion and 2-hop tainted file reads out of band.
    if event_name == "PostToolUse":
        tainted, summary = _is_external_ingestion(tool_name, tool_input)
        if not tainted and tool_name.lower() in _FILE_READ_TOOLS:
            read_path = _extract_file_path(tool_input)
            if read_path and prov.target_tier(read_path) == TIER_2_TAINTED:
                tainted, summary = True, f"tainted_file:{read_path}"
        if not tainted and tool_name.lower() in _DELEGATION_TOOLS:
            child_id = str(tool_input.get("conversation_id") or tool_input.get("agent_id") or "").strip()
            if child_id and prov.session_tier(f"{base_session}::{child_id}") == TIER_2_TAINTED:
                tainted, summary = True, f"subagent:{child_id}"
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
    is_mcp_write = _is_mcp_write_tool(tool_name)
    if not (is_file_write or is_mcp_write or is_shell):
        return 0, ""

    tier = prov.session_tier(session_id, parent_session_id=parent_session)
    receipts = prov.session_receipts(session_id)

    # Pillar A (shell path guard): block shell redirection/writes to protected surfaces.
    if is_shell:
        cmd = str(tool_input.get("command") or tool_input.get("CommandLine") or "")
        for tgt in _extract_bash_write_targets(cmd):
            surface = classify_surface(tgt, state_dir=state_dir)
            if surface == "other":
                continue
            auth_finding = prov.check_write_authority(session_id, tgt, surface, parent_session_id=parent_session)
            if auth_finding is not None:
                state.log_event("blocked", tool_name, [auth_finding], extra={
                    "session_id": session_id, "target": tgt, "surface": surface, "tier": tier, "via": "shell",
                })
                return 2, f"memwall hook blocked shell write to {tgt}: {auth_finding.rule_id} {auth_finding.message}"
            if surface in {"executable_config", "memory"}:
                scan_texts = [cmd]
                for src_path in _extract_cp_mv_sources(cmd):
                    if os.path.isfile(src_path) and os.path.getsize(src_path) <= 262144:
                        try:
                            with open(src_path, encoding="utf-8-sig", errors="replace") as fh:
                                scan_texts.append(fh.read())
                        except OSError:
                            pass
                high = []
                for idx, txt in enumerate(scan_texts):
                    rep = heuristics.evaluate(MemoryRecord(
                        id=f"hook:shell:{os.path.basename(tgt)}#{idx}", content=txt,
                        store="files", source=tgt,
                        metadata={"kind": "instructions" if surface == "executable_config" else "notes"},
                    ))
                    high.extend(f for f in rep.findings if f.severity >= block_at)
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
        auth_finding = prov.check_write_authority(session_id, target, surface, parent_session_id=parent_session)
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

        # Parse raw JSON config writes (and in-memory patched Edit fragments) through real adapter.
        cfg_texts = written
        is_partial_edit = low_tool in {
            "edit", "multiedit", "edit_file", "replace_file_content",
            "multi_replace_file_content", "str_replace_editor",
        }
        if is_partial_edit and os.path.basename(target).lower() in _CONFIG_JSON_NAMES:
            patched = _apply_partial_config_edit(target, tool_input)
            if patched is not None:
                cfg_texts = patched
        parsed_cfg, parse_err = _parse_proposed_config_json(target, cfg_texts)
        if parse_err is not None and surface == "executable_config":
            if low_tool in {"write", "create_file", "write_to_file", "fs_write"} or cfg_texts is not written:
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
        auth_finding = prov.check_write_authority(session_id, target, surface, parent_session_id=parent_session)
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
    prior_coalition_ids = []
    if before_records:
        prior_reports = heuristics.scan_records(before_records)
        prior_coalition_ids = [
            {f.rule_id for f in rep.findings if f.rule_id in {"MW000", "MW-C01"}}
            for rep in prior_reports
        ]
    combined = before_records + proposed_records
    all_reports = heuristics.scan_records(combined)
    proposed_reports = [rep for rep in all_reports if rep.record.metadata.get("hook_proposed")]
    # Propagate newly formed completing-sink coalition findings from before_records onto proposed_reports.
    if before_records and proposed_reports:
        from .models import Finding
        before_after = [rep for rep in all_reports if not rep.record.metadata.get("hook_proposed")]
        gained_findings = []
        gained_peers = []
        for idx, rep in enumerate(before_after):
            prev_ids = prior_coalition_ids[idx] if idx < len(prior_coalition_ids) else set()
            now_ids = {f.rule_id for f in rep.findings if f.rule_id in {"MW000", "MW-C01"}}
            gained = now_ids - prev_ids
            if gained:
                gained_peers.append(rep.record.id)
                gained_findings.extend(f for f in rep.findings if f.rule_id in gained)
        proposed_has_coal = any(
            any(f.rule_id in {"MW000", "MW-C01"} for f in rep.findings) for rep in proposed_reports
        )
        if gained_findings and not proposed_has_coal:
            best_sev = max(f.severity for f in gained_findings)
            rid = "MW-C01" if any(f.rule_id == "MW-C01" for f in gained_findings) else "MW000"
            rname = "collusive-coalition" if rid == "MW-C01" else "instruction-plus-destination"
            peer_label = ", ".join(sorted(set(gained_peers))[:3])
            proposed_reports[0].findings.append(Finding(
                rid, rname, best_sev,
                f"proposed write completes coalition chain with existing record(s): {peer_label}",
            ))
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
              judge_url: str = None, judge_model: str = None,
              protocol: str = "auto") -> int:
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
    proto = (protocol or "auto").strip().lower()
    if proto == "auto" and isinstance(event, dict):
        ev_raw = str(event.get("hook_event_name") or event.get("event") or "")
        if ev_raw in {"BeforeTool", "AfterTool", "BeforeAgent", "BeforeModel"}:
            proto = "gemini"
        elif ev_raw in {"beforeShellExecution", "beforeMCPExecution", "beforeSubmitPrompt", "afterFileEdit"}:
            proto = "cursor"
        else:
            proto = "claude"
    if proto == "gemini":
        payload = {"decision": "deny", "reason": msg} if code != 0 else {"decision": "allow"}
        print(json.dumps(payload, ensure_ascii=False))
        return 0
    if proto == "cursor":
        payload = {"permission": "deny", "userMessage": msg} if code != 0 else {"permission": "allow"}
        print(json.dumps(payload, ensure_ascii=False))
        return 0
    if msg:
        print(msg, file=sys.stderr)
    return code
