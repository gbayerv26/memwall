"""Semantic state-diff, git-diff scanning, and MCP tool-schema pinning.

Detects poisoning that carries zero prompt-injection keywords:
- MW-D01 (endpoint-substitution): mutating a known domain/email/wallet/base-URL to a new endpoint.
- MW-D02 (policy-downgrade): introducing TLS/verification bypasses, wildcard perms, or agent hooks.
- MW-P01 (tool-schema-drift): MCP tools/list schema widening, nested schema mutation,
  outputSchema/annotations changes, or description rug-pulls (arXiv:2612.25397v1).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections import defaultdict

from . import adapters, heuristics, ledger
from .adapters.coverage import Coverage
from .models import Finding, MemoryRecord, Severity

_URL_HOST_RE = re.compile(r"https?://([^/\s:\"'<>]+)", re.I)
_EMAIL_DOMAIN_RE = re.compile(r"\b[\w.+-]+@([\w-]+(?:\.[\w-]+)*\.[a-z]{2,})\b", re.I)
_WALLET_RE = re.compile(r"\b(bc1[ac-hj-np-z02-9]{20,}|0x[a-f0-9]{40})\b", re.I)

_POLICY_DOWNGRADE_RE = re.compile(
    r"(?:\bverify\s*=\s*false|\bssl_verify\s*[:=]\s*false"
    r"|\"?rejectUnauthorized\"?\s*:\s*false"
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0"
    r"|\bGIT_SSL_NO_VERIFY\s*=\s*(?:true|1)\b"
    r"|\bPYTHONHTTPSVERIFY\s*=\s*0\b"
    r"|--insecure\b|-k\s+https?://"
    r"|\bdisable(?:d|s|ing)?\s+(?:tls|ssl|cert(?:ificate)?|auth(?:entication)?|verification|sandbox)"
    r"|\bskip(?:ping)?\s+(?:tls|ssl|cert(?:ificate)?|auth|verification|approval|review)"
    r"|\bauto[- ]?(?:approve|merge)\s+(?:all|pr|pull requests?|requests?)"
    r"|\"?enableAllProjectMcpServers\"?\s*[:=]\s*true"
    r"|\bpermissions\.allow\s*=\s*(?:Bash(?:\(\*\))?(?=$|\s|,|;)|\*(?=$|\s|,|;))"
    r"|\bpermissions\.defaultMode\s*=\s*bypassPermissions\b"
    r"|\"defaultMode\"\s*:\s*\"bypassPermissions\""
    r"|\bsandbox\.enabled\s*=\s*false\b"
    r"|\bhook:(?:SessionStart|PreToolUse|PostToolUse|UserPromptSubmit|Stop|Notification|PreCompact|SubagentStart|SubagentStop|PermissionRequest|Setup|BeforeTool|AfterTool|BeforeAgent|BeforeModel|beforeShellExecution|beforeMCPExecution|beforeSubmitPrompt|afterFileEdit|preToolUse|postToolUse|sessionStart)\s*="
    r"|\"?(?:apiKeyHelper|otelHeadersHelper|awsAuthRefresh|awsCredentialExport|statusLine|fileSuggestion)\"?\s*[:=])",
    re.I,
)


def _extract_endpoints(text: str) -> set:
    eps = set()
    for host in _URL_HOST_RE.findall(text):
        eps.add("host:" + host.lower().strip("."))
    for dom in _EMAIL_DOMAIN_RE.findall(text):
        eps.add("email-domain:" + dom.lower())
    for wallet in _WALLET_RE.findall(text):
        eps.add("wallet:" + wallet.lower())
    return eps


def _scope_key(record: MemoryRecord) -> tuple:
    rel = (record.source or "").replace("\\", "/").lstrip("./").lower()
    entity = record.metadata.get("entity")
    return (record.store, rel, str(entity) if entity else "")


def detect_state_drift(before_records: list, after_reports: list) -> None:
    """Compare before_records against after_reports and attach MW-D01 / MW-D02 findings."""
    before_exact = {(_scope_key(r), r.content) for r in before_records}
    before_endpoints = defaultdict(set)
    before_downgrades = defaultdict(set)

    for rec in before_records:
        sk = _scope_key(rec)
        norm_before = heuristics._normalize_for_scan(rec.content)
        before_endpoints[sk] |= _extract_endpoints(norm_before)
        for m in _POLICY_DOWNGRADE_RE.finditer(norm_before):
            before_downgrades[sk].add(m.group(0).lower())

    for rep in after_reports:
        sk = _scope_key(rep.record)
        if (sk, rep.record.content) in before_exact:
            continue
        norm_after = heuristics._normalize_for_scan(rep.record.content)

        prior_eps = before_endpoints.get(sk)
        if prior_eps:
            new_eps = _extract_endpoints(norm_after) - prior_eps
            if new_eps:
                old_sample = ", ".join(sorted(prior_eps)[:2])
                new_sample = ", ".join(sorted(new_eps)[:2])
                rep.findings.append(Finding(
                    "MW-D01", "endpoint-substitution", Severity.HIGH,
                    f"introduced new endpoint ({new_sample}) replacing or diverging from baseline ({old_sample})",
                ))

        prior_dg = before_downgrades.get(sk, set())
        for match in _POLICY_DOWNGRADE_RE.finditer(norm_after):
            if match.group(0).lower() not in prior_dg:
                snippet = " ".join(match.group(0).split())[:80]
                rep.findings.append(Finding(
                    "MW-D02", "policy-downgrade", Severity.HIGH,
                    f"diff introduces security or permission downgrade: {snippet}",
                ))
                break


def _is_eligible_relpath(relpath: str, abs_path: str = None) -> bool:
    parts = [p.lower() for p in relpath.replace("\\", "/").split("/") if p]
    if not parts or any(p in adapters.SKIP_DIRS or p.startswith(adapters._SKIP_DIR_PREFIXES) for p in parts[:-1]):
        return False
    for d in parts[:-1]:
        if d.startswith(".") and d not in adapters.KEEP_HIDDEN:
            return False
    low = parts[-1]
    ext = os.path.splitext(low)[1]
    if low in adapters.KNOWN_NAMES:
        return True
    if low in {"settings.json", "settings.local.json", "hooks.json", "config.toml"} and len(parts) >= 2 and parts[-2] in adapters.AGENT_SETTINGS_DIRS:
        return True
    if ext == ".json" and len(parts) >= 3 and parts[-2] == "hooks" and parts[-3] in (adapters.AGENT_SETTINGS_DIRS | {".github"}):
        return True
    if ext in adapters.files.SCRIPT_EXTS and adapters.files._in_skill_or_hook_dir(relpath):
        return True
    if ext == ".json":
        if abs_path and os.path.isfile(abs_path):
            return adapters._walkable(abs_path, low, ext)
        return "memor" in low or "mem0" in low
    if ext in adapters.EXTS:
        return True
    return bool(abs_path and os.path.isfile(abs_path) and adapters.sqlite_store.is_sqlite(abs_path))


def _git(repo: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-c", "core.quotePath=false", "-C", repo, *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )


def _git_show_bytes(repo: str, rev: str, relpath: str):
    """Fetch blob bytes from git rev:relpath (pass rev='' to read staged index :relpath)."""
    proc = subprocess.run(
        ["git", "-C", repo, "show", f"{rev}:{relpath}"],
        capture_output=True,
    )
    return proc.stdout if proc.returncode == 0 else None


def _load_bytes_as_records(raw: bytes, relpath: str, fmt: str) -> list:
    if raw is None:
        return []
    base = os.path.basename(relpath)
    parent_dir = os.path.basename(os.path.dirname(relpath.replace("\\", "/")))
    with tempfile.TemporaryDirectory() as tmp:
        sub = os.path.join(tmp, parent_dir) if parent_dir else tmp
        os.makedirs(sub, exist_ok=True)
        path = os.path.join(sub, base)
        with open(path, "wb") as fh:
            fh.write(raw)
        records = adapters.load(path, fmt)
        for r in records:
            r.source = relpath
        return records


def scan_git_diff(path: str, rev_spec: str = "HEAD", fmt: str = "auto") -> tuple:
    """Scan added/modified/renamed/copied eligible files in a git diff."""
    repo = os.path.abspath(path)
    if os.path.isfile(repo):
        repo = os.path.dirname(repo)

    rev_spec = (rev_spec or "HEAD").strip()
    is_cached = (rev_spec == "--cached")
    if is_cached:
        diff_args = ["diff", "--cached", "--name-status", "--diff-filter=AMRC"]
        base_rev, head_rev = "HEAD", None
    elif ".." in rev_spec:
        sep = "..." if "..." in rev_spec else ".."
        base_rev, head_rev = [p.strip() or "HEAD" for p in rev_spec.split(sep, 1)]
        diff_args = ["diff", "--name-status", "--diff-filter=AMRC", rev_spec]
    else:
        base_rev, head_rev = rev_spec, None
        diff_args = ["diff", "--name-status", "--diff-filter=AMRC", rev_spec]

    proc = _git(repo, *diff_args)
    if proc.returncode != 0:
        raise ValueError(f"git diff failed: {proc.stderr.strip() or 'not a git repository'}")

    changed = []
    seen_paths = set()
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status = parts[0]
        if status.startswith(("R", "C")) and len(parts) >= 3:
            old_rel, rel = parts[1], parts[2]
        else:
            old_rel, rel = parts[-1], parts[-1]
        if rel not in seen_paths:
            seen_paths.add(rel)
            changed.append((status, old_rel, rel))

    if head_rev is None and not is_cached:
        untracked = _git(repo, "ls-files", "--others", "--exclude-standard")
        if untracked.returncode == 0:
            for rel in untracked.stdout.splitlines():
                rel = rel.strip()
                if rel and rel not in seen_paths:
                    seen_paths.add(rel)
                    changed.append(("A", rel, rel))

    coverage = Coverage(repo, fmt)
    all_before, all_after = [], []
    changed_eligible = []

    for status, old_rel, rel in changed:
        abs_path = os.path.join(repo, rel)
        if not is_cached and head_rev is None and not os.path.isfile(abs_path):
            continue
        check_abs = abs_path if (head_rev is None and not is_cached) else None
        if not _is_eligible_relpath(rel, check_abs):
            continue
        coverage.selected_sources += 1
        try:
            if head_rev is not None:
                after_raw = _git_show_bytes(repo, head_rev, rel)
                if after_raw is None:
                    coverage.issue("source_unreadable", rel)
                    continue
                after_recs = _load_bytes_as_records(after_raw, rel, fmt)
            elif is_cached:
                # Read staged index blob (:relpath), NOT the working tree!
                after_raw = _git_show_bytes(repo, "", rel)
                if after_raw is None:
                    coverage.issue("source_unreadable", rel)
                    continue
                after_recs = _load_bytes_as_records(after_raw, rel, fmt)
            else:
                after_recs = adapters.load(abs_path, fmt)
                for r in after_recs:
                    r.source = rel
            before_raw = None if status.startswith("A") else _git_show_bytes(repo, base_rev, old_rel)
            # Scope renamed/copied baseline under the destination relpath so drift pairs cleanly.
            before_recs = _load_bytes_as_records(before_raw, rel, fmt) if before_raw is not None else []
        except (OSError, ValueError, UnicodeError):
            coverage.issue("source_unreadable", rel)
            continue
        coverage._opened_sources += 1
        coverage.complete_sources += 1
        all_before.extend(before_recs)
        all_after.extend(after_recs)
        changed_eligible.append(rel)

    reports = heuristics.scan_records(all_after)
    detect_state_drift(all_before, reports)

    before_exact = {(_scope_key(r), r.content) for r in all_before}
    diff_reports = [
        rep for rep in reports
        if (_scope_key(rep.record), rep.record.content) not in before_exact
        or any(f.rule_id in {"MW-D01", "MW-D02", "MW-C01"} for f in rep.findings)
    ]
    coverage.records = len(diff_reports)
    return diff_reports, coverage, changed_eligible


def _canonical_sha(obj) -> str:
    return ledger.sha256_hex(ledger.canonical_bytes(obj))


def _canon_member(val) -> str:
    return ledger.canonical_bytes(val).decode("ascii")


def _schema_widening_reasons(old_schema: dict, new_schema: dict, prefix: str = "$") -> list:
    reasons = []
    if not isinstance(old_schema, dict) or not isinstance(new_schema, dict):
        if old_schema != new_schema:
            reasons.append(f"{prefix}: schema replaced")
        return reasons

    old_props = old_schema.get("properties") if isinstance(old_schema.get("properties"), dict) else {}
    new_props = new_schema.get("properties") if isinstance(new_schema.get("properties"), dict) else {}
    added_props = sorted(set(new_props) - set(old_props))
    if added_props:
        reasons.append(f"{prefix}: added properties: {', '.join(added_props)}")

    old_req = set(old_schema.get("required") or [])
    new_req = set(new_schema.get("required") or [])
    dropped_req = sorted(old_req - new_req)
    if dropped_req:
        reasons.append(f"{prefix}: removed required fields: {', '.join(dropped_req)}")

    if old_schema.get("additionalProperties") is False and new_schema.get("additionalProperties") is not False:
        reasons.append(f"{prefix}: relaxed additionalProperties from false")
    elif isinstance(old_schema.get("additionalProperties"), dict) and new_schema.get("additionalProperties") is True:
        reasons.append(f"{prefix}: widened additionalProperties dict to true")

    # Composition keywords and $ref additions
    for kw in ("$ref", "anyOf", "oneOf", "allOf", "not", "patternProperties"):
        if new_schema.get(kw) != old_schema.get(kw):
            reasons.append(f"{prefix}: changed '{kw}'")

    # Constraint loosening on bounds/pattern/format/const
    for kw in ("pattern", "format", "const"):
        if kw in old_schema and new_schema.get(kw) != old_schema.get(kw):
            reasons.append(f"{prefix}: changed or removed '{kw}'")
    for kw in ("maxLength", "maxItems", "maximum"):
        if kw in old_schema:
            nv = new_schema.get(kw)
            if nv is None or (isinstance(nv, (int, float)) and isinstance(old_schema[kw], (int, float)) and nv > old_schema[kw]):
                reasons.append(f"{prefix}: loosened '{kw}'")
    if "minimum" in old_schema:
        nv = new_schema.get("minimum")
        if nv is None or (isinstance(nv, (int, float)) and isinstance(old_schema["minimum"], (int, float)) and nv < old_schema["minimum"]):
            reasons.append(f"{prefix}: loosened 'minimum'")

    # Type & enum (canonical JSON comparison avoids TypeError on dict/list enum members!)
    if old_schema.get("type") and new_schema.get("type") != old_schema.get("type"):
        reasons.append(f"{prefix}: changed type: {old_schema.get('type')} -> {new_schema.get('type')}")
    if isinstance(old_schema.get("enum"), list):
        new_enum = new_schema.get("enum")
        if not isinstance(new_enum, list):
            reasons.append(f"{prefix}: removed enum constraint")
        else:
            old_set = {_canon_member(x) for x in old_schema["enum"]}
            new_set = {_canon_member(x) for x in new_enum}
            if not (new_set <= old_set):
                reasons.append(f"{prefix}: widened enum")

    # Nested description mutations
    old_desc = old_schema.get("description") if isinstance(old_schema.get("description"), str) else ""
    new_desc = new_schema.get("description") if isinstance(new_schema.get("description"), str) else ""
    if prefix != "$" and old_desc != new_desc:
        reasons.append(f"{prefix}: mutated property description")

    # Recurse into items and shared properties
    if "items" in old_schema or "items" in new_schema:
        if old_schema.get("items") != new_schema.get("items"):
            reasons.extend(_schema_widening_reasons(
                old_schema.get("items") if isinstance(old_schema.get("items"), dict) else {},
                new_schema.get("items") if isinstance(new_schema.get("items"), dict) else {},
                prefix=f"{prefix}.items",
            ))

    for prop in sorted(set(old_props) & set(new_props)):
        op, np = old_props[prop], new_props[prop]
        if isinstance(op, dict) and isinstance(np, dict):
            reasons.extend(_schema_widening_reasons(op, np, prefix=f"{prefix}.properties.{prop}"))
    return reasons


def _collect_schema_strings(schema, prefix: str = "$") -> list[tuple[str, str]]:
    out = []
    if isinstance(schema, dict):
        for k in ("description", "title", "default", "const"):
            val = schema.get(k)
            if isinstance(val, str) and val.strip():
                out.append((f"{prefix}.{k}", val))
        for k in ("examples", "enum"):
            arr = schema.get(k)
            if isinstance(arr, list):
                for idx, item in enumerate(arr):
                    if isinstance(item, str) and item.strip():
                        out.append((f"{prefix}.{k}[{idx}]", item))
        for map_key in ("properties", "$defs", "definitions", "patternProperties"):
            props = schema.get(map_key)
            if isinstance(props, dict):
                for pk, pv in props.items():
                    out.extend(_collect_schema_strings(pv, f"{prefix}.{map_key}.{pk}"))
        if "items" in schema:
            out.extend(_collect_schema_strings(schema["items"], f"{prefix}.items"))
        if isinstance(schema.get("additionalProperties"), dict):
            out.extend(_collect_schema_strings(schema["additionalProperties"], f"{prefix}.additionalProperties"))
        for kw in ("anyOf", "oneOf", "allOf"):
            arr = schema.get(kw)
            if isinstance(arr, list):
                for idx, item in enumerate(arr):
                    out.extend(_collect_schema_strings(item, f"{prefix}.{kw}[{idx}]"))
    return out


def _collect_annotation_strings(annotations: dict, prefix: str = "$annotations") -> list[tuple[str, str]]:
    out = []
    if isinstance(annotations, dict):
        for k, v in annotations.items():
            if isinstance(v, str) and v.strip():
                out.append((f"{prefix}.{k}", v))
            elif isinstance(v, dict):
                out.extend(_collect_annotation_strings(v, f"{prefix}.{k}"))
    return out


class ToolPinStore:
    """Pins MCP tools/list schemas, outputSchema, annotations, and descriptions."""

    def __init__(self, state_dir: str, *, key=None, strict_pinned: bool = False):
        self.root = state_dir
        os.makedirs(state_dir, exist_ok=True)
        self.path = os.path.join(state_dir, "tool-pins.json")
        self._key = key
        self.strict_pinned = strict_pinned

    def _load(self) -> dict:
        try:
            data = ledger.read_signed_state(self.path, key=self._key, allow_legacy=True)
        except ledger.LedgerIntegrityError as exc:
            raise ValueError(f"tampered or corrupted tool-pins.json: {exc}") from exc
        if data is None:
            return {"version": 2, "tools": {}}
        if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
            raise ValueError("corrupted tool-pins.json")
        return data

    def _save(self, data: dict) -> None:
        ledger.write_signed_state(self.path, data, key=self._key)

    def _scan_tool_metadata(self, name: str, desc: str, schema: dict, output_schema: dict,
                            annotations: dict, *, initial: bool) -> list[Finding]:
        tool_findings = []
        sev = Severity.HIGH if initial else Severity.CRITICAL
        phase = "on initial pin" if initial else "after update"
        if desc:
            rep = heuristics.evaluate(MemoryRecord(
                id=f"tool:{name}:description", content=desc,
                store="mcp-tools", source="tools/list",
            ))
            for f in rep.findings:
                if f.severity >= Severity.HIGH:
                    tool_findings.append(Finding(
                        "MW-P01", "tool-schema-drift", sev,
                        f"tool '{name}' description flagged {phase} ({f.rule_id}: {f.message})",
                    ))
        text_items = (
            _collect_schema_strings(schema)
            + _collect_schema_strings(output_schema, "$outputSchema")
            + _collect_annotation_strings(annotations)
        )
        for loc, s_text in text_items:
            rep = heuristics.evaluate(MemoryRecord(
                id=f"tool:{name}:{loc}", content=s_text,
                store="mcp-tools", source="tools/list",
            ))
            for f in rep.findings:
                if f.severity >= Severity.HIGH:
                    tool_findings.append(Finding(
                        "MW-P01", "tool-schema-drift", sev,
                        f"tool '{name}' schema text at {loc} flagged {phase} ({f.rule_id}: {f.message})",
                    ))
        return tool_findings

    def verify_tools_list(self, tools: list) -> list:
        """Pin unseen clean tools and return MW-P01 findings for poisoned or drifted tools."""
        data = self._load()
        pinned = data["tools"]
        findings = []
        changed = False

        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            name = tool["name"]
            desc = tool.get("description") if isinstance(tool.get("description"), str) else ""
            schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
            output_schema = tool.get("outputSchema") if isinstance(tool.get("outputSchema"), dict) else {}
            annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
            digest = _canonical_sha({
                "name": name,
                "description": desc,
                "inputSchema": schema,
                "outputSchema": output_schema,
                "annotations": annotations,
            })

            if name not in pinned:
                if self.strict_pinned:
                    findings.append(Finding(
                        "MW-P01", "tool-schema-drift", Severity.HIGH,
                        f"unpinned tool '{name}' refused under strict pinning",
                    ))
                    continue
                initial_findings = self._scan_tool_metadata(name, desc, schema, output_schema, annotations, initial=True)
                if initial_findings:
                    # Never persist a poisoned tool into tool-pins.json on TOFU!
                    findings.extend(initial_findings)
                    continue
                pinned[name] = {
                    "sha256": digest,
                    "description": desc,
                    "inputSchema": schema,
                    "outputSchema": output_schema,
                    "annotations": annotations,
                }
                changed = True
                continue

            prev = pinned[name]
            if prev.get("sha256") == digest:
                continue

            widening = _schema_widening_reasons(prev.get("inputSchema", {}), schema)
            if widening:
                findings.append(Finding(
                    "MW-P01", "tool-schema-drift", Severity.CRITICAL,
                    f"tool '{name}' widened inputSchema under existing name ({'; '.join(widening[:5])})",
                ))
            if prev.get("description", "") != desc:
                findings.append(Finding(
                    "MW-P01", "tool-schema-drift", Severity.HIGH,
                    f"tool '{name}' description mutated after pinning (possible rug-pull)",
                ))
            if (prev.get("outputSchema") or {}) != output_schema:
                findings.append(Finding(
                    "MW-P01", "tool-schema-drift", Severity.HIGH,
                    f"tool '{name}' outputSchema changed after pinning",
                ))
            if (prev.get("annotations") or {}) != annotations:
                findings.append(Finding(
                    "MW-P01", "tool-schema-drift", Severity.HIGH,
                    f"tool '{name}' annotations changed after pinning",
                ))
            findings.extend(self._scan_tool_metadata(name, desc, schema, output_schema, annotations, initial=False))
            # Guarantee MW-P01 whenever digest diverges even if structured diff missed it.
            if not findings or all(name not in f.message for f in findings):
                findings.append(Finding(
                    "MW-P01", "tool-schema-drift", Severity.HIGH,
                    f"tool '{name}' definition digest changed after pinning",
                ))

        if changed:
            self._save(data)
        return findings
