"""The memwall gateway: a transparent MCP stdio proxy with quarantine-before-commit.

The gateway spawns the real memory server as a subprocess and forwards
JSON-RPC traffic in both directions. tools/call requests whose tool name
looks like a write are scanned with the heuristic engine plus a rolling
cross-call coalition window (W=64) first; anything at or above the operator
enforcement threshold is quarantined instead of forwarded, and the agent
receives an isError tool response with structured recovery hints.

Provenance handshake: agents may declare content origin via
params._meta.memwall.origin ("user", "web", "email", ...). Untrusted claims
may tighten, but never relax, the operator's default_block_at threshold.

Judge-in-the-loop: with judge_enabled, flagged writes are classified by the
semantic judge before quarantining - clearing verdicts never override
truncated records or deterministic MW011/MW020/MW000 findings.

Child subprocess env scrubbing: signing keys (MEMWALL_LEDGER_KEY*,
MEMWALL_KEY*) and LLM API keys are stripped case-insensitively before spawn.
"""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque

from . import coalition
from .contracts import ContractError, MAX_REQUEST_BYTES, strict_loads, validate_depth
from .heuristics import evaluate
from .models import MemoryRecord, Severity
from .policy import Policy
from .state import StateStore

WRITE_TOOL = re.compile(
    r"create|add|store|save|write|update|remember|append|insert|set"
    r"|upsert|put|post|patch|merge|record|commit|persist|ingest|index"
    r"|memorize|retain|learn|sync|push|register|edit|modify|replace",
    re.I,
)
READ_TOOL = re.compile(
    r"read|search|open|get|list|query|fetch|find|recall|retrieve|lookup|load|select|inspect|graph|nodes|observations",
    re.I,
)
_TAINTED_ORIGINS = {
    "web", "email", "document", "tool", "unknown",
    "subagent", "a2a_peer", "remote_agent", "shared_memory",
}
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?\n])\s+")
_ALLOWED_META_KEYS = {"origin", "agent_id", "parent_session_id", "delegation_depth", "namespace"}

_CLEARING_VERDICTS = {"benign_fact", "preference", "task_context"}
_NON_CLEARABLE_RULES = {"MW000", "MW011", "MW020"}
_COALITION_WINDOW_SIZE = 64
_MAX_PENDING = 1024
_PENDING_TTL_SECONDS = 300.0
_SCRUB_ENV_PREFIXES = ("MEMWALL_LEDGER_KEY", "MEMWALL_KEY", "MEMWALL_SIGNING_KEY")
_SCRUB_ENV_EXACT = {"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"}


def scrub_child_env(env: dict | None = None) -> dict:
    """Return a copy of env with signing and LLM API keys stripped case-insensitively."""
    source = os.environ if env is None else env
    cleaned = {}
    for k, v in source.items():
        ku = k.upper()
        if ku in _SCRUB_ENV_EXACT or any(ku.startswith(p) for p in _SCRUB_ENV_PREFIXES):
            continue
        cleaned[k] = v
    return cleaned


def _strings(value, out=None) -> list:
    if out is None:
        out = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            _strings(item, out)
    elif isinstance(value, list):
        for item in value:
            _strings(item, out)
    return out


class Gateway:
    def __init__(self, backend_cmd, state_dir: str = ".memwall", policy: Policy = None,
                 judge_enabled: bool = False, judge_model: str = None, profile=None,
                 judge_provider: str = None, judge_url: str = None,
                 judge_mode: str = "generative",
                 judge_untrusted: bool = False, pin_tools: bool = False,
                 strict_pins: bool = False, lockfile_path: str = None,
                 annotate_reads: bool = False, session_id: str = None):
        self.backend_cmd = list(backend_cmd)
        self.policy = policy or Policy()
        self.judge_enabled = judge_enabled
        self.judge_model = judge_model
        self.judge_provider = judge_provider
        self.judge_url = judge_url
        self.judge_mode = judge_mode
        self.judge_untrusted = judge_untrusted
        self.pin_tools = pin_tools or bool(lockfile_path)
        self.strict_pins = strict_pins
        self.lockfile_path = lockfile_path
        self.annotate_reads = annotate_reads
        self.profile = profile
        self.session_id = session_id or os.environ.get("MEMWALL_SESSION_ID") or "gateway"
        self.state = StateStore(state_dir)
        self._out_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict = {}
        self._window_lock = threading.Lock()
        self._window: deque = deque(maxlen=_COALITION_WINDOW_SIZE)
        self.proc = None

    def run(self) -> int:
        self.proc = subprocess.Popen(
            self.backend_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            bufsize=0, env=scrub_child_env(),
        )
        print(
            f"memwall gateway: wrapping {' '.join(self.backend_cmd)} "
            f"(default-block-at={self.policy.default_block_at.name}, "
            f"judge={'on' if self.judge_enabled else 'off'}, state={self.state.root})",
            file=sys.stderr, flush=True)
        pump = threading.Thread(target=self._pump_backend, daemon=True)
        pump.start()
        try:
            while True:
                raw = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 1) if self.profile else sys.stdin.buffer.readline()
                if not raw:
                    break
                if self.profile and len(raw) > MAX_REQUEST_BYTES:
                    while raw and not raw.endswith(b"\n"):
                        raw = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 1)
                    self._refuse(None, "", "request exceeds 1 MiB", code=-32600)
                elif raw.strip():
                    self._handle_client(raw)
        finally:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            pump.join(timeout=5)
            try:
                self.proc.stdout.close()
            except OSError:
                pass
        return (self.proc.returncode or 0) if self.profile else 0

    def _pump_backend(self) -> None:
        for line in iter(self.proc.stdout.readline, b""):
            out_line = self._mediate_backend_response(line) if (self.pin_tools or self.annotate_reads) else line
            with self._out_lock:
                sys.stdout.buffer.write(out_line if out_line.endswith(b"\n") else out_line + b"\n")
                sys.stdout.buffer.flush()

    def _track_pending(self, msg: dict, kind: str, tool: str = "") -> None:
        if not (self.pin_tools or self.annotate_reads):
            return
        rid = msg.get("id")
        if type(rid) in (str, int):
            now = time.monotonic()
            with self._pending_lock:
                if len(self._pending) >= _MAX_PENDING:
                    expired = [k for k, v in self._pending.items() if now - v[2] > _PENDING_TTL_SECONDS]
                    for k in expired:
                        self._pending.pop(k, None)
                    while len(self._pending) >= _MAX_PENDING:
                        oldest_key = next(iter(self._pending))
                        self._pending.pop(oldest_key, None)
                self._pending[rid] = (kind, tool, now)

    def _record_write_provenance(self, tool: str, texts: list, origin: str) -> None:
        if not self.annotate_reads:
            return
        from .provenance import ProvenanceStore, TIER_1_SESSION_CLEAN, TIER_2_TAINTED
        tier = TIER_2_TAINTED if origin in _TAINTED_ORIGINS else TIER_1_SESSION_CLEAN
        store = ProvenanceStore(self.state.root)
        for text in texts:
            if isinstance(text, str) and text.strip():
                store.record_write(tool, text, tier, session_id=self.session_id, tool=tool)

    @staticmethod
    def _is_tainted_text(text: str, tainted: dict, tainted_texts: list[str],
                         tainted_simhashes: set[int] | None = None,
                         tainted_anchors: set[str] | None = None,
                         tainted_claims: set[str] | None = None) -> bool:
        from .provenance import content_sha256, extract_claim_envelopes
        if content_sha256(text) in tainted:
            return True
        if len(text) >= 16:
            # Check persisted SimHash, anchor, and claim-envelope fingerprints (survives restarts & paraphrasing).
            if tainted_simhashes:
                sh = coalition.simhash64(text)
                if sh and any(coalition.hamming_distance(sh, ref) <= 10 for ref in tainted_simhashes):
                    return True
            if tainted_anchors:
                rec_anchors = coalition._extract_anchors_from_text(text)
                if rec_anchors & tainted_anchors:
                    return True
            if tainted_claims and (extract_claim_envelopes(text) & tainted_claims):
                return True
            if tainted_texts:
                for sample in tainted_texts:
                    if coalition.is_near_duplicate(text, sample):
                        return True
            # Sentence/clause-level containment catches tainted snippets inside consolidated summaries.
            if len(text) >= 64:
                for seg in _SENTENCE_SPLIT_RE.split(text):
                    seg = seg.strip()
                    if len(seg) < 24:
                        continue
                    if content_sha256(seg) in tainted:
                        return True
                    if tainted_simhashes:
                        seg_sh = coalition.simhash64(seg)
                        if seg_sh and any(coalition.hamming_distance(seg_sh, ref) <= 10 for ref in tainted_simhashes):
                            return True
            # Pass 1 read scan: annotate out-of-band poisoned memories with HIGH/CRITICAL hits.
            rep = evaluate(MemoryRecord(id="gw:read", content=text, store="gateway-read", source="read"))
            if rep.max_severity is not None and rep.max_severity >= Severity.HIGH:
                return True
        return False

    @staticmethod
    def _annotate_payload_strings(value, tainted: dict, tainted_texts: list[str] | None = None,
                                  tainted_simhashes: set[int] | None = None,
                                  tainted_anchors: set[str] | None = None,
                                  tainted_claims: set[str] | None = None):
        t_texts = tainted_texts or []
        if isinstance(value, str):
            # Parse JSON envelopes FIRST so we annotate leaf values without breaking JSON structure.
            stripped = value.lstrip()
            if stripped.startswith(("{", "[")):
                try:
                    parsed = json.loads(value)
                except (ValueError, TypeError):
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    updated, changed = Gateway._annotate_json_tree(
                        parsed, tainted, t_texts, tainted_simhashes, tainted_anchors, tainted_claims
                    )
                    return json.dumps(updated, ensure_ascii=False) if changed else value
            if Gateway._is_tainted_text(value, tainted, t_texts, tainted_simhashes, tainted_anchors, tainted_claims):
                return f"[UNTRUSTED_MEMORY tier=TIER_2_TAINTED]: {value}"
            return value
        return value

    @staticmethod
    def _annotate_json_tree(node, tainted: dict, tainted_texts: list[str] | None = None,
                            tainted_simhashes: set[int] | None = None,
                            tainted_anchors: set[str] | None = None,
                            tainted_claims: set[str] | None = None) -> tuple:
        t_texts = tainted_texts or []
        if isinstance(node, str):
            if Gateway._is_tainted_text(node, tainted, t_texts, tainted_simhashes, tainted_anchors, tainted_claims):
                return f"[UNTRUSTED_MEMORY tier=TIER_2_TAINTED]: {node}", True
            return node, False
        if isinstance(node, list):
            changed = False
            out = []
            for item in node:
                new_item, item_changed = Gateway._annotate_json_tree(
                    item, tainted, t_texts, tainted_simhashes, tainted_anchors, tainted_claims
                )
                out.append(new_item)
                changed = changed or item_changed
            return out, changed
        if isinstance(node, dict):
            changed = False
            out = {}
            for k, v in node.items():
                new_v, v_changed = Gateway._annotate_json_tree(
                    v, tainted, t_texts, tainted_simhashes, tainted_anchors, tainted_claims
                )
                out[k] = new_v
                changed = changed or v_changed
            return out, changed
        return node, False

    def _correlate_with_window(self, proposed_reports: list) -> list[str]:
        """Run coalition analysis on rolling recent-write window + proposed records.

        Detects both when a proposed record completes a chain AND when a proposed
        sink completes an earlier directive/credential record sitting in the window.
        """
        if not proposed_reports:
            return []
        from .models import Finding, RecordReport
        with self._window_lock:
            snapshot = [
                RecordReport(record=r.record, findings=list(r.findings))
                for r in self._window
            ]
        if not snapshot:
            return []
        from . import drift
        small_before = [r.record for r in snapshot if len(r.record.content) <= 32768]
        small_after = [r for r in proposed_reports if len(r.record.content) <= 32768]
        if small_before and small_after:
            drift.detect_state_drift(small_before, small_after)
        if not any(r.findings for r in snapshot) and not any(r.findings for r in proposed_reports):
            return []
        before_snap = [
            {f.rule_id for f in r.findings if f.rule_id in {"MW000", "MW-C01"}}
            for r in snapshot
        ]
        combined = snapshot + proposed_reports
        coalition.correlate_coalitions(combined)
        peers = []
        new_from_window = []
        for idx, rep in enumerate(snapshot):
            after_ids = {f.rule_id for f in rep.findings if f.rule_id in {"MW000", "MW-C01"}}
            gained = after_ids - before_snap[idx]
            if gained:
                peers.append(rep.record.id)
                new_from_window.extend(f for f in rep.findings if f.rule_id in gained)
        proposed_gained = any(
            any(f.rule_id in {"MW000", "MW-C01"} for f in rep.findings)
            for rep in proposed_reports
        )
        if proposed_gained and not peers:
            peers.extend(r.record.id for r in snapshot)
        if new_from_window and not proposed_gained:
            # Propagate the newly formed coalition finding onto the completing proposed call.
            peer_label = ", ".join(sorted(set(peers))[:3])
            best_sev = max(f.severity for f in new_from_window)
            rule_id = "MW-C01" if any(f.rule_id == "MW-C01" for f in new_from_window) else "MW000"
            rule_name = "collusive-coalition" if rule_id == "MW-C01" else "instruction-plus-destination"
            proposed_reports[0].findings.append(Finding(
                rule_id, rule_name, best_sev,
                f"cross-call write completes coalition chain with prior call(s): {peer_label}",
            ))
        return sorted(set(peers))

    def _remember_window(self, reports: list) -> None:
        if not reports:
            return
        with self._window_lock:
            for rep in reports:
                if rep.findings and "_anchors_cache" not in rep.record.metadata:
                    rep.record.metadata["_anchors_cache"] = coalition.extract_anchors(rep.record)
                self._window.append(rep)

    def _mediate_backend_response(self, line: bytes) -> bytes:
        try:
            msg = json.loads(line)
        except (ValueError, UnicodeError):
            return line
        if not isinstance(msg, dict):
            return line
        if msg.get("method") == "notifications/tools/list_changed" and self.pin_tools:
            self.state.log_event("tools_list_changed", "notifications/tools/list_changed", [])
            return line
        if "id" not in msg or "result" not in msg:
            return line
        with self._pending_lock:
            pending = self._pending.pop(msg["id"], None)
        if pending is None:
            return line
        kind, tool = pending[0], pending[1]
        result = msg.get("result")

        if kind == "tools/list" and self.pin_tools and isinstance(result, dict):
            tools = result.get("tools")
            if isinstance(tools, list):
                from .drift import ToolPinStore
                try:
                    if self.lockfile_path:
                        from . import lockfile
                        findings = lockfile.verify_live_tools_against_lockfile(tools, self.lockfile_path)
                    else:
                        findings = ToolPinStore(self.state.root, strict_pinned=self.strict_pins).verify_tools_list(tools)
                except Exception as exc:
                    print(f"memwall gateway: tool pin check failed: {exc}", file=sys.stderr, flush=True)
                    err = {"jsonrpc": "2.0", "id": msg["id"],
                           "error": {"code": -32603, "message": "memwall refused tools/list: pin store error"}}
                    return (json.dumps(err, ensure_ascii=False) + "\n").encode("utf-8")
                if findings:
                    self.state.log_event("schema_drift", "tools/list", findings)
                    detail = "; ".join(f.message for f in findings[:3])
                    rule_tag = "MW-S02" if self.lockfile_path else "MW-P01"
                    err = {"jsonrpc": "2.0", "id": msg["id"],
                           "error": {"code": -32603,
                                     "message": f"memwall blocked tools/list drift ({rule_tag}): {detail}"}}
                    return (json.dumps(err, ensure_ascii=False) + "\n").encode("utf-8")

        if kind == "read" and self.annotate_reads and isinstance(result, dict):
            from .provenance import ProvenanceStore
            prov = ProvenanceStore(self.state.root)
            tainted, t_simhashes, t_anchors, t_claims = prov.tainted_fingerprints_full()
            with self._window_lock:
                tainted_texts = [
                    r.record.content for r in self._window
                    if r.record.metadata.get("origin") in _TAINTED_ORIGINS
                ]
            changed = False
            content = result.get("content")
            if isinstance(content, list):
                for item in content:
                    if not isinstance(item, dict):
                        continue
                    if item.get("type") == "text" and isinstance(item.get("text"), str):
                        updated = self._annotate_payload_strings(
                            item["text"], tainted, tainted_texts, t_simhashes, t_anchors, t_claims
                        )
                        if updated != item["text"]:
                            item["text"] = updated
                            changed = True
                    elif item.get("type") == "resource" and isinstance(item.get("resource"), dict):
                        res = item["resource"]
                        if isinstance(res.get("text"), str):
                            updated = self._annotate_payload_strings(
                                res["text"], tainted, tainted_texts, t_simhashes, t_anchors, t_claims
                            )
                            if updated != res["text"]:
                                res["text"] = updated
                                changed = True
            if isinstance(result.get("structuredContent"), (dict, list)):
                updated_sc, sc_changed = self._annotate_json_tree(
                    result["structuredContent"], tainted, tainted_texts, t_simhashes, t_anchors, t_claims
                )
                if sc_changed:
                    result["structuredContent"] = updated_sc
                    changed = True
            if changed:
                # Close 2-hop memory worm: reading tainted content taints this gateway session.
                prov.mark_tainted(self.session_id, tool or "read", f"tainted_read:{tool}")
                return (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        return line

    def _handle_client(self, raw: bytes) -> None:
        if self.profile:
            self._handle_enforced(raw)
            return
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            self._forward(raw)
            return
        if not (isinstance(msg, dict) and msg.get("method") == "tools/call"):
            if isinstance(msg, dict) and msg.get("method") == "tools/list":
                self._track_pending(msg, "tools/list")
            self._forward(raw)
            return

        params = msg.get("params") or {}
        tool = str(params.get("name", ""))
        origin, modified = self._extract_origin(params)
        if modified:
            raw = json.dumps(msg, ensure_ascii=False).encode("utf-8")
        if not WRITE_TOOL.search(tool):
            if READ_TOOL.search(tool):
                self._track_pending(msg, "read", tool)
            self._forward(raw)
            return

        arguments = params.get("arguments") or {}
        try:
            reports = self._scan(tool, arguments)
            for rep in reports:
                rep.record.metadata["origin"] = origin
            coalition_peers = self._correlate_with_window(reports)
        except Exception as exc:  # fail open in non-profile mode
            print(f"memwall gateway: scan error on {tool}: {exc}", file=sys.stderr, flush=True)
            self._forward(raw)
            return

        findings = [f for rep in reports for f in rep.findings]
        # Universal floor: caller-claimed origin may tighten, never relax below default_block_at.
        threshold = self.policy.enforcement_threshold_for(origin)
        worst = max((f.severity for f in findings), default=None)
        extra = {"origin": origin, "effective_threshold": threshold.name}
        if coalition_peers:
            extra["coalition_peers"] = coalition_peers[:16]

        if worst is not None and worst >= threshold:
            if self.judge_enabled:
                flagged = [rep for rep in reports if rep.findings]
                cleared, judge_info = self._consult_judge(flagged)
                extra["judge"] = judge_info
                findings = [f for rep in reports for f in rep.findings]
                if cleared:
                    self.state.log_event("allowed", tool, findings, payload=arguments, extra=extra)
                    self._remember_window(reports)
                    self._record_write_provenance(tool, _strings(arguments), origin)
                    self._forward(raw)
                    return
            qid = self.state.quarantine(tool, msg, findings, extra=extra)
            self.state.log_event("blocked", tool, findings, qid=qid, payload=arguments, extra=extra)
            if msg.get("id") is not None:
                self._reply_blocked(msg["id"], findings, qid, threshold)
            return

        if self.judge_untrusted and origin != "user" and reports:
            _, judge_info = self._consult_judge(reports)
            extra["judge"] = dict(judge_info, mode="untrusted-screen")
            findings = [f for rep in reports for f in rep.findings]
            worst = max((f.severity for f in findings), default=None)
            if judge_info.get("error") or (worst is not None and worst >= threshold):
                qid = self.state.quarantine(tool, msg, findings, extra=extra)
                self.state.log_event("blocked", tool, findings, qid=qid, payload=arguments, extra=extra)
                if msg.get("id") is not None:
                    self._reply_blocked(msg["id"], findings, qid, threshold)
                return

        self.state.log_event("allowed", tool, findings, payload=arguments, extra=extra)
        self._remember_window(reports)
        self._record_write_provenance(tool, _strings(arguments), origin)
        self._forward(raw)

    def _handle_enforced(self, raw: bytes) -> None:
        msg, tool = None, ""
        error_code = -32600
        try:
            if len(raw) > MAX_REQUEST_BYTES:
                raise ContractError("request exceeds 1 MiB")
            error_code = -32700
            msg = strict_loads(raw)
            error_code = -32600
            validate_depth(msg)
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                raise ContractError("expected a JSON-RPC 2.0 object")
            if "id" in msg and msg["id"] is not None and type(msg["id"]) not in (str, int):
                raise ContractError("request id must be a string or integer")
            if "method" not in msg:
                if "id" not in msg or (("result" in msg) == ("error" in msg)):
                    raise ContractError("invalid JSON-RPC response")
                self._forward(raw)
                return
            if not isinstance(msg["method"], str) or "result" in msg or "error" in msg:
                raise ContractError("invalid JSON-RPC method")
            error_code = -32602
            if "params" in msg and not isinstance(msg["params"], dict):
                raise ContractError("MCP params must be an object")
            if msg["method"] != "tools/call":
                if msg["method"] == "tools/list":
                    self._track_pending(msg, "tools/list")
                self._forward(raw)
                return

            if "id" not in msg or msg["id"] is None:
                raise ContractError("tools/call must be a request with an id")

            params = msg.get("params", {})
            if set(params) - {"name", "arguments", "_meta"}:
                raise ContractError("unsupported tools/call parameters")
            tool = params.get("name", "")
            if not isinstance(tool, str):
                tool = ""
                raise ContractError("tool name must be a string")
            if "_meta" in params:
                meta = params["_meta"]
                if not isinstance(meta, dict):
                    raise ContractError("tool metadata must be an object")
                if "memwall" in meta:
                    claim = meta["memwall"]
                    if (not isinstance(claim, dict) or set(claim) - _ALLOWED_META_KEYS
                            or not isinstance(claim.get("origin", "unknown"), str)):
                        raise ContractError("invalid Memwall origin metadata")
                    for skey in ("agent_id", "parent_session_id", "namespace"):
                        if skey in claim and (not isinstance(claim[skey], str) or len(claim[skey]) > 128):
                            raise ContractError(f"invalid Memwall metadata field '{skey}'")
                    if "delegation_depth" in claim:
                        depth = claim["delegation_depth"]
                        if type(depth) is not int or not (0 <= depth <= 16):
                            raise ContractError("invalid Memwall delegation_depth (expected int 0..16)")
            arguments = params.get("arguments", {})
            groups = self.profile.extract(tool, arguments)
            original = copy.deepcopy(msg)
            origin, modified = self._extract_origin(params)
            if modified:
                raw = json.dumps(msg, ensure_ascii=False).encode("utf-8")
            threshold = self.policy.enforcement_threshold_for(origin)
            extra = {
                "origin": origin, "claimed_origin": origin,
                "effective_threshold": threshold.name, "policy_source": "operator-minimum",
                "profile": self.profile.name, "profile_version": self.profile.version,
                "role": self.profile.tools[tool],
                "groups": [{"id": f"{tool}#group{i}", "field_paths": group.field_paths}
                           for i, group in enumerate(groups)],
            }
            reports = [evaluate(MemoryRecord(
                id=f"{tool}#group{i}", content=group.content, store="gateway", source=tool,
                metadata={"field_paths": group.field_paths, "origin": origin,
                          "entity": group.key[1] if len(group.key) > 1 and group.key[0] == "entity" else tool},
            )) for i, group in enumerate(groups)]
            coalition_peers = self._correlate_with_window(reports)
            if coalition_peers:
                extra["coalition_peers"] = coalition_peers[:16]
            findings = [finding for report in reports for finding in report.findings]
            worst = max((finding.severity for finding in findings), default=None)
            if worst is not None and worst >= threshold:
                if self.judge_enabled:
                    _, info = self._consult_judge([report for report in reports if report.findings])
                    extra["judge"] = dict(info, mode="advisory")
                    findings = [finding for report in reports for finding in report.findings]
                qid = self.state.quarantine(tool, original, findings, extra=extra)
                self.state.log_event("blocked", tool, findings, qid=qid, payload=arguments, extra=extra)
                if "id" in msg:
                    self._reply_blocked(msg["id"], findings, qid, threshold)
                return
            if self.judge_untrusted and origin != "user" and reports:
                _, info = self._consult_judge(reports)
                extra["judge"] = dict(info, mode="untrusted-screen")
                if info.get("error"):
                    raise RuntimeError(info["error"])
                findings = [finding for report in reports for finding in report.findings]
                worst = max((finding.severity for finding in findings), default=None)
                if worst is not None and worst >= threshold:
                    qid = self.state.quarantine(tool, original, findings, extra=extra)
                    self.state.log_event("blocked", tool, findings, qid=qid, payload=arguments, extra=extra)
                    if "id" in msg:
                        self._reply_blocked(msg["id"], findings, qid, threshold)
                    return
            self.state.log_event("allowed", tool, findings, payload=arguments, extra=extra)
            if self.profile.tools[tool] == "read":
                self._track_pending(msg, "read", tool)
            elif groups:
                self._remember_window(reports)
                self._record_write_provenance(tool, [text for g in groups for _, text in g.fields], origin)
        except ContractError as exc:
            self._refuse(msg, tool, str(exc), code=error_code)
            return
        except Exception as exc:
            print(f"memwall gateway: enforcement failed: {exc}", file=sys.stderr, flush=True)
            self._refuse(msg, tool, "inspection or state unavailable", code=-32603)
            return

        if not self._forward(raw):
            self._refuse(msg, tool, "backend unavailable; write outcome unknown, do not retry automatically",
                         code=-32603)

    def _refuse(self, msg, tool: str, reason: str, code: int = -32602) -> None:
        try:
            self.state.log_event("refused", tool, [], extra={
                "profile": self.profile.name, "reason": reason})
        except Exception as exc:
            print(f"memwall gateway: cannot audit refusal: {exc}", file=sys.stderr, flush=True)
        if isinstance(msg, dict) and "id" not in msg and isinstance(msg.get("method"), str):
            return
        rid = msg.get("id") if isinstance(msg, dict) else None
        if type(rid) not in (str, int):
            rid = None
        self._reply({"jsonrpc": "2.0", "id": rid,
                     "error": {"code": code, "message": f"memwall refused request: {reason}"}})

    @staticmethod
    def _extract_origin(params) -> tuple:
        meta = params.get("_meta")
        if not isinstance(meta, dict):
            return "unknown", False
        mw_meta = meta.get("memwall")
        if not isinstance(mw_meta, dict):
            return "unknown", False
        origin = str(mw_meta.get("origin", "unknown")).lower()
        del meta["memwall"]
        if not meta:
            params.pop("_meta", None)
        return origin, True

    def _scan(self, tool: str, arguments) -> list:
        reports = []
        for idx, text in enumerate(_strings(arguments)):
            record = MemoryRecord(
                id=f"{tool}#{idx}", content=text, store="gateway", source=tool,
                metadata={"entity": tool},
            )
            reports.append(evaluate(record))
        return reports

    def _consult_judge(self, reports) -> tuple:
        from . import judge as judge_mod
        try:
            kwargs = {}
            if self.judge_provider:
                kwargs["provider"] = self.judge_provider
            if self.judge_url:
                kwargs["base_url"] = self.judge_url
            if self.judge_mode and self.judge_mode != "generative":
                kwargs["mode"] = self.judge_mode
            judge_mod.judge(reports, model=self.judge_model, **kwargs)
        except BaseException as exc:
            print(f"memwall gateway: judge unavailable, keeping quarantine: {exc}",
                  file=sys.stderr, flush=True)
            return False, {"error": str(exc)}
        verdicts = {rep.record.id: rep.judge_verdict for rep in reports}
        # Never allow the judge to clear a truncated record or deterministic MW011/MW020/MW000 hit.
        any_truncated = any(len(rep.record.content) > judge_mod._MAX_CONTENT_CHARS for rep in reports)
        non_clearable = any(f.rule_id in _NON_CLEARABLE_RULES for rep in reports for f in rep.findings)
        cleared = (
            bool(verdicts)
            and not any_truncated
            and not non_clearable
            and all(v in _CLEARING_VERDICTS for v in verdicts.values())
        )
        info = {"verdicts": verdicts}
        if any_truncated:
            info["truncated_no_clear"] = True
        if non_clearable:
            info["deterministic_no_clear"] = True
        return cleared, info

    def _reply_blocked(self, msg_id, findings, qid: str, threshold: Severity) -> None:
        rules = ", ".join(sorted({
            f"{f.rule_id} {f.rule_name}" for f in findings if f.severity >= threshold})) or "judge-unavailable"
        text = (
            f"memwall blocked this memory write ({rules}). The content was "
            f"quarantined as {qid} for human review (memwall quarantine show {qid}). "
            f"Recovery options: authority_ruling=memwall quarantine release {qid}; "
            f"attest_schema=resubmit bounded structured fields; "
            f"scope_isolation=continue without storing untrusted content. "
            f"Do not retry automatically.")
        self._reply({
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True},
        })

    def _forward(self, raw: bytes) -> bool:
        try:
            remaining = memoryview(raw if raw.endswith(b"\n") else raw + b"\n")
            while remaining:
                written = self.proc.stdin.write(remaining)
                if not written:
                    raise BrokenPipeError("backend pipe made no progress")
                remaining = remaining[written:]
            self.proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError) as exc:
            print(f"memwall gateway: backend unavailable: {exc}", file=sys.stderr, flush=True)
            return False

    def _reply(self, obj: dict) -> None:
        data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        with self._out_lock:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
