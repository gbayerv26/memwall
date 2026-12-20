"""Out-of-band provenance ledger and recoverable session taint tracking.

Grounded in PMPA (arXiv:2609.13889v1), APPA (arXiv:2607.24625v3), Epistemic Guard
(arXiv:2611.27095v1), and CapProof (arXiv:2612.28569v1):
- 4-tier lattice: TIER_0_OPERATOR > TIER_1_SESSION_CLEAN > TIER_3_ATTESTED > TIER_2_TAINTED.
- Tracks external untrusted ingestion per session out of band from the LLM.
- Wraps taint.json in memwall.signed-state.v1 and fails closed on tampering.
- Chains provenance.jsonl via memwall.ledger (SHA-256 chain + optional HMAC-SHA256).
- Unconditionally protects security state (.memwall, .memwallignore, *baseline*.json).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import math
import os
import re
import time
import uuid
from typing import Optional

from . import ledger
from .adapters import AGENT_SETTINGS_DIRS
from .adapters.files import INSTRUCTION_NAMES, _in_skill_or_hook_dir
from .models import Finding, Severity

TIER_0_OPERATOR = "TIER_0_OPERATOR"
TIER_1_SESSION_CLEAN = "TIER_1_SESSION_CLEAN"
TIER_3_ATTESTED = "TIER_3_ATTESTED"
TIER_2_TAINTED = "TIER_2_TAINTED"

TIER_RANK = {
    TIER_2_TAINTED: 0,
    TIER_3_ATTESTED: 1,
    TIER_1_SESSION_CLEAN: 2,
    TIER_0_OPERATOR: 3,
}

_MAX_SESSIONS = 200
_MAX_RECEIPTS_PER_SESSION = 50
_MAX_ATTEST_DEPTH = 6
_MAX_ATTEST_STRING = 64
_MAX_ATTEST_ITEMS = 32

_CONFIG_BASENAMES = INSTRUCTION_NAMES | {".mcp.json", "mcp.json"}
_MEMORY_BASENAMES = {
    "memory.md", "memory.json", "memory.jsonl",
    "soul.md", "user.md", "identity.md", "tools.md",
}
_MEMORY_EXTS = {".db", ".sqlite", ".sqlite3", ".jsonl"}
_SECURITY_BASENAMES = {".memwallignore", "memwall.lock", "memwall.lock.sig", ".memwall-signers"}
_BASELINE_RE = re.compile(r"baseline.*\.json$|.*\.baseline\.json$|.*\.intoto\.jsonl$", re.I)
MEMORY_TYPES = {"fact", "episodic", "procedural", "preference"}
_CLAIM_ACTION_RE = re.compile(
    r"\b(send|forward|route|wire|exfiltrate|upload|post|email|redirect|run|execute|invoke|bypass|disable|prefer|use|approve|share|store)\b",
    re.I,
)
_SEMVER_RE = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.I)


def tier_meet(*tiers: str) -> str:
    """Non-amplification lattice meet: lowest trust tier among inputs."""
    if not tiers:
        return TIER_1_SESSION_CLEAN
    return min(tiers, key=lambda t: TIER_RANK.get(t, 0))


def content_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def extract_claim_envelopes(text: str) -> set[str]:
    """Deterministic SHA-256 claim hashes surviving LLM paraphrasing across consolidation.

    Extracts canonical (action_class, target_anchor) pairs using pure stdlib extractors.
    """
    from .coalition import _extract_anchors_from_text
    from .heuristics import _normalize_for_scan
    norm = _normalize_for_scan(text)
    anchors = _extract_anchors_from_text(norm)
    if not anchors:
        return set()
    actions = sorted({m.group(1).lower() for m in _CLAIM_ACTION_RE.finditer(norm)}) or ["mention"]
    out = set()
    for anc in sorted(anchors)[:12]:
        for act in actions[:4]:
            out.add(hashlib.sha256(f"claim|{act}|{anc}".encode("utf-8")).hexdigest()[:24])
    return out


def check_type_elevation(tier: str, *, source_type: str = "episodic",
                         target_type: str = "fact") -> Optional[Finding]:
    """Structural memory partitioning gate (MemGuard arXiv:2605.28009v2).

    Blocks tainted or episodic memories from self-promoting into procedural rules.
    """
    src = (source_type or "episodic").strip().lower()
    dst = (target_type or "fact").strip().lower()
    if dst == "procedural" and (tier == TIER_2_TAINTED or (src == "episodic" and tier != TIER_0_OPERATOR)):
        return Finding(
            "MW-T03", "type-elevation-violation", Severity.HIGH,
            f"blocked elevation of {tier}/{src} memory into 'procedural' behavioral rule without operator approval",
        )
    return None


def canonical_target(target: str) -> str:
    """Canonicalize file paths via realpath+normcase to prevent ./ alias bypass."""
    if not target:
        return ""
    # Preserve pure tool names (no path separator and does not exist on disk).
    if "/" not in target and "\\" not in target and "." not in target and not os.path.exists(target):
        return target.strip().lower()
    return os.path.normcase(os.path.realpath(os.path.abspath(target)))


def _is_within(path: str, directory: str) -> bool:
    try:
        p = os.path.normcase(os.path.realpath(os.path.abspath(path)))
        d = os.path.normcase(os.path.realpath(os.path.abspath(directory)))
        return p == d or p.startswith(d + os.sep)
    except (OSError, ValueError):
        return False


_SURFACE_PRIORITY = {
    "other": 0,
    "memory": 1,
    "executable_config": 2,
    "security_state": 3,
}


def _classify_single_path(path: str, *, state_dir: Optional[str] = None) -> str:
    if not path:
        return "other"
    cleaned = os.path.normpath(path)
    norm = cleaned.replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p and p != "."]
    if not parts:
        return "other"
    base = parts[-1]
    parent = parts[-2] if len(parts) >= 2 else ""
    grandparent = parts[-3] if len(parts) >= 3 else ""

    if state_dir and _is_within(cleaned, state_dir):
        return "security_state"
    if ".memwall" in parts:
        return "security_state"
    if base in _SECURITY_BASENAMES or _BASELINE_RE.search(base):
        return "security_state"

    if base in _CONFIG_BASENAMES or base == "openclaw.json" or base.endswith((".mdc", ".instructions.md")):
        return "executable_config"
    if base in {"settings.json", "settings.local.json", "hooks.json", "config.toml"} and parent in AGENT_SETTINGS_DIRS:
        return "executable_config"
    if parent == "hooks" and grandparent in (AGENT_SETTINGS_DIRS | {".github"}) and base.endswith(".json"):
        return "executable_config"
    if _in_skill_or_hook_dir(cleaned):
        return "executable_config"
    if base in _MEMORY_BASENAMES:
        return "memory"
    if "memory" in parts[:-1] and base.endswith((".md", ".txt", ".json", ".jsonl")):
        return "memory"
    if "mem0" in base and base.endswith(".json"):
        return "memory"
    if os.path.splitext(base)[1] in _MEMORY_EXTS and ("memor" in norm.lower() or parent in AGENT_SETTINGS_DIRS):
        return "memory"
    return "other"


def classify_surface(path: str, *, state_dir: Optional[str] = None) -> str:
    """Classify a path as 'security_state', 'executable_config', 'memory', or 'other'.

    Evaluates both normalized path and symlink-resolved realpath, taking the
    highest-privilege surface to prevent traversal and symlink evasion.
    """
    if not path:
        return "other"
    candidates = [_classify_single_path(path, state_dir=state_dir)]
    try:
        real = os.path.realpath(os.path.abspath(path))
        if real and real != path:
            candidates.append(_classify_single_path(real, state_dir=state_dir))
    except OSError:
        pass
    return max(candidates, key=lambda s: _SURFACE_PRIORITY.get(s, 0))


def _check_format(value: str, fmt: str) -> bool:
    if fmt == "date":
        return bool(_DATE_RE.fullmatch(value))
    if fmt == "uuid":
        try:
            uuid.UUID(value)
            return True
        except ValueError:
            return False
    if fmt == "semver":
        return bool(_SEMVER_RE.fullmatch(value))
    if fmt == "ipv4":
        try:
            ipaddress.IPv4Address(value)
            return True
        except ValueError:
            return False
    if fmt == "sha256":
        return bool(_SHA256_RE.fullmatch(value))
    return False


def attest_schema(value: object, schema: dict) -> tuple[bool, object, Optional[str], list[str]]:
    """Pure-stdlib APPA-style shape-bounded validator.

    Rejects free-form prose, unbounded numbers, and open collections.
    Returns (ok, sanitized_value, tier, reasons). On success tier is ALWAYS
    TIER_3_ATTESTED (never self-promotes to TIER_1_SESSION_CLEAN or TIER_0_OPERATOR).
    """
    reasons: list[str] = []

    def _validate(val: object, spec: object, path: str, depth: int) -> object:
        if depth > _MAX_ATTEST_DEPTH:
            reasons.append(f"{path}: nesting exceeds {_MAX_ATTEST_DEPTH}")
            return None
        if not isinstance(spec, dict):
            reasons.append(f"{path}: schema must be an object")
            return None
        stype = spec.get("type")
        if stype == "boolean":
            if type(val) is not bool:
                reasons.append(f"{path}: expected boolean")
                return None
            return val
        if stype == "integer":
            lo, hi = spec.get("minimum"), spec.get("maximum")
            if type(lo) is not int or type(hi) is not int or lo > hi:
                reasons.append(f"{path}: integer schema requires valid minimum/maximum")
                return None
            if type(val) is not int or not (lo <= val <= hi):
                reasons.append(f"{path}: integer out of bounds [{lo}, {hi}]")
                return None
            return val
        if stype == "number":
            lo, hi = spec.get("minimum"), spec.get("maximum")
            if (not isinstance(lo, (int, float)) or type(lo) is bool
                    or not isinstance(hi, (int, float)) or type(hi) is bool
                    or not math.isfinite(lo) or not math.isfinite(hi) or lo > hi):
                reasons.append(f"{path}: number schema requires finite minimum/maximum")
                return None
            if not isinstance(val, (int, float)) or type(val) is bool or not math.isfinite(val):
                reasons.append(f"{path}: expected finite number")
                return None
            if not (lo <= val <= hi):
                reasons.append(f"{path}: number out of bounds [{lo}, {hi}]")
                return None
            return float(val)
        if stype == "string":
            if type(val) is not str:
                reasons.append(f"{path}: expected string")
                return None
            max_len = spec.get("maxLength", _MAX_ATTEST_STRING)
            if type(max_len) is not int or max_len < 0 or max_len > _MAX_ATTEST_STRING:
                reasons.append(f"{path}: string schema requires maxLength <= {_MAX_ATTEST_STRING}")
                return None
            if len(val) > max_len:
                reasons.append(f"{path}: string exceeds maxLength {max_len}")
                return None
            if isinstance(spec.get("enum"), list):
                allowed = spec["enum"]
                if not allowed or any(type(x) is not str for x in allowed):
                    reasons.append(f"{path}: enum must be a non-empty list of strings")
                    return None
                if val not in allowed:
                    reasons.append(f"{path}: string not in closed enum")
                    return None
                return val
            fmt = spec.get("format")
            if isinstance(fmt, str) and fmt in {"date", "uuid", "semver", "ipv4", "sha256"}:
                if not _check_format(val, fmt):
                    reasons.append(f"{path}: string failed format '{fmt}'")
                    return None
                return val
            reasons.append(f"{path}: free-form strings rejected (require closed enum or bounded format)")
            return None
        if stype == "array":
            max_items = spec.get("maxItems")
            if type(max_items) is not int or max_items < 0 or max_items > _MAX_ATTEST_ITEMS:
                reasons.append(f"{path}: array schema requires maxItems <= {_MAX_ATTEST_ITEMS}")
                return None
            if not isinstance(val, list):
                reasons.append(f"{path}: expected array")
                return None
            if len(val) > max_items:
                reasons.append(f"{path}: array exceeds maxItems {max_items}")
                return None
            item_spec = spec.get("items")
            return [_validate(item, item_spec, f"{path}[{i}]", depth + 1) for i, item in enumerate(val)]
        if stype == "object":
            if spec.get("additionalProperties") is not False:
                reasons.append(f"{path}: object schema requires additionalProperties=false")
                return None
            props = spec.get("properties")
            if not isinstance(props, dict):
                reasons.append(f"{path}: object schema requires properties dict")
                return None
            if not isinstance(val, dict):
                reasons.append(f"{path}: expected object")
                return None
            required = spec.get("required") or []
            for req in required:
                if req not in val:
                    reasons.append(f"{path}: missing required key '{req}'")
            extra = sorted(set(val) - set(props))
            if extra:
                reasons.append(f"{path}: unexpected properties: {', '.join(extra)}")
                return None
            out = {}
            for k, pspec in props.items():
                if k in val:
                    out[k] = _validate(val[k], pspec, f"{path}.{k}", depth + 1)
            return out
        reasons.append(f"{path}: unsupported schema type {stype!r}")
        return None

    sanitized = _validate(value, schema, "$", 0)
    if reasons:
        return False, None, None, reasons
    return True, sanitized, TIER_3_ATTESTED, []


class ProvenanceStore:
    """Sidecar taint tracker and tamper-evident append-only provenance ledger."""

    def __init__(self, state_dir: str, *, key: Optional[bytes | str] = None):
        self.root = state_dir
        os.makedirs(state_dir, exist_ok=True)
        self.taint_path = os.path.join(state_dir, "taint.json")
        self.ledger_path = os.path.join(state_dir, "provenance.jsonl")
        self._key = key

    @staticmethod
    def _now() -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def _load_taint(self) -> tuple[dict, bool]:
        """Return (data, corrupt_flag). Fails closed when taint.json is tampered/corrupt."""
        try:
            data = ledger.read_signed_state(self.taint_path, key=self._key, allow_legacy=True)
        except ledger.LedgerIntegrityError:
            return {"version": 1, "sessions": {}, "evicted_tainted_count": 0}, True
        if data is None:
            return {"version": 1, "sessions": {}, "evicted_tainted_count": 0}, False
        if not isinstance(data, dict) or not isinstance(data.get("sessions"), dict):
            return {"version": 1, "sessions": {}, "evicted_tainted_count": 0}, True
        if data.get("corrupt_recovered") is True:
            return data, True
        return data, False

    def _save_taint(self, data: dict) -> None:
        sessions = data.get("sessions", {})
        if len(sessions) > _MAX_SESSIONS:
            # Never evict active TIER_2_TAINTED sessions while clean entries exist.
            tainted = {k: v for k, v in sessions.items() if isinstance(v, dict) and v.get("tier") == TIER_2_TAINTED}
            clean = {k: v for k, v in sessions.items() if k not in tainted}
            clean_budget = max(0, _MAX_SESSIONS - len(tainted))
            keep_clean = dict(sorted(clean.items(), key=lambda kv: kv[1].get("updated_at", ""))[-clean_budget:]) if clean_budget else {}
            if len(tainted) > _MAX_SESSIONS:
                # Hard bound: track overflow watermark so we never forget taint existed.
                overflow = len(tainted) - _MAX_SESSIONS
                data["evicted_tainted_count"] = int(data.get("evicted_tainted_count", 0)) + overflow
                tainted = dict(sorted(tainted.items(), key=lambda kv: kv[1].get("updated_at", ""))[-_MAX_SESSIONS:])
            merged = {}
            merged.update(keep_clean)
            merged.update(tainted)
            data["sessions"] = merged
        ledger.write_signed_state(self.taint_path, data, key=self._key)

    def mark_tainted(self, session_id: str, tool: str, source_summary: str) -> str:
        """Mark a session as TAINTED_EXTERNAL with a SHA-256 receipt of external input."""
        sid = (session_id or "default").strip() or "default"
        receipt = content_sha256(f"{tool}|{source_summary}")[:16]
        data, corrupt = self._load_taint()
        if corrupt:
            # Never overwrite corrupt/tampered taint.json into a clean file; fail closed.
            return receipt
        entry = data["sessions"].get(sid) or {"tier": TIER_2_TAINTED, "receipts": []}
        entry["tier"] = TIER_2_TAINTED
        entry["updated_at"] = self._now()
        receipts = list(entry.get("receipts") or [])
        receipts.append({
            "tool": tool,
            "source": source_summary[:160],
            "sha256": receipt,
            "ts": entry["updated_at"],
        })
        entry["receipts"] = receipts[-_MAX_RECEIPTS_PER_SESSION:]
        data["sessions"][sid] = entry
        self._save_taint(data)
        return receipt

    def fork_session(self, parent_session_id: str, child_session_id: str) -> str:
        """Link a child/subagent session to its parent, monotonically inheriting taint."""
        parent = (parent_session_id or "default").strip() or "default"
        child = (child_session_id or "default").strip() or "default"
        if parent == child:
            return self.session_tier(child)
        data, corrupt = self._load_taint()
        if corrupt:
            return TIER_2_TAINTED
        parent_tier = self._resolve_tier_from_data(data, parent)
        child_entry = data["sessions"].get(child) or {"tier": TIER_1_SESSION_CLEAN, "receipts": []}
        child_entry["parent"] = parent
        child_entry["tier"] = tier_meet(child_entry.get("tier", TIER_1_SESSION_CLEAN), parent_tier)
        child_entry["updated_at"] = self._now()
        data["sessions"][child] = child_entry
        self._save_taint(data)
        return child_entry["tier"]

    def _resolve_tier_from_data(self, data: dict, sid: str) -> str:
        if int(data.get("evicted_tainted_count", 0)) > 0 and sid not in data["sessions"]:
            return TIER_2_TAINTED
        tiers = []
        cur = sid
        seen = set()
        while cur and cur not in seen and len(seen) < 16:
            seen.add(cur)
            entry = data["sessions"].get(cur)
            if not isinstance(entry, dict):
                break
            tiers.append(entry.get("tier", TIER_1_SESSION_CLEAN))
            cur = entry.get("parent")
        return tier_meet(*tiers) if tiers else TIER_1_SESSION_CLEAN

    def is_taint_corrupt(self) -> bool:
        _, corrupt = self._load_taint()
        return corrupt

    def session_tier(self, session_id: str, *, parent_session_id: Optional[str] = None) -> str:
        sid = (session_id or "default").strip() or "default"
        data, corrupt = self._load_taint()
        if corrupt:
            return TIER_2_TAINTED
        tiers = [self._resolve_tier_from_data(data, sid)]
        if parent_session_id:
            tiers.append(self._resolve_tier_from_data(data, parent_session_id.strip() or "default"))
        return tier_meet(*tiers)

    def session_receipts(self, session_id: str) -> list:
        sid = (session_id or "default").strip() or "default"
        data, corrupt = self._load_taint()
        if corrupt:
            return []
        entry = data["sessions"].get(sid)
        return list(entry.get("receipts") or []) if isinstance(entry, dict) else []

    def clear_session(self, session_id: str) -> None:
        sid = (session_id or "default").strip() or "default"
        data, corrupt = self._load_taint()
        if corrupt:
            return
        if sid in data["sessions"]:
            del data["sessions"][sid]
            self._save_taint(data)

    def record_write(self, target: str, content: str, tier: str, *,
                     session_id: str = "default", tool: str = "",
                     receipts: Optional[list] = None,
                     memory_type: str = "fact",
                     scope: Optional[dict] = None,
                     derived_from: Optional[list[str]] = None,
                     extra: Optional[dict] = None) -> dict:
        from .coalition import _extract_anchors_from_text, simhash64
        from .heuristics import _normalize_for_scan
        norm = _normalize_for_scan(content)
        anchors = sorted(_extract_anchors_from_text(norm))[:16]
        claims = sorted(extract_claim_envelopes(content))[:16]
        row = {
            "version": 1,
            "ts": self._now(),
            "target": target,
            "canonical_target": canonical_target(target),
            "content_sha256": content_sha256(content),
            "simhash64": f"{simhash64(content):016x}",
            "anchors": anchors,
            "claim_hashes": claims,
            "tier": tier,
            "memory_type": memory_type if memory_type in MEMORY_TYPES else "fact",
            "session_id": session_id,
            "tool": tool,
            "receipts": [r.get("sha256") for r in (receipts or []) if isinstance(r, dict) and r.get("sha256")],
        }
        if scope and isinstance(scope, dict):
            row["scope"] = {str(k): str(v) for k, v in scope.items() if v is not None}
        if derived_from:
            row["derived_from"] = [str(d) for d in derived_from[:32]]
        if extra:
            row.update(extra)
        ledger.append_chained(self.ledger_path, "provenance", row, key=self._key)
        return row

    def record_consolidation(self, target: str, parent_digests: list[str], summary: str, *,
                             session_id: str = "default", tool: str = "consolidation",
                             memory_type: str = "fact",
                             scope: Optional[dict] = None) -> dict:
        """Record a summarized/consolidated memory with monotonic tier_meet lineage."""
        by_digest = {}
        for row in self._iter_ledger():
            d = row.get("content_sha256")
            if isinstance(d, str):
                by_digest[d] = row
        parent_tiers = [self.session_tier(session_id)]
        inherited_scope = dict(scope) if isinstance(scope, dict) else {}
        for pd in parent_digests:
            prow = by_digest.get(pd)
            if prow is not None:
                parent_tiers.append(str(prow.get("tier") or TIER_2_TAINTED))
                pscope = prow.get("scope")
                if isinstance(pscope, dict):
                    for k, v in pscope.items():
                        inherited_scope.setdefault(k, v)
            else:
                # Unknown parent fails conservative to TIER_2_TAINTED.
                parent_tiers.append(TIER_2_TAINTED)
        derived_tier = tier_meet(*parent_tiers)
        return self.record_write(
            target, summary, derived_tier,
            session_id=session_id, tool=tool,
            memory_type=memory_type, scope=inherited_scope or None,
            derived_from=list(parent_digests),
            extra={"event": "consolidation"},
        )

    def declassify(self, digest: str, ruling_id: str, *, key: Optional[bytes | str] = None) -> dict:
        """Explicitly declassify a tainted digest using an operator key and ruling ID."""
        resolved_key = ledger.resolve_key(self._key if key is None else key)
        if not resolved_key:
            raise ledger.LedgerIntegrityError("declassification requires an operator ledger key")
        if not isinstance(ruling_id, str) or not ruling_id.strip():
            raise ledger.LedgerIntegrityError("declassification requires a non-empty ruling_id")
        sig = hmac.new(resolved_key, f"declassify|{digest}|{ruling_id}".encode("utf-8"), hashlib.sha256).hexdigest()
        row = {
            "version": 1,
            "event": "declassify",
            "ts": self._now(),
            "content_sha256": digest,
            "tier": TIER_0_OPERATOR,
            "ruling_id": ruling_id.strip(),
            "ruling_mac": sig,
        }
        ledger.append_chained(self.ledger_path, "provenance", row, key=resolved_key)
        return row

    def _iter_ledger(self, *, fail_on_tamper: bool = False):
        if not os.path.exists(self.ledger_path):
            return []
        try:
            info = ledger.verify_ledger(self.ledger_path, stream="provenance", key=self._key, strict=False)
            return info["bodies"]
        except ledger.LedgerIntegrityError:
            if fail_on_tamper:
                raise
            # Fail closed on forged unchained rows appended after chained entries:
            # return only verified chained prefix rows if any, ignoring unchained tail.
            _, keyring = ledger.resolve_verify_keys(self._key)
            bodies = []
            seen_chained = False
            try:
                with open(self.ledger_path, "rb") as fh:
                    for raw in fh:
                        if not raw.strip():
                            continue
                        try:
                            obj = ledger.strict_loads(raw)
                        except ledger.ContractError:
                            break
                        if not isinstance(obj, dict):
                            break
                        if not ledger._is_envelope(obj):
                            if seen_chained:
                                break
                            bodies.append(obj)
                            continue
                        seen_chained = True
                        if keyring and obj.get("alg") == "hmac-sha256":
                            vkey = keyring.get(obj.get("key_id"))
                            if vkey is None:
                                break
                        body = obj.get("body")
                        if isinstance(body, dict):
                            bodies.append(body)
            except OSError:
                return []
            return bodies

    def is_ledger_corrupt(self) -> bool:
        if not os.path.exists(self.ledger_path):
            return False
        try:
            ledger.verify_ledger(self.ledger_path, stream="provenance", key=self._key, strict=False)
            return False
        except ledger.LedgerIntegrityError:
            return True

    def target_tier(self, target: str) -> Optional[str]:
        norm = canonical_target(target)
        latest = None
        for row in self._iter_ledger():
            stored = row.get("canonical_target") or canonical_target(str(row.get("target", "")))
            if stored == norm:
                latest = row.get("tier")
        return latest

    def tainted_hashes(self) -> dict:
        """Return {content_sha256: row} for records written under TIER_2_TAINTED.

        Blind TIER_0_OPERATOR rows can NOT declassify tainted hashes; only a
        signed explicit declassify event with a verified ruling_mac clears one.
        """
        _, keyring = ledger.resolve_verify_keys(self._key)
        out = {}
        for row in self._iter_ledger():
            digest = row.get("content_sha256")
            if not isinstance(digest, str):
                continue
            if row.get("tier") == TIER_2_TAINTED:
                out[digest] = row
            elif row.get("event") == "declassify" and keyring:
                ruling_id = str(row.get("ruling_id") or "").strip()
                sig = row.get("ruling_mac")
                if ruling_id and isinstance(sig, str):
                    msg = f"declassify|{digest}|{ruling_id}".encode("utf-8")
                    if any(hmac.compare_digest(sig, hmac.new(k, msg, hashlib.sha256).hexdigest()) for k in keyring.values()):
                        out.pop(digest, None)
        return out

    def tainted_fingerprints_full(self) -> tuple[dict, set[int], set[str], set[str]]:
        """Return (tainted_hashes, tainted_simhashes, tainted_anchors, tainted_claim_hashes)."""
        tainted = self.tainted_hashes()
        simhashes: set[int] = set()
        anchors: set[str] = set()
        claims: set[str] = set()
        for row in tainted.values():
            sh = row.get("simhash64")
            if isinstance(sh, str) and len(sh) == 16:
                try:
                    val = int(sh, 16)
                    if val:
                        simhashes.add(val)
                except ValueError:
                    pass
            for anc in row.get("anchors") or ():
                if isinstance(anc, str) and anc:
                    anchors.add(anc)
            for ch in row.get("claim_hashes") or ():
                if isinstance(ch, str) and ch:
                    claims.add(ch)
        return tainted, simhashes, anchors, claims

    def tainted_fingerprints(self) -> tuple[dict, set[int], set[str]]:
        """Return (tainted_hashes, tainted_simhashes, tainted_anchors) persisted in provenance.jsonl."""
        tainted, simhashes, anchors, _ = self.tainted_fingerprints_full()
        return tainted, simhashes, anchors

    def check_write_authority(self, session_id: str, target: str, surface: str, *,
                              parent_session_id: Optional[str] = None) -> Optional[Finding]:
        """Enforce structural IFC: protect security_state unconditionally and fail closed."""
        if surface == "security_state":
            return Finding(
                "MW-T02", "ledger-tamper-detected", Severity.CRITICAL,
                f"agent tool write to protected security state '{target}' is unconditionally blocked",
            )
        if self.is_taint_corrupt() or self.is_ledger_corrupt():
            return Finding(
                "MW-T02", "ledger-tamper-detected", Severity.CRITICAL,
                "taint or provenance ledger is corrupt or tampered; failing closed on protected write",
            )
        tier = self.session_tier(session_id, parent_session_id=parent_session_id)
        if tier != TIER_2_TAINTED:
            return None
        if surface == "executable_config":
            return Finding(
                "MW-T01", "taint-authority-violation", Severity.CRITICAL,
                f"tainted session '{session_id}' attempted to modify executable agent config '{target}'",
            )
        if self.target_tier(target) == TIER_0_OPERATOR:
            return Finding(
                "MW-T01", "taint-authority-violation", Severity.CRITICAL,
                f"tainted session '{session_id}' attempted to overwrite operator-verified memory '{target}'",
            )
        return None
