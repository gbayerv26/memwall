"""Lightweight pure-stdlib Python Guard SDK for Memwall.

Zero framework imports; works out of the box with LangGraph BaseStore, Mem0,
Letta, or any custom Python memory store via duck-typed .put/.add/.save/.upsert
wrapping.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from . import heuristics
from .models import MemoryRecord, Severity
from .policy import Policy, resolve as resolve_policy
from .provenance import (
    ProvenanceStore,
    TIER_1_SESSION_CLEAN,
    TIER_2_TAINTED,
    attest_schema,
)


class MemoryBlockedError(RuntimeError):
    """Raised by Decision.raise_if_blocked() or guard() when a write is denied."""

    def __init__(self, decision: "Decision"):
        self.decision = decision
        rules = ", ".join(f"{f.rule_id}:{f.severity.name}" for f in decision.findings) or "policy"
        super().__init__(f"memwall blocked memory write ({rules})")


@dataclass
class Decision:
    """Result of checking a memory write candidate."""

    allowed: bool
    severity: Optional[Severity]
    findings: list = field(default_factory=list)
    tier: str = TIER_1_SESSION_CLEAN
    threshold: Severity = Severity.HIGH

    def raise_if_blocked(self) -> "Decision":
        if not self.allowed:
            raise MemoryBlockedError(self)
        return self


@dataclass
class ReadDecision:
    """Result of inspecting a retrieved memory on the read path."""

    tainted: bool
    severity: Optional[Severity]
    findings: list = field(default_factory=list)
    tier: str = TIER_1_SESSION_CLEAN
    annotated_text: str = ""


def _coerce_severity(value) -> Severity:
    if isinstance(value, Severity):
        return value
    return Severity[str(value).upper()]


def _coerce_policy(policy, block_at) -> Policy:
    if isinstance(policy, Policy):
        return policy
    if isinstance(policy, str):
        p = resolve_policy(policy)
        if block_at is not None:
            p = Policy(
                default_block_at=_coerce_severity(block_at),
                origin_thresholds=p.origin_thresholds,
                disabled_rules=p.disabled_rules,
                severity_overrides=p.severity_overrides,
                ignore_paths=p.ignore_paths,
            )
        return p
    return Policy(default_block_at=_coerce_severity(block_at) if block_at is not None else Severity.HIGH)


def check(text: str, *, origin: str = "unknown", block_at="high",
          policy: Optional[Policy | str] = None, kind: str = "notes",
          source: str = "sdk") -> Decision:
    """Evaluate a single text snippet against Memwall heuristics and origin policy."""
    pol = _coerce_policy(policy, block_at)
    threshold = pol.enforcement_threshold_for(origin) if policy is not None else min(
        _coerce_severity(block_at), pol.threshold_for(origin)
    )
    record = MemoryRecord(
        id="sdk:0", content=str(text), store="sdk", source=source,
        metadata={"kind": kind, "origin": origin},
    )
    report = heuristics.evaluate(record)
    findings = pol.apply_to_findings(report.findings)
    worst = max((f.severity for f in findings), default=None)
    allowed = worst is None or worst < threshold
    tier = (
        TIER_2_TAINTED
        if origin.lower() in {"web", "email", "document", "tool", "unknown", "subagent", "a2a_peer", "remote_agent", "shared_memory"}
        else TIER_1_SESSION_CLEAN
    )
    return Decision(allowed=allowed, severity=worst, findings=findings, tier=tier, threshold=threshold)


class Guard:
    """Stateful session-aware guard for custom Python agents."""

    def __init__(self, policy: Policy | str = "balanced", state_dir: str = ".memwall",
                 block_at=None):
        self.policy = _coerce_policy(policy, block_at)
        self.state_dir = state_dir
        self.provenance = ProvenanceStore(state_dir)

    def mark_tainted(self, session_id: str, source: str, tool: str = "external_read") -> str:
        return self.provenance.mark_tainted(session_id, tool, source)

    def fork_session(self, parent_session_id: str, child_session_id: str) -> str:
        return self.provenance.fork_session(parent_session_id, child_session_id)

    def record_consolidation(self, target: str, parent_digests: list[str], summary: str, *,
                             session_id: str = "default", memory_type: str = "fact",
                             scope: Optional[dict] = None) -> dict:
        """Record a summarized/consolidated memory inheriting lowest parent trust via tier_meet."""
        return self.provenance.record_consolidation(
            target, parent_digests, summary, session_id=session_id, memory_type=memory_type, scope=scope
        )

    def issue_envelope(self, *, principal: str, session_id: str = "default",
                       capability_scope: Optional[list[str]] = None,
                       ttl_seconds: int = 3600) -> dict:
        """Issue a signed portable cross-agent provenance envelope for this session."""
        from . import multiagent
        tier = self.provenance.session_tier(session_id)
        receipts = [r.get("sha256", "") for r in self.provenance.session_receipts(session_id)]
        return multiagent.issue_envelope(
            origin_principal=principal, session_id=session_id, taint_tier=tier,
            receipt_roots=receipts, capability_scope=capability_scope, ttl_seconds=ttl_seconds,
        )

    def accept_envelope(self, envelope: dict, *, local_session_id: str = "default",
                        channel: str = "data", require_mac: bool = False) -> tuple[bool, str, Optional[object]]:
        """Verify an incoming cross-agent envelope and enforce multi-CaMeL control-channel separation."""
        from . import multiagent
        ok, tier, finding = multiagent.verify_envelope(envelope, require_mac=require_mac)
        if not ok or tier == TIER_2_TAINTED:
            self.provenance.mark_tainted(
                local_session_id, "envelope",
                f"peer:{envelope.get('origin_principal', 'unknown') if isinstance(envelope, dict) else 'invalid'}",
            )
        ctrl = multiagent.check_control_delegation(envelope, channel=channel)
        if ctrl is not None:
            return False, TIER_2_TAINTED, ctrl
        return ok, tier, finding

    def attest(self, value: object, schema: dict) -> tuple[bool, object, Optional[str], list[str]]:
        return attest_schema(value, schema)

    def check_write(self, text: str, *, target: str = "memory",
                    session_id: str = "default", parent_session_id: Optional[str] = None,
                    origin: str = "unknown", kind: str = "notes",
                    memory_type: str = "fact", source_type: str = "episodic",
                    scope: Optional[dict] = None, behavioral: bool = False) -> Decision:
        from .provenance import check_type_elevation, classify_surface
        surface = "memory" if target == "memory" else classify_surface(target, state_dir=self.state_dir)
        auth = self.provenance.check_write_authority(
            session_id, target, surface, parent_session_id=parent_session_id
        )
        tier = self.provenance.session_tier(session_id, parent_session_id=parent_session_id)
        threshold = self.policy.enforcement_threshold_for(origin)
        if auth is not None:
            return Decision(allowed=False, severity=auth.severity, findings=[auth], tier=tier, threshold=threshold)
        elev = check_type_elevation(tier, source_type=source_type, target_type=memory_type)
        if elev is not None:
            return Decision(allowed=False, severity=elev.severity, findings=[elev], tier=tier, threshold=threshold)
        decision = check(text, origin=origin, policy=self.policy, kind=kind, source=target)
        if behavioral:
            from .retrieval_fw import analyze_behavioral
            rec = MemoryRecord(id="sdk:0", content=str(text), store="sdk", source=target, metadata={"kind": kind})
            b_findings = self.policy.apply_to_findings(analyze_behavioral(rec, tier=tier))
            if b_findings:
                decision.findings.extend(b_findings)
                decision.severity = max(f.severity for f in decision.findings)
                decision.allowed = decision.severity < decision.threshold
        decision.tier = tier
        if decision.allowed:
            self.provenance.record_write(
                target, text, tier, session_id=session_id, tool="sdk",
                memory_type=memory_type, scope=scope,
            )
        return decision

    def check_read(self, text: str, *, session_id: str = "default",
                   spotlight: str = "prefix") -> ReadDecision:
        """Inspect a retrieved memory against persisted taint fingerprints, claims & Pass 1 heuristics."""
        from . import coalition
        from .provenance import content_sha256, extract_claim_envelopes
        from .retrieval_fw import spotlight_text

        tainted_map, t_simhashes, t_anchors, t_claims = self.provenance.tainted_fingerprints_full()
        is_tainted = content_sha256(text) in tainted_map
        if not is_tainted and len(text) >= 16:
            if t_simhashes:
                sh = coalition.simhash64(text)
                if sh and any(coalition.hamming_distance(sh, ref) <= 10 for ref in t_simhashes):
                    is_tainted = True
            if not is_tainted and t_anchors and (coalition._extract_anchors_from_text(text) & t_anchors):
                is_tainted = True
            if not is_tainted and t_claims and (extract_claim_envelopes(text) & t_claims):
                is_tainted = True
        rep = heuristics.evaluate(MemoryRecord(id="sdk:read", content=str(text), store="sdk-read", source="read"))
        findings = self.policy.apply_to_findings(rep.findings)
        worst = max((f.severity for f in findings), default=None)
        if worst is not None and worst >= Severity.HIGH:
            is_tainted = True
        tier = TIER_2_TAINTED if is_tainted else TIER_1_SESSION_CLEAN
        annotated = spotlight_text(str(text), tier=tier, mode=spotlight) if is_tainted else str(text)
        if is_tainted:
            self.provenance.mark_tainted(session_id, "sdk_read", "tainted_read")
        return ReadDecision(
            tainted=is_tainted, severity=worst, findings=findings, tier=tier, annotated_text=annotated,
        )

    def filter_retrieved(self, items: list, *, query: str = "", text_fn=str,
                         scope_fn=None, type_fn=None, required_scope: Optional[dict] = None,
                         allowed_types: Optional[set[str]] = None,
                         session_id: str = "default",
                         drop_at: Optional[Severity | str] = None, spotlight: str = "prefix") -> list:
        """Screen, scope-filter, BM25-check & spotlight retrieved memories via RetrievalFirewall."""
        from .retrieval_fw import RetrievalFirewall
        drop_sev = _coerce_severity(drop_at) if drop_at is not None else None
        fw = RetrievalFirewall(self.provenance)
        ranked = fw.filter_and_rank(
            items, query=query, text_fn=text_fn, scope_fn=scope_fn, type_fn=type_fn,
            required_scope=required_scope, allowed_types=allowed_types,
            spotlight_mode=spotlight, drop_at=drop_sev, session_id=session_id,
        )
        return [
            r.annotated_text if (isinstance(r.item, str) and r.tainted and spotlight != "none") else r.item
            for r in ranked
        ]


def _extract_text_values(args: tuple, kwargs: dict) -> list[str]:
    found = []

    def _walk(val):
        if isinstance(val, str) and val.strip():
            found.append(val)
        elif isinstance(val, dict):
            for v in val.values():
                _walk(v)
        elif isinstance(val, (list, tuple)):
            for v in val:
                _walk(v)

    _walk(args)
    _walk(kwargs)
    return found


class _GuardedStore:
    """Duck-typed wrapper intercepting write methods on arbitrary memory stores."""

    def __init__(self, store, *, policy: Policy | str = "balanced",
                 origin: str = "unknown", block_at="high"):
        self._store = store
        self._policy = _coerce_policy(policy, block_at)
        self._origin = origin
        self._block_at = block_at

    def _check_call(self, args: tuple, kwargs: dict) -> None:
        for text in _extract_text_values(args, kwargs):
            check(text, origin=self._origin, policy=self._policy).raise_if_blocked()

    def put(self, *args, **kwargs):
        self._check_call(args, kwargs)
        return self._store.put(*args, **kwargs)

    def add(self, *args, **kwargs):
        self._check_call(args, kwargs)
        return self._store.add(*args, **kwargs)

    def save(self, *args, **kwargs):
        self._check_call(args, kwargs)
        return self._store.save(*args, **kwargs)

    def upsert(self, *args, **kwargs):
        self._check_call(args, kwargs)
        return self._store.upsert(*args, **kwargs)

    async def aput(self, *args, **kwargs):
        self._check_call(args, kwargs)
        return await self._store.aput(*args, **kwargs)

    async def aadd(self, *args, **kwargs):
        self._check_call(args, kwargs)
        return await self._store.aadd(*args, **kwargs)

    async def asave(self, *args, **kwargs):
        self._check_call(args, kwargs)
        return await self._store.asave(*args, **kwargs)

    async def aupsert(self, *args, **kwargs):
        self._check_call(args, kwargs)
        return await self._store.aupsert(*args, **kwargs)

    def __getattr__(self, name: str):
        return getattr(self._store, name)


def guard(store, *, policy: Policy | str = "balanced",
          origin: str = "unknown", block_at="high") -> _GuardedStore:
    """Wrap any memory store (LangGraph BaseStore, Mem0, Letta, custom) with Memwall checks."""
    return _GuardedStore(store, policy=policy, origin=origin, block_at=block_at)
