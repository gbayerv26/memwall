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
    tier = TIER_2_TAINTED if origin.lower() in {"web", "email", "document", "tool", "unknown"} else TIER_1_SESSION_CLEAN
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

    def attest(self, value: object, schema: dict) -> tuple[bool, object, Optional[str], list[str]]:
        return attest_schema(value, schema)

    def check_write(self, text: str, *, target: str = "memory",
                    session_id: str = "default", origin: str = "unknown",
                    kind: str = "notes") -> Decision:
        from .provenance import classify_surface
        surface = "memory" if target == "memory" else classify_surface(target, state_dir=self.state_dir)
        auth = self.provenance.check_write_authority(session_id, target, surface)
        tier = self.provenance.session_tier(session_id)
        if auth is not None:
            return Decision(allowed=False, severity=auth.severity, findings=[auth], tier=tier,
                            threshold=self.policy.enforcement_threshold_for(origin))
        decision = check(text, origin=origin, policy=self.policy, kind=kind, source=target)
        decision.tier = tier
        if decision.allowed:
            self.provenance.record_write(target, text, tier, session_id=session_id, tool="sdk")
        return decision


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

    def __getattr__(self, name: str):
        return getattr(self._store, name)


def guard(store, *, policy: Policy | str = "balanced",
          origin: str = "unknown", block_at="high") -> _GuardedStore:
    """Wrap any memory store (LangGraph BaseStore, Mem0, Letta, custom) with Memwall checks."""
    return _GuardedStore(store, policy=policy, origin=origin, block_at=block_at)
