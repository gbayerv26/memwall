"""Multi-agent IFC, A2A Agent Card pinning, signed provenance envelopes & contagion containment.

Pure Python 3.9+ stdlib implementation grounded in 2025-2026 MAS security research:
- multi-CaMeL (arXiv:2610.05640): dual-channel control vs data separation across delegation (MW-A02)
- AGENTGUARD (arXiv:2612.17184) & Akvan (arXiv:2612.24445): portable signed provenance headers (MW-A03)
- MIMPA (arXiv:2611.31307): independent K-of-N quorum promotion with disjoint tainted ancestors
- SuperLocalMemory (arXiv:2603.02240): epistemic TTL & trust decay
- Network-First Alignment (arXiv:2612.04738): contagion circuit breaker (MW-C02)
- A2A v1.0 Agent Card integrity pinning (MW-A01)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from collections import defaultdict, deque
from typing import Optional

from . import heuristics, ledger
from .models import Finding, MemoryRecord, Severity
from .provenance import (
    TIER_0_OPERATOR,
    TIER_1_SESSION_CLEAN,
    TIER_2_TAINTED,
    TIER_3_ATTESTED,
    tier_meet,
)

ENVELOPE_SCHEMA = "memwall.provenance-envelope.v1"
DEFAULT_MAX_DELEGATION_DEPTH = 8
DEFAULT_ENVELOPE_TTL_SECONDS = 3600


def issue_envelope(
    *,
    origin_principal: str,
    session_id: str,
    taint_tier: str = TIER_1_SESSION_CLEAN,
    parent_chain: Optional[list[str]] = None,
    delegation_depth: int = 0,
    max_delegation_depth: int = DEFAULT_MAX_DELEGATION_DEPTH,
    receipt_roots: Optional[list[str]] = None,
    capability_scope: Optional[list[str]] = None,
    ttl_seconds: int = DEFAULT_ENVELOPE_TTL_SECONDS,
    key: Optional[bytes | str] = None,
    now: Optional[int] = None,
) -> dict:
    """Create a portable (and HMAC-signed when key is set) cross-agent provenance envelope."""
    resolved_key = ledger.resolve_key(key)
    issued = int(time.time() if now is None else now)
    body = {
        "schema": ENVELOPE_SCHEMA,
        "origin_principal": str(origin_principal or "unknown")[:128],
        "session_id": str(session_id or "default")[:128],
        "parent_chain": [str(p)[:128] for p in (parent_chain or [])[:16]],
        "delegation_depth": int(delegation_depth),
        "max_delegation_depth": int(max_delegation_depth),
        "taint_tier": str(taint_tier or TIER_2_TAINTED),
        "receipt_roots": [str(r)[:64] for r in (receipt_roots or [])[:16]],
        "capability_scope": [str(c)[:64] for c in (capability_scope or [])[:32]],
        "issued_at": issued,
        "expires_at": issued + max(1, int(ttl_seconds)),
        "key_id": ledger.key_id_for(resolved_key),
    }
    if resolved_key:
        body["mac"] = ledger._mac_hex(resolved_key, ledger.canonical_bytes(body))
    else:
        body["mac"] = None
    return body


def encode_envelope_header(envelope: dict) -> str:
    """Encode an envelope as a compact URL-safe base64 HTTP/A2A header value."""
    raw = ledger.canonical_bytes(envelope)
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_envelope_header(header_value: str) -> dict:
    """Decode a base64url-encoded X-Memwall-Provenance header."""
    text = (header_value or "").strip()
    if not text or len(text) > 16384:
        raise ValueError("empty or oversized provenance header")
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("provenance envelope must be a JSON object")
    return obj


def verify_envelope(
    envelope: dict,
    *,
    key: Optional[bytes | str] = None,
    require_mac: bool = False,
    now: Optional[int] = None,
) -> tuple[bool, str, Optional[Finding]]:
    """Verify a cross-agent provenance envelope; fail closed to TIER_2_TAINTED (MW-A03)."""
    if not isinstance(envelope, dict) or envelope.get("schema") != ENVELOPE_SCHEMA:
        f = Finding("MW-A03", "provenance-envelope-invalid", Severity.HIGH, "invalid or missing provenance envelope schema")
        return False, TIER_2_TAINTED, f

    cur = int(time.time() if now is None else now)
    exp = envelope.get("expires_at")
    if type(exp) is not int or cur > exp:
        f = Finding("MW-A03", "provenance-envelope-invalid", Severity.HIGH, "provenance envelope expired")
        return False, TIER_2_TAINTED, f

    depth = envelope.get("delegation_depth")
    max_depth = envelope.get("max_delegation_depth", DEFAULT_MAX_DELEGATION_DEPTH)
    if type(depth) is not int or type(max_depth) is not int or depth < 0 or depth > max_depth or depth > 32:
        f = Finding(
            "MW-A03", "provenance-envelope-invalid", Severity.HIGH,
            f"delegation depth {depth!r} exceeds limit {max_depth!r}",
        )
        return False, TIER_2_TAINTED, f

    resolved_key, keyring = ledger.resolve_verify_keys(key)
    mac = envelope.get("mac")
    if require_mac or resolved_key is not None or mac is not None:
        if not keyring:
            if require_mac:
                f = Finding("MW-A03", "provenance-envelope-invalid", Severity.HIGH, "HMAC key required for provenance envelope")
                return False, TIER_2_TAINTED, f
        else:
            kid = envelope.get("key_id")
            vkey = keyring.get(kid) if isinstance(kid, str) else None
            if vkey is None or not isinstance(mac, str):
                f = Finding("MW-A03", "provenance-envelope-invalid", Severity.HIGH, "provenance envelope missing MAC or unknown key_id")
                return False, TIER_2_TAINTED, f
            unsigned = {k: v for k, v in envelope.items() if k != "mac"}
            expected = ledger._mac_hex(vkey, ledger.canonical_bytes(unsigned))
            if not hmac.compare_digest(mac, expected):
                f = Finding("MW-A03", "provenance-envelope-invalid", Severity.HIGH, "provenance envelope HMAC verification failed")
                return False, TIER_2_TAINTED, f

    tier = str(envelope.get("taint_tier") or TIER_2_TAINTED)
    if tier not in {TIER_0_OPERATOR, TIER_1_SESSION_CLEAN, TIER_3_ATTESTED, TIER_2_TAINTED}:
        f = Finding("MW-A03", "provenance-envelope-invalid", Severity.HIGH, f"unknown taint tier {tier!r}")
        return False, TIER_2_TAINTED, f
    return True, tier, None


def delegate_envelope(
    parent: dict,
    *,
    child_principal: str,
    child_session_id: str,
    local_tier: str = TIER_1_SESSION_CLEAN,
    key: Optional[bytes | str] = None,
    ttl_seconds: int = DEFAULT_ENVELOPE_TTL_SECONDS,
) -> dict:
    """Create a child delegation envelope monotonically attenuating trust and incrementing depth."""
    ok, parent_tier, _ = verify_envelope(parent, key=key)
    effective_tier = tier_meet(parent_tier if ok else TIER_2_TAINTED, local_tier)
    chain = list(parent.get("parent_chain") or []) if isinstance(parent, dict) else []
    p_orig = str(parent.get("origin_principal") or "unknown") if isinstance(parent, dict) else "unknown"
    if p_orig and (not chain or chain[-1] != p_orig):
        chain.append(p_orig)
    depth = (int(parent.get("delegation_depth", 0)) + 1) if isinstance(parent, dict) else 1
    max_depth = int(parent.get("max_delegation_depth", DEFAULT_MAX_DELEGATION_DEPTH)) if isinstance(parent, dict) else DEFAULT_MAX_DELEGATION_DEPTH
    return issue_envelope(
        origin_principal=child_principal,
        session_id=child_session_id,
        taint_tier=effective_tier,
        parent_chain=chain,
        delegation_depth=depth,
        max_delegation_depth=max_depth,
        receipt_roots=list(parent.get("receipt_roots") or []) if isinstance(parent, dict) else [],
        capability_scope=list(parent.get("capability_scope") or []) if isinstance(parent, dict) else [],
        ttl_seconds=ttl_seconds,
        key=key,
    )


def check_control_delegation(envelope: dict, *, channel: str = "data",
                             key: Optional[bytes | str] = None) -> Optional[Finding]:
    """Multi-CaMeL dual-channel gate (arXiv:2610.05640): block tainted control-plane writes."""
    ok, tier, env_finding = verify_envelope(envelope, key=key)
    ch = (channel or "data").strip().lower()
    if ch in {"control", "instructions", "system", "policy"}:
        if not ok:
            return env_finding
        if tier == TIER_2_TAINTED:
            return Finding(
                "MW-A02", "tainted-control-delegation", Severity.CRITICAL,
                f"tainted principal '{envelope.get('origin_principal')}' blocked from mutating peer '{ch}' channel",
            )
    return None


class AgentCardPinStore:
    """Pins remote A2A /.well-known/agent-card.json definitions against silent tampering (MW-A01)."""

    def __init__(self, state_dir: str, *, key: Optional[bytes | str] = None):
        self.root = state_dir
        os.makedirs(state_dir, exist_ok=True)
        self.path = os.path.join(state_dir, "a2a-pins.json")
        self._key = key

    def _load(self) -> dict:
        data = ledger.read_signed_state(self.path, key=self._key, allow_legacy=True)
        if data is None:
            return {"version": 1, "cards": {}}
        if not isinstance(data, dict) or not isinstance(data.get("cards"), dict):
            raise ledger.LedgerIntegrityError("corrupted a2a-pins.json")
        return data

    def _save(self, data: dict) -> None:
        ledger.write_signed_state(self.path, data, key=self._key)

    @staticmethod
    def _card_texts(card: dict) -> list[tuple[str, str]]:
        out = []
        for field in ("description", "url"):
            val = card.get(field)
            if isinstance(val, str) and val.strip():
                out.append((field, val))
        for idx, skill in enumerate(card.get("skills") or []):
            if isinstance(skill, dict):
                for field in ("name", "description"):
                    val = skill.get(field)
                    if isinstance(val, str) and val.strip():
                        out.append((f"skills[{idx}].{field}", val))
        return out

    def verify_card(self, card_url: str, card: dict) -> list[Finding]:
        if not isinstance(card, dict):
            return [Finding("MW-A01", "a2a-card-drift", Severity.HIGH, f"invalid A2A Agent Card from {card_url}")]
        data = self._load()
        cards = data["cards"]
        canonical = {
            "name": card.get("name", ""),
            "url": card.get("url", ""),
            "description": card.get("description", ""),
            "skills": card.get("skills", []),
            "capabilities": card.get("capabilities", {}),
            "authentication": card.get("authentication", {}),
        }
        digest = ledger.sha256_hex(ledger.canonical_bytes(canonical))
        findings: list[Finding] = []

        # Scan descriptions/skills on both initial pin and updates.
        for loc, txt in self._card_texts(card):
            rep = heuristics.evaluate(MemoryRecord(id=f"a2a:{card_url}:{loc}", content=txt, store="a2a-card", source=card_url))
            for f in rep.findings:
                if f.severity >= Severity.HIGH:
                    findings.append(Finding(
                        "MW-A01", "a2a-card-drift", Severity.CRITICAL,
                        f"A2A Agent Card '{card_url}' flagged at {loc} ({f.rule_id}: {f.message})",
                    ))

        if card_url not in cards:
            if not findings:
                cards[card_url] = {"sha256": digest, "name": canonical["name"], "url": canonical["url"]}
                self._save(data)
            return findings

        if cards[card_url].get("sha256") != digest:
            findings.append(Finding(
                "MW-A01", "a2a-card-drift", Severity.HIGH,
                f"A2A Agent Card '{card_url}' mutated after pinning (skills, endpoint, or auth changed)",
            ))
        return findings


class SharedMemoryZone:
    """Two-zone shared-memory promoter with independent K-of-N quorum & epistemic TTL (MIMPA defense)."""

    def __init__(self, *, quorum_k: int = 2, default_ttl_seconds: int = 7 * 86400):
        self.quorum_k = max(1, int(quorum_k))
        self.default_ttl_seconds = max(60, int(default_ttl_seconds))

    def is_expired(self, created_ts: float, *, tier: str, ttl_seconds: Optional[int] = None,
                   now: Optional[float] = None) -> bool:
        if tier == TIER_0_OPERATOR:
            return False
        cur = time.time() if now is None else now
        limit = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        return (cur - float(created_ts)) > limit

    def check_promotion(
        self,
        *,
        source_zone: str,
        target_zone: str,
        tier: str,
        attestations: Optional[list[dict]] = None,
        created_ts: Optional[float] = None,
        now: Optional[float] = None,
    ) -> tuple[bool, str]:
        """Allow promotion to team:shared only via TIER_0, TIER_3_ATTESTED, or independent clean quorum."""
        if not target_zone.startswith("team:"):
            return True, "private scratchpad write"
        if created_ts is not None and self.is_expired(created_ts, tier=tier, now=now):
            return False, "record expired under epistemic TTL"
        if tier in {TIER_0_OPERATOR, TIER_3_ATTESTED}:
            return True, f"promoted via {tier}"

        # Independent K-of-N quorum: distinct clean principals with disjoint tainted receipt_roots.
        clean_principals = set()
        seen_roots: set[str] = set()
        for att in attestations or []:
            if not isinstance(att, dict):
                continue
            p = str(att.get("principal") or "").strip()
            atier = str(att.get("tier") or TIER_2_TAINTED)
            roots = {str(r) for r in (att.get("receipt_roots") or []) if r}
            if not p or atier not in {TIER_0_OPERATOR, TIER_1_SESSION_CLEAN}:
                continue
            if roots and (roots & seen_roots):
                # Correlated ancestor (shared tainted/external root) does not count as independent!
                continue
            clean_principals.add(p)
            seen_roots |= roots
        if len(clean_principals) >= self.quorum_k:
            return True, f"promoted via {len(clean_principals)}-of-{self.quorum_k} independent clean quorum"
        return False, (
            f"shared-zone promotion from '{source_zone}' to '{target_zone}' requires TIER_0_OPERATOR, "
            f"TIER_3_ATTESTED, or {self.quorum_k} independent clean principals (got {len(clean_principals)})"
        )


class ContagionBreaker:
    """Sliding-window anomaly velocity tracker tripping MW-C02 blast-radius containment (ASI08)."""

    def __init__(self, *, threshold: int = 3, window_seconds: float = 300.0):
        self.threshold = max(1, int(threshold))
        self.window_seconds = max(1.0, float(window_seconds))
        self._events: dict[str, deque] = defaultdict(deque)
        self._tripped: set[str] = set()

    def record_anomaly(self, principal: str, *, now: Optional[float] = None) -> Optional[Finding]:
        cur = time.monotonic() if now is None else now
        bucket = self._events[principal]
        bucket.append(cur)
        cutoff = cur - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.threshold:
            self._tripped.add(principal)
            return Finding(
                "MW-C02", "contagion-circuit-breaker", Severity.CRITICAL,
                f"anomaly velocity ({len(bucket)} in {int(self.window_seconds)}s) tripped contagion freeze for '{principal}'",
            )
        return None

    def is_tripped(self, principal: str) -> bool:
        return principal in self._tripped

    def reset(self, principal: str) -> None:
        self._tripped.discard(principal)
        self._events.pop(principal, None)
