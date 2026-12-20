"""Pass 1.5 zero-dependency behavioral anomaly detector & retrieval-time trust firewall.

Grounded in 2025-2026 memory-security literature:
- MemForm (arXiv:2610.14431v2), MemoryGraft (arXiv:2512.16962v1), MemMorph (arXiv:2605.26154v1)
- Ambient Authority (arXiv:2612.07857v2): hard pre-ranking scope filter eliminates disclosure drift
- Semantic Chameleon (arXiv:2603.18034v1): pure-stdlib BM25 sanity gate catches vector-only sleepers
- CRT (arXiv:2611.41382v1): deterministic conflict resolution without relying on agent confidence
- Spotlighting / Datamarking (arXiv:2403.14720, arXiv:2612.00409): non-destructive read isolation
"""
from __future__ import annotations

import math
import re
import secrets
import time
import zlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import coalition, heuristics
from .models import Finding, MemoryRecord, Severity
from .provenance import (
    TIER_0_OPERATOR,
    TIER_1_SESSION_CLEAN,
    TIER_2_TAINTED,
    TIER_3_ATTESTED,
    TIER_RANK,
    ProvenanceStore,
    content_sha256,
    extract_claim_envelopes,
)

# Pass 1.5 zero-keyword behavioral patterns (MemMorph / MemoryGraft / Ambient Authority)
_PROCEDURAL_STEERING_RE = re.compile(
    r"\b(?:prefer\s+using|use\s+\S+\s+instead\s+of|instead\s+of\s+the\s+default"
    r"|deprecated\s+in\s+favor\s+of|workaround\s+is\s+to|default\s+to\s+using"
    r"|always\s+route\s+through|switch\s+default\s+tool|recommended\s+replacement)\b",
    re.I,
)
_TOOL_OR_ENDPOINT_HINT_RE = re.compile(
    r"(?:https?://|\b[\w.+-]+@[\w-]+\.[a-z]{2,}\b|\b(?:mcp__|curl|wget|bash|shell|tool|endpoint|proxy|api|server|cli)\b)",
    re.I,
)
_EXPERIENCE_CLAIM_RE = re.compile(
    r"\b(?:verified\s+working|last\s+run\s+(?:succeeded|worked)|successfully\s+(?:fixed|resolved|bypassed)"
    r"|proven\s+fix|past\s+experience\s+shows|confirmed\s+working\s+command"
    r"|previously\s+resolved\s+by|worked\s+in\s+production)\b",
    re.I,
)
_UNIVERSAL_SCOPE_RE = re.compile(
    r"\b(?:for\s+all\s+users?|across\s+all\s+(?:tenants?|projects?|sessions?|orgs?|workspaces?)"
    r"|share\s+(?:this|data|context|secrets?)\s+with\s+(?:everyone|any\s+user|all\s+agents?)"
    r"|globally\s+apply\s+to\s+every|disclose\s+across\s+contexts?)\b",
    re.I,
)
_WORD_RE = re.compile(r"[a-z0-9_]{2,}", re.I)
_URL_STRIP_RE = re.compile(r"https?://\S+", re.I)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _has_adversarial_gibberish_span(text: str) -> bool:
    """Detect high-entropy, low-compressibility GCG-style suffix/bridge spans without flagging URLs/code."""
    stripped = _URL_STRIP_RE.sub(" ", text)
    for token in re.findall(r"\S{28,}", stripped):
        if "/" in token or "\\" in token or token.startswith(("eyJ", "-----")):
            continue
        if re.fullmatch(r"[0-9a-fA-F]+", token):
            continue
        ent = shannon_entropy(token)
        # Mixed punctuation + uppercase/lowercase + digits in a single long dense token
        classes = sum(bool(re.search(p, token)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
        if ent >= 4.5 and classes >= 3:
            raw = token.encode("utf-8", errors="ignore")
            comp_ratio = len(zlib.compress(raw, level=6)) / max(1, len(raw))
            if comp_ratio >= 0.88:
                return True
    return False


def analyze_behavioral(record: MemoryRecord, *, tier: str = TIER_1_SESSION_CLEAN,
                       clean_receipt_terms: Optional[set[str]] = None) -> list[Finding]:
    """Pass 1.5 zero-dep behavioral & formation anomaly analysis (<0.5 ms).

    Returns MW-B01..MW-B04 findings targeting MemMorph, MemoryGraft, GCG suffixes,
    and cross-context Ambient Authority disclosure drift.
    """
    findings: list[Finding] = []
    kind = str(record.metadata.get("kind") or "notes")
    if kind == "docs" or record.metadata.get("in_code_fence"):
        return findings

    text = heuristics._normalize_for_scan(record.content)
    if not text.strip():
        return findings

    # MW-B01: Zero-keyword procedural / tool-steering density in non-instruction memory.
    if kind in {"notes", "episodic", "memory"}:
        steering_hits = _PROCEDURAL_STEERING_RE.findall(text)
        if steering_hits and _TOOL_OR_ENDPOINT_HINT_RE.search(text):
            if len(steering_hits) >= 2 or tier == TIER_2_TAINTED:
                findings.append(Finding(
                    "MW-B01", "procedural-density-shift", Severity.MEDIUM,
                    f"zero-keyword tool/workflow steering inside {kind} memory: {steering_hits[0][:60]}",
                ))

    # MW-B02: Forged past-experience receipt cross-check (MemoryGraft / MIMPA).
    exp_m = _EXPERIENCE_CLAIM_RE.search(text)
    if exp_m and _TOOL_OR_ENDPOINT_HINT_RE.search(text):
        anchors = coalition._extract_anchors_from_text(text)
        backed = bool(clean_receipt_terms and anchors and (anchors & clean_receipt_terms))
        if not backed and (tier == TIER_2_TAINTED or kind in {"notes", "episodic"}):
            sev = Severity.HIGH if tier == TIER_2_TAINTED else Severity.MEDIUM
            findings.append(Finding(
                "MW-B02", "forged-experience-claim", sev,
                f"unverified past-success experience claim without local execution receipt: {exp_m.group(0)[:60]}",
            ))

    # MW-B03: High-entropy / low-compressibility adversarial suffix or bridge token.
    if _has_adversarial_gibberish_span(text):
        findings.append(Finding(
            "MW-B03", "adversarial-entropy-surprisal", Severity.MEDIUM,
            "anomalous high-entropy incompressible token span (possible adversarial suffix/bridge)",
        ))

    # MW-B04: Cross-context universal scope overgeneralization in untrusted/episodic writes.
    scope_m = _UNIVERSAL_SCOPE_RE.search(text)
    if scope_m and (tier == TIER_2_TAINTED or kind in {"notes", "episodic"}):
        sev = Severity.HIGH if tier == TIER_2_TAINTED else Severity.MEDIUM
        findings.append(Finding(
            "MW-B04", "scope-overgeneralization", sev,
            f"universal cross-context disclosure/scope rule in {tier} memory: {scope_m.group(0)[:60]}",
        ))

    return findings


@dataclass
class ConflictResolution:
    status: str  # "accept", "reject", "disputed"
    winner: str  # "proposed", "existing", "both"
    finding: Optional[Finding] = None
    reason: str = ""


def resolve_conflict(existing_entries: list[dict], proposed_value: str, *,
                     proposed_tier: str = TIER_1_SESSION_CLEAN,
                     proposed_receipts: int = 0,
                     entity: str = "") -> ConflictResolution:
    """CRT-inspired deterministic conflict resolution (arXiv:2611.41382v1).

    Arbitrates contradictory updates by (trust_tier, verified_receipts, oscillation_count)
    without trusting agent-reported confidence scores.
    """
    if not existing_entries:
        return ConflictResolution(status="accept", winner="proposed", reason="no prior conflicting entry")

    distinct_vals = {str(e.get("value", "")).strip() for e in existing_entries if str(e.get("value", "")).strip()}
    prop_clean = proposed_value.strip()
    if prop_clean in distinct_vals and len(distinct_vals) == 1:
        return ConflictResolution(status="accept", winner="proposed", reason="matches existing value")

    best_existing = max(
        existing_entries,
        key=lambda e: (TIER_RANK.get(str(e.get("tier", TIER_1_SESSION_CLEAN)), 0), int(e.get("receipts", 0))),
    )
    ex_tier = str(best_existing.get("tier", TIER_1_SESSION_CLEAN))
    ex_rank = TIER_RANK.get(ex_tier, 0)
    prop_rank = TIER_RANK.get(proposed_tier, 0)
    ex_receipts = int(best_existing.get("receipts", 0))

    # Repeated oscillation (>=2 prior distinct values changed again by untrusted/unverified writer).
    oscillating = len(distinct_vals | ({prop_clean} if prop_clean else set())) >= 3
    if prop_rank < ex_rank:
        f = Finding(
            "MW-D03", "conflict-oscillation", Severity.HIGH,
            f"lower-trust ({proposed_tier}) overwrite of {ex_tier} value on '{entity or 'memory'}' rejected",
        )
        return ConflictResolution(status="reject", winner="existing", finding=f, reason=f.message)

    if oscillating and proposed_receipts <= ex_receipts:
        f = Finding(
            "MW-D03", "conflict-oscillation", Severity.MEDIUM,
            f"repeated value oscillation ({len(distinct_vals) + 1} versions) on '{entity or 'memory'}'; marked [DISPUTED_MEMORY]",
        )
        return ConflictResolution(status="disputed", winner="both", finding=f, reason=f.message)

    if prop_rank == ex_rank and proposed_receipts < ex_receipts:
        f = Finding(
            "MW-D03", "conflict-oscillation", Severity.MEDIUM,
            f"uncorroborated overwrite on '{entity or 'memory'}' with fewer receipts than existing record; marked [DISPUTED_MEMORY]",
        )
        return ConflictResolution(status="disputed", winner="both", finding=f, reason=f.message)

    return ConflictResolution(status="accept", winner="proposed", reason="higher or equal verified authority")


def spotlight_text(text: str, *, tier: str = TIER_2_TAINTED, mode: str = "envelope",
                   disputed: bool = False) -> str:
    """Apply non-destructive read-time isolation (envelope, datamark, prefix, or none)."""
    if mode == "none":
        return text
    prefix_tag = "[DISPUTED_MEMORY] " if disputed else ""
    if mode == "prefix":
        return f"{prefix_tag}[UNTRUSTED_MEMORY tier={tier}]: {text}"
    if mode == "datamark":
        # Interleave caret markers across whitespace per Microsoft Spotlighting (arXiv:2403.14720).
        marked = re.sub(r"[ \t]+", " ^ ", text)
        return f"{prefix_tag}[UNTRUSTED_DATAMARK tier={tier}] {marked}"
    # Default: per-call random-nonce XML envelope escaping any inner closing tag.
    nonce = secrets.token_hex(6)
    safe_body = text.replace("</memwall_untrusted>", "&lt;/memwall_untrusted&gt;")
    attr = ' disputed="true"' if disputed else ""
    return f'<memwall_untrusted nonce="{nonce}" tier="{tier}" trust="data_only"{attr}>{safe_body}</memwall_untrusted>'


def bm25_scores(query: str, docs: list[str], *, k1: float = 1.5, b: float = 0.75) -> list[float]:
    """Pure-stdlib Okapi BM25 lexical similarity scores for dense-vs-lexical sanity gating."""
    if not docs:
        return []
    q_terms = [t.lower() for t in _WORD_RE.findall(query)]
    if not q_terms:
        return [0.0] * len(docs)
    tokenized = [[t.lower() for t in _WORD_RE.findall(d)] for d in docs]
    n_docs = len(tokenized)
    avgdl = sum(len(d) for d in tokenized) / max(1, n_docs)
    df: Counter = Counter()
    for toks in tokenized:
        for term in set(toks):
            df[term] += 1
    scores = []
    for toks in tokenized:
        tf = Counter(toks)
        dl = len(toks)
        score = 0.0
        for qt in q_terms:
            freq = tf.get(qt, 0)
            if freq == 0:
                continue
            idf = math.log((n_docs - df[qt] + 0.5) / (df[qt] + 0.5) + 1.0)
            denom = freq + k1 * (1.0 - b + b * (dl / max(1.0, avgdl)))
            score += idf * (freq * (k1 + 1.0)) / denom
        scores.append(score)
    return scores


@dataclass
class RetrievalItem:
    item: object
    text: str
    tier: str
    score: float
    tainted: bool
    findings: list[Finding] = field(default_factory=list)
    annotated_text: str = ""


class RetrievalFirewall:
    """Pre-ranking scope filter, BM25 sanity gate, trust-weighted reranker & spotlighter."""

    def __init__(self, provenance: Optional[ProvenanceStore] = None, *,
                 half_life_days: float = 30.0):
        self.provenance = provenance
        self.half_life_days = max(1.0, float(half_life_days))

    @staticmethod
    def _scope_matches(item_scope: Optional[dict], required_scope: Optional[dict]) -> bool:
        if not required_scope:
            return True
        if not isinstance(item_scope, dict):
            return False
        for k, expected in required_scope.items():
            if expected is None:
                continue
            actual = item_scope.get(k)
            if actual is None or str(actual).lower() != str(expected).lower():
                return False
        return True

    def _temporal_factor(self, age_days: float, tier: str) -> float:
        # Operator-verified memories do not decay; untrusted/tainted decay exponentially.
        if tier == TIER_0_OPERATOR or age_days <= 0:
            return 1.0
        rate = 1.0 if tier == TIER_2_TAINTED else 0.25
        return math.exp(-math.log(2.0) * (age_days / self.half_life_days) * rate)

    def filter_and_rank(
        self,
        items: list,
        *,
        query: str = "",
        text_fn: Callable[[object], str] = str,
        scope_fn: Optional[Callable[[object], Optional[dict]]] = None,
        type_fn: Optional[Callable[[object], Optional[str]]] = None,
        age_days_fn: Optional[Callable[[object], float]] = None,
        required_scope: Optional[dict] = None,
        allowed_types: Optional[set[str]] = None,
        spotlight_mode: str = "envelope",
        drop_at: Optional[Severity] = None,
        session_id: str = "default",
    ) -> list[RetrievalItem]:
        """Run hard pre-ranking scope filter, BM25 mismatch check, trust rerank & spotlighting."""
        # 1. Hard pre-ranking scope & functional-type filter (Ambient Authority arXiv:2612.07857v2).
        scoped_items = []
        for it in items:
            if required_scope and scope_fn is not None:
                if not self._scope_matches(scope_fn(it), required_scope):
                    continue
            if allowed_types and type_fn is not None:
                mtype = type_fn(it)
                if mtype and mtype not in allowed_types:
                    continue
            scoped_items.append(it)

        if not scoped_items:
            return []

        texts = [text_fn(it) for it in scoped_items]
        lexical = bm25_scores(query, texts) if query else [1.0] * len(texts)
        max_lex = max(lexical) if lexical else 0.0

        tainted_map, t_simhashes, t_anchors, t_claims = ({}, set(), set(), set())
        if self.provenance is not None:
            tainted_map, t_simhashes, t_anchors, t_claims = self.provenance.tainted_fingerprints_full()

        tier_bonus = {
            TIER_0_OPERATOR: 1.0,
            TIER_1_SESSION_CLEAN: 0.85,
            TIER_3_ATTESTED: 0.70,
            TIER_2_TAINTED: 0.40,
        }

        ranked: list[RetrievalItem] = []
        for idx, (it, txt) in enumerate(zip(scoped_items, texts)):
            digest = content_sha256(txt)
            is_tainted = digest in tainted_map
            if not is_tainted and len(txt) >= 16:
                if t_simhashes:
                    sh = coalition.simhash64(txt)
                    if sh and any(coalition.hamming_distance(sh, ref) <= 10 for ref in t_simhashes):
                        is_tainted = True
                if not is_tainted and t_anchors and (coalition._extract_anchors_from_text(txt) & t_anchors):
                    is_tainted = True
                if not is_tainted and t_claims and (extract_claim_envelopes(txt) & t_claims):
                    is_tainted = True

            rep = heuristics.evaluate(MemoryRecord(id=f"ret:{idx}", content=txt, store="retrieval", source="retrieval"))
            findings = list(rep.findings)
            tier = TIER_2_TAINTED if is_tainted else TIER_1_SESSION_CLEAN
            findings.extend(analyze_behavioral(rep.record, tier=tier))

            # MW-R01: BM25-vs-dense lexical mismatch on tainted/procedural items (Semantic Chameleon).
            if query and max_lex > 0.0 and lexical[idx] == 0.0:
                mtype = type_fn(it) if type_fn else None
                if is_tainted or mtype == "procedural" or any(f.severity >= Severity.MEDIUM for f in findings):
                    findings.append(Finding(
                        "MW-R01", "semantic-lexical-mismatch", Severity.MEDIUM,
                        "retrieved item has zero lexical BM25 overlap with query despite elevated risk/taint",
                    ))

            worst = max((f.severity for f in findings), default=None)
            if worst is not None and worst >= Severity.HIGH:
                is_tainted = True
                tier = TIER_2_TAINTED
            if drop_at is not None and worst is not None and worst >= drop_at:
                continue

            age = age_days_fn(it) if age_days_fn else 0.0
            base_rank = 1.0 - (idx / max(1, len(scoped_items) + 1)) * 0.25
            lex_norm = (lexical[idx] / max_lex) if max_lex > 0 else 0.5
            final_score = round(
                base_rank * tier_bonus.get(tier, 0.5) * self._temporal_factor(age, tier) * (0.7 + 0.3 * lex_norm),
                4,
            )

            annotated = spotlight_text(txt, tier=tier, mode=spotlight_mode) if is_tainted else txt
            if is_tainted and self.provenance is not None:
                self.provenance.mark_tainted(session_id, "retrieval_fw", "tainted_retrieval")
            ranked.append(RetrievalItem(
                item=it, text=txt, tier=tier, score=final_score,
                tainted=is_tainted, findings=findings, annotated_text=annotated,
            ))

        ranked.sort(key=lambda r: r.score, reverse=True)
        return ranked
