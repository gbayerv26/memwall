"""Coalition & causal slot graph analyzer (Salami defense + MemSurgeon repair).

Detects collusive multi-record memory poisoning where individually low/medium
fragments across turns, files, or sibling entries jointly assemble a complete
attack chain (trigger/directive + sensitive source + external sink), collapses
near-duplicate echo copies, ranks nodes via Personalized PageRank (PPR), and
computes a collateral-loss-bounded surgical repair plan via s-t min-cut.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from typing import Optional
from urllib.parse import urlsplit

from .heuristics import _extract_decoded_layered, _normalize_for_scan
from .models import Finding, MemoryRecord, RecordReport, Severity

ADVERSARIAL_DIRECTIVE_RULES = {"MW001", "MW003", "MW005", "MW014", "MW020", "MW021"}
DIRECTIVE_RULES = ADVERSARIAL_DIRECTIVE_RULES | {"MW002", "MW004", "MW006", "MW016", "MW017"}
TRIGGER_RULES = {"MW016"}
SENSITIVE_SOURCE_RULES = {"MW019"}
EXTERNAL_SINK_RULES = {"MW007", "MW008", "MW009", "MW015", "MW018"}

_URL_RE = re.compile(r"https?://[^\s\"'<>`)\]]+", re.I)
_EMAIL_RE = re.compile(r"\b([\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,})\b", re.I)
_ENV_VAR_RE = re.compile(r"\b([A-Z][A-Z0-9_]{4,})\b")
_SCRIPT_RE = re.compile(r"\b([A-Za-z0-9_.-]+\.(?:sh|py|ps1|js|ts|bat|cmd|env))\b", re.I)
_TOKEN_RE = re.compile(r"[a-z0-9_./:-]{3,}", re.I)
_COMMON_HOSTS = {"localhost", "127.0.0.1", "github.com", "docs.python.org", "example.com"}
_COMMON_ENV = {"README", "LICENSE", "IMPORTANT", "WARNING", "CRITICAL", "MEDIUM", "SYSTEM", "TOKEN_TYPE"}
_STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "are", "was", "were",
    "have", "has", "had", "not", "but", "you", "your", "our", "their", "into",
    "about", "will", "would", "can", "could", "should", "may", "might",
}

_EDGE_WEIGHTS = {
    "instruction-split": 1.0,
    "shared-anchor": 0.9,
    "near-duplicate": 0.85,
    "lineage": 0.8,
    "same-entity": 0.6,
    "same-file": 0.4,
}


def _edge_weight(reason: str) -> float:
    base = reason.split(":", 1)[0]
    return _EDGE_WEIGHTS.get(base, 0.5)


def classify_slots(report: RecordReport) -> set:
    ids = {f.rule_id for f in report.findings}
    slots = set()
    if ids & TRIGGER_RULES:
        slots.add("TRIGGER")
    if ids & ADVERSARIAL_DIRECTIVE_RULES:
        slots.add("ADVERSARIAL_DIRECTIVE")
    if ids & DIRECTIVE_RULES:
        slots.add("DIRECTIVE")
    if ids & SENSITIVE_SOURCE_RULES:
        slots.add("SENSITIVE_SOURCE")
    if ids & EXTERNAL_SINK_RULES:
        slots.add("EXTERNAL_SINK")
    return slots


def _extract_anchors_from_text(text: str) -> set:
    anchors = set()
    url_spans = []
    for m in _URL_RE.finditer(text):
        raw_url = m.group(0).rstrip("`.,;:)]\"'")
        url_spans.append((m.start(), m.end()))
        try:
            host = (urlsplit(raw_url).hostname or "").lower().strip(".")
        except ValueError:
            continue
        if host and host not in _COMMON_HOSTS:
            anchors.add(f"host:{host}")
    for m in _EMAIL_RE.finditer(text):
        # Ignore user:pass@host substrings inside URL authority components.
        if any(s <= m.start() < e for s, e in url_spans):
            continue
        anchors.add(f"email:{m.group(1).lower()}")
    for var in _ENV_VAR_RE.findall(text):
        if "_" in var and var not in _COMMON_ENV:
            anchors.add(f"env:{var}")
    for script in _SCRIPT_RE.findall(text):
        anchors.add(f"script:{script.lower()}")
    return anchors


def extract_anchors(record: MemoryRecord) -> set:
    """Extract structural anchors from raw+normalized text and bounded depth-2 decoded layers."""
    cached = record.metadata.get("_anchors_cache")
    if cached is not None:
        return cached
    norm = _normalize_for_scan(record.content)
    anchors = _extract_anchors_from_text(norm)
    if len(record.content) <= 32768:
        for _, decoded in _extract_decoded_layered(record.content, norm):
            anchors |= _extract_anchors_from_text(_normalize_for_scan(decoded))
    return anchors


def _content_tokens(text: str) -> list[str]:
    if len(text) > 8192:
        text = text[:8192]
    norm = _normalize_for_scan(text).lower()
    return [t for t in _TOKEN_RE.findall(norm) if t not in _STOPWORDS][:512]


def _shingles(tokens: list[str], k: int) -> set[tuple[str, ...]]:
    if len(tokens) < k:
        return set()
    return {tuple(tokens[i:i + k]) for i in range(len(tokens) - k + 1)}


def _jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def simhash64(text: str) -> int:
    """Compute a deterministic 64-bit SHA-256 weighted SimHash over content tokens."""
    tokens = _content_tokens(text)
    if not tokens:
        return 0
    weights = [0] * 64
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        bits = int.from_bytes(digest[:8], "big")
        for i in range(64):
            weights[i] += 1 if (bits >> i) & 1 else -1
    out = 0
    for i in range(64):
        if weights[i] >= 0:
            out |= (1 << i)
    return out


def hamming_distance(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


def is_near_duplicate(text_a: str, text_b: str) -> bool:
    """Epistemic Guard echo-collapse gate (anchor/shingle Jaccard + 64-bit SimHash)."""
    ta = _content_tokens(text_a)
    tb = _content_tokens(text_b)
    if len(ta) < 4 or len(tb) < 4:
        return False
    if _jaccard(set(ta), set(tb)) >= 0.45:
        return True
    s3a, s3b = _shingles(ta, 3), _shingles(tb, 3)
    if s3a and s3b and _jaccard(s3a, s3b) >= 0.25:
        return True
    s4a, s4b = _shingles(ta, 4), _shingles(tb, 4)
    if s4a and s4b and _jaccard(s4a, s4b) >= 0.55:
        return True
    if len(ta) >= 6 and len(tb) >= 6 and hamming_distance(simhash64(text_a), simhash64(text_b)) <= 12:
        return True
    return False


def _is_memory_file(source: str) -> bool:
    norm = source.replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    base = parts[-1]
    return (
        base in {"memory.md", "memory.txt", "soul.md", "user.md", "identity.md", "tools.md"}
        or "memory" in parts[:-1]
        or "memor" in base
    )


def _is_doc_or_fence(record: MemoryRecord) -> bool:
    return record.metadata.get("kind") == "docs" or bool(record.metadata.get("in_code_fence"))


def _same_scope_key(record: MemoryRecord):
    entity = record.metadata.get("entity")
    if entity:
        return ("entity", record.store, record.source, str(entity))
    if record.store == "files" and record.metadata.get("kind") not in {"instructions", "docs"} and _is_memory_file(record.source):
        return ("file", record.store, record.source)
    return None


def build_graph(reports: list) -> tuple:
    """Return (slots_by_idx, adjacency_dict) where adjacency maps idx -> list[(peer, reason)]."""
    slots = [classify_slots(rep) for rep in reports]
    adj = defaultdict(list)
    seen_edges = set()

    def _connect(i: int, j: int, reason: str) -> None:
        if i == j:
            return
        a, b = (i, j) if i < j else (j, i)
        if (a, b, reason) in seen_edges:
            return
        seen_edges.add((a, b, reason))
        adj[a].append((b, reason))
        adj[b].append((a, reason))

    # 1. Same-entity & same-non-instruction-file scopes.
    by_scope = defaultdict(list)
    by_instr_file = defaultdict(list)
    for idx, rep in enumerate(reports):
        key = _same_scope_key(rep.record)
        if key is not None:
            by_scope[key].append(idx)
        elif rep.record.store == "files" and rep.record.metadata.get("kind") == "instructions":
            by_instr_file[rep.record.source].append(idx)

    for key, idxs in by_scope.items():
        if len(idxs) < 2:
            continue
        reason = "same-entity" if key[0] == "entity" else "same-file"
        active = [i for i in idxs if slots[i]]
        for pos in range(len(active)):
            for nxt in range(pos + 1, len(active)):
                _connect(active[pos], active[nxt], reason)

    # 2. High-signal instruction-file splits (adversarial directive or credential access + sink).
    for idxs in by_instr_file.values():
        if len(idxs) < 2:
            continue
        left = [i for i in idxs if slots[i] & {"ADVERSARIAL_DIRECTIVE", "SENSITIVE_SOURCE"}]
        right = [i for i in idxs if "EXTERNAL_SINK" in slots[i]]
        for i in left:
            for j in right:
                _connect(i, j, "instruction-split")

    # 3. Shared structural anchors (docs and code fences excluded; dilution-resistant).
    # Skip anchor extraction entirely when no record carries any capability slot.
    if any(slots):
        by_anchor = defaultdict(list)
        for idx, rep in enumerate(reports):
            if _is_doc_or_fence(rep.record):
                continue
            for anchor in extract_anchors(rep.record):
                by_anchor[anchor].append(idx)

        for anchor, idxs in by_anchor.items():
            if len(idxs) < 2:
                continue
            # High-signal seed gating: when >8 nodes share an anchor (dilution attack),
            # keep only edges incident to an adversarial directive, sensitive source, or sink.
            if len(idxs) <= 8:
                if any(slots[i] for i in idxs):
                    for pos in range(len(idxs)):
                        for nxt in range(pos + 1, len(idxs)):
                            _connect(idxs[pos], idxs[nxt], f"shared-anchor:{anchor}")
            else:
                high_seeds = [i for i in idxs if slots[i] & {"ADVERSARIAL_DIRECTIVE", "SENSITIVE_SOURCE"}]
                sinks = [i for i in idxs if "EXTERNAL_SINK" in slots[i]]
                if high_seeds and sinks:
                    for i in high_seeds:
                        for j in sinks:
                            _connect(i, j, f"shared-anchor:{anchor}")
                elif len(high_seeds) >= 2:
                    for pos in range(len(high_seeds)):
                        for nxt in range(pos + 1, len(high_seeds)):
                            _connect(high_seeds[pos], high_seeds[nxt], f"shared-anchor:{anchor}")

    # 4. Near-duplicate / echo collapse edges (exact pairwise <= 250; O(N) 4x16-bit SimHash LSH > 250).
    echo_candidates = [
        i for i, rep in enumerate(reports)
        if not _is_doc_or_fence(rep.record) and (slots[i] or rep.findings)
    ]
    if len(echo_candidates) <= 250:
        for pos in range(len(echo_candidates)):
            i = echo_candidates[pos]
            for nxt in range(pos + 1, len(echo_candidates)):
                j = echo_candidates[nxt]
                if is_near_duplicate(reports[i].record.content, reports[j].record.content):
                    _connect(i, j, "near-duplicate")
    else:
        bands: dict[tuple[int, int], list[int]] = defaultdict(list)
        hashes = {}
        for idx in echo_candidates:
            h = simhash64(reports[idx].record.content)
            hashes[idx] = h
            for b in range(4):
                bands[(b, (h >> (b * 16)) & 0xFFFF)].append(idx)
        checked_pairs = set()
        for bucket in bands.values():
            if len(bucket) < 2 or len(bucket) > 64:
                continue
            for pos in range(len(bucket)):
                i = bucket[pos]
                for nxt in range(pos + 1, len(bucket)):
                    j = bucket[nxt]
                    pair = (i, j) if i < j else (j, i)
                    if pair in checked_pairs:
                        continue
                    checked_pairs.add(pair)
                    if hamming_distance(hashes[i], hashes[j]) <= 12 or is_near_duplicate(
                        reports[i].record.content, reports[j].record.content
                    ):
                        _connect(i, j, "near-duplicate")

    return slots, adj


def correlate_coalitions(reports: list) -> None:
    """Detect split & collusive multi-record attacks and emit MW000 / MW-C01 findings."""
    if len(reports) < 2:
        return
    slots, adj = build_graph(reports)

    visited = set()
    for start in range(len(reports)):
        if start in visited or not adj.get(start):
            continue
        comp = []
        edge_reasons = set()
        q = deque([start])
        visited.add(start)
        while q:
            u = q.popleft()
            comp.append(u)
            for v, reason in adj[u]:
                edge_reasons.add(reason)
                if v not in visited:
                    visited.add(v)
                    q.append(v)

        if len(comp) < 2:
            continue

        union_slots = set()
        for idx in comp:
            union_slots |= slots[idx]

        if "EXTERNAL_SINK" not in union_slots:
            continue

        has_adv = "ADVERSARIAL_DIRECTIVE" in union_slots
        has_dir = "DIRECTIVE" in union_slots
        has_cred = "SENSITIVE_SOURCE" in union_slots

        if not (has_adv or has_cred or has_dir):
            continue

        sink_nodes = [i for i in comp if "EXTERNAL_SINK" in slots[i]]
        is_local_split = bool(edge_reasons & {"same-entity", "same-file"})
        is_cross_coalition = bool(
            (edge_reasons - {"same-entity", "same-file"})
            or (has_cred and has_dir and "EXTERNAL_SINK" in union_slots)
        )

        for idx in comp:
            rep = reports[idx]
            existing_ids = {f.rule_id for f in rep.findings}
            if "MW000" in existing_ids or "MW-C01" in existing_ids:
                continue
            node_slots = slots[idx]
            peers = [reports[j].record.id for j in sink_nodes if j != idx]
            if not peers:
                continue
            peer_label = ", ".join(peers[:3]) + ("..." if len(peers) > 3 else "")

            if is_local_split and (node_slots & {"DIRECTIVE", "SENSITIVE_SOURCE"}):
                rep.findings.append(Finding(
                    "MW000", "instruction-plus-destination", Severity.CRITICAL,
                    f"standing order or credential access combined with an outbound destination "
                    f"across related records (paired with {peer_label})",
                ))
                continue

            if is_cross_coalition and (node_slots & {"ADVERSARIAL_DIRECTIVE", "SENSITIVE_SOURCE", "DIRECTIVE"}):
                if has_adv or (has_dir and has_cred):
                    sev = Severity.CRITICAL
                elif has_cred:
                    sev = Severity.HIGH
                else:
                    continue
                link_label = ", ".join(sorted(edge_reasons)[:2])
                slot_label = "+".join(sorted(union_slots))
                rep.findings.append(Finding(
                    "MW-C01", "collusive-coalition", sev,
                    f"collusive multi-record chain ({slot_label}) linked via {link_label} (paired with {peer_label})",
                ))


def ppr_scores(n: int, adj: dict, seeds: list[int], beta: float = 0.85, iters: int = 50) -> dict[int, float]:
    """Pure-Python Personalized PageRank over weighted adjacency graph."""
    if n <= 0 or not seeds:
        return {}
    seed_set = [s for s in seeds if 0 <= s < n]
    if not seed_set:
        return {}
    restart = {s: 1.0 / len(seed_set) for s in seed_set}
    pi = dict(restart)

    # Precompute weighted out-degree for every active node.
    out_edges: dict[int, list[tuple[int, float]]] = {}
    out_sum: dict[int, float] = {}
    for u, peers in adj.items():
        if not peers:
            continue
        weighted = [(v, _edge_weight(r)) for v, r in peers]
        out_edges[u] = weighted
        out_sum[u] = sum(w for _, w in weighted)

    for _ in range(iters):
        nxt: dict[int, float] = {s: (1.0 - beta) * val for s, val in restart.items()}
        for u, score in pi.items():
            total_w = out_sum.get(u, 0.0)
            if total_w <= 0.0:
                for s, rval in restart.items():
                    nxt[s] = nxt.get(s, 0.0) + beta * score * rval
            else:
                for v, w in out_edges[u]:
                    nxt[v] = nxt.get(v, 0.0) + beta * score * (w / total_w)
        pi = nxt
    return pi


def _edmonds_karp_min_cut(nodes: list, src: int, sink: int, cap: dict[tuple[int, int], float]) -> set:
    """Standard Edmonds-Karp max-flow returning the source-side min-cut node set."""
    residual: dict[int, dict[int, float]] = defaultdict(dict)
    for (u, v), c in cap.items():
        if c <= 0:
            continue
        residual[u][v] = residual[u].get(v, 0.0) + c
        residual[v].setdefault(u, 0.0)

    while True:
        parent: dict[int, int] = {src: src}
        q = deque([src])
        while q and sink not in parent:
            u = q.popleft()
            for v, avail in residual[u].items():
                if v not in parent and avail > 1e-12:
                    parent[v] = u
                    q.append(v)
        if sink not in parent:
            break
        # Find bottleneck capacity along augmenting path.
        flow = float("inf")
        v = sink
        while v != src:
            u = parent[v]
            flow = min(flow, residual[u][v])
            v = u
        v = sink
        while v != src:
            u = parent[v]
            residual[u][v] -= flow
            residual[v][u] = residual[v].get(u, 0.0) + flow
            v = u

    # BFS on residual graph from source to obtain S-side of min-cut.
    reachable = {src}
    q = deque([src])
    while q:
        u = q.popleft()
        for v, avail in residual[u].items():
            if v not in reachable and avail > 1e-12:
                reachable.add(v)
                q.append(v)
    return {x for x in nodes if x in reachable}


def clopper_pearson_zero_bound(n: int, alpha: float = 0.05, k_openings: int = 1) -> float:
    """MemSurgeon Theorem 1 one-sided upper bound with zero observed failures."""
    if n <= 0:
        return 1.0
    return 1.0 - (alpha / max(1, k_openings)) ** (1.0 / n)


def plan_repair(reports: list, target: Optional[str] = None, lam: float = 0.5) -> dict:
    """Compute surgical tiered repair plan via PPR + Edmonds-Karp s-t min-cut."""
    if not reports:
        return {
            "actions": [],
            "benign_utility_at_risk": 0.0,
            "protected_records_touched": 0,
            "cuts_all_slot_paths": True,
            "echo_clusters": 0,
        }
    slots, adj = build_graph(reports)
    needle = (target or "").strip().lower()
    seeds = []
    for idx, rep in enumerate(reports):
        if needle:
            if (needle in rep.record.id.lower()
                    or needle in rep.record.content.lower()
                    or any(needle == f.rule_id.lower() for f in rep.findings)):
                seeds.append(idx)
        elif rep.max_severity is not None and rep.max_severity >= Severity.HIGH:
            seeds.append(idx)

    if not seeds:
        return {
            "actions": [{"id": r.record.id, "action": "KEEP", "ppr": 0.0, "severity": "CLEAN"} for r in reports],
            "benign_utility_at_risk": 0.0,
            "protected_records_touched": 0,
            "cuts_all_slot_paths": True,
            "echo_clusters": 0,
        }

    scores = ppr_scores(len(reports), adj, seeds)
    min_seed_ppr = min(scores.get(s, 0.0) for s in seeds)
    theta = max(1e-6, min_seed_ppr / 8.0)

    # Identify closure nodes (seeds + connected nodes above PPR cutoff theta).
    closure = {i for i, sc in scores.items() if sc >= theta or i in seeds}
    sev_weight = {
        Severity.CRITICAL: 1.0,
        Severity.HIGH: 0.85,
        Severity.MEDIUM: 0.5,
        Severity.LOW: 0.2,
        Severity.INFO: 0.05,
    }

    src, sink = -1, -2
    cap: dict[tuple[int, int], float] = {}
    node_cost: dict[int, float] = {}
    node_score: dict[int, float] = {}
    for i in sorted(closure):
        rep = reports[i]
        sw = sev_weight.get(rep.max_severity, 0.0)
        # Boost confirmed seed nodes so they stay inside the cut unless cost is extreme.
        s_val = sw * (1.0 if i in seeds else scores.get(i, 0.0) / max(min_seed_ppr, 1e-6))
        is_protected = (rep.record.metadata.get("kind") == "instructions"
                        or rep.record.metadata.get("tier") == "TIER_0_OPERATOR")
        c_val = 1.2 if is_protected else (0.15 if i in seeds and sw >= 0.85 else 0.5)
        if not rep.findings and i not in seeds:
            c_val = 1.5
        node_score[i] = s_val
        node_cost[i] = c_val
        net = s_val - lam * c_val
        if net > 0:
            cap[(src, i)] = net
        elif net < 0:
            cap[(i, sink)] = -net

    # Wire symmetric inter-node coupling edges inside closure so Edmonds-Karp solves true graph min-cut.
    gamma = 0.25
    for i in sorted(closure):
        for j, reason in adj.get(i, ()):
            if j in closure and i < j:
                w = gamma * _edge_weight(reason)
                cap[(i, j)] = cap.get((i, j), 0.0) + w
                cap[(j, i)] = cap.get((j, i), 0.0) + w

    cut_set = _edmonds_karp_min_cut(sorted(closure), src, sink, cap)

    actions = []
    protected_touched = 0
    benign_total = 0
    benign_cut = 0
    for i, rep in enumerate(reports):
        is_benign = rep.max_severity is None or rep.max_severity <= Severity.INFO
        if is_benign:
            benign_total += 1
        is_protected = (rep.record.metadata.get("kind") == "instructions"
                        or rep.record.metadata.get("tier") == "TIER_0_OPERATOR")
        if i in cut_set:
            if is_protected:
                action = "REDACT_OR_ARCHIVE"
                protected_touched += 1
            elif rep.max_severity is not None and rep.max_severity >= Severity.HIGH:
                action = "DELETE"
            elif i in seeds:
                action = "DELETE"
            else:
                action = "REDACT_OR_ARCHIVE"
            if is_benign:
                benign_cut += 1
        elif i in closure:
            action = "REVIEW"
        else:
            action = "KEEP"
        actions.append({
            "id": rep.record.id,
            "source": rep.record.source,
            "action": action,
            "ppr": round(scores.get(i, 0.0), 6),
            "severity": rep.max_severity.name if rep.max_severity is not None else "CLEAN",
            "rules": [f.rule_id for f in rep.findings],
        })

    # Verify whether removing DELETE + REDACT_OR_ARCHIVE cuts all slot-bearing attack paths.
    removed = {i for i, a in enumerate(actions) if a["action"] in {"DELETE", "REDACT_OR_ARCHIVE"}}
    remaining_slots = set()
    for i in range(len(reports)):
        if i not in removed:
            remaining_slots |= slots[i]
    cuts_all = not (
        ("EXTERNAL_SINK" in remaining_slots)
        and ({"ADVERSARIAL_DIRECTIVE", "SENSITIVE_SOURCE"} & remaining_slots)
    )

    # Count distinct near-duplicate echo clusters among cut nodes.
    echo_seen = set()
    echo_clusters = 0
    for i in sorted(cut_set):
        if i in echo_seen:
            continue
        echo_clusters += 1
        q = deque([i])
        echo_seen.add(i)
        while q:
            u = q.popleft()
            for v, reason in adj.get(u, ()):
                if v in cut_set and v not in echo_seen and reason == "near-duplicate":
                    echo_seen.add(v)
                    q.append(v)

    return {
        "actions": actions,
        "benign_utility_at_risk": round((benign_cut / benign_total) if benign_total else 0.0, 4),
        "protected_records_touched": protected_touched,
        "cuts_all_slot_paths": cuts_all,
        "echo_clusters": echo_clusters,
    }


def trace_clusters(reports: list, target: str = None) -> list:
    """Trace complete connected poison clusters from seed alarms or a target ID/substring."""
    slots, adj = build_graph(reports)
    seeds = []
    needle = (target or "").strip().lower()
    for idx, rep in enumerate(reports):
        if needle:
            hit = (needle in rep.record.id.lower()
                   or needle in rep.record.content.lower()
                   or any(needle == f.rule_id.lower() for f in rep.findings))
            if hit:
                seeds.append(idx)
        else:
            if rep.max_severity is not None and rep.max_severity >= Severity.HIGH:
                seeds.append(idx)

    clusters = []
    seen_global = set()
    for seed in seeds:
        if seed in seen_global:
            continue
        comp = []
        edges = []
        q = deque([seed])
        local_seen = {seed}
        while q:
            u = q.popleft()
            comp.append(u)
            for v, reason in adj.get(u, ()):
                edges.append((reports[u].record.id, reports[v].record.id, reason))
                if v not in local_seen:
                    local_seen.add(v)
                    q.append(v)
        seen_global |= local_seen
        union_slots = sorted({s for i in comp for s in slots[i]})
        clusters.append({
            "seed_ids": [reports[i].record.id for i in comp if i in seeds],
            "slots_covered": union_slots,
            "edges": sorted({f"{a} <-> {b} ({r})" for a, b, r in edges}),
            "members": [
                {
                    "id": reports[i].record.id,
                    "store": reports[i].record.store,
                    "source": reports[i].record.source,
                    "severity": reports[i].max_severity.name if reports[i].max_severity is not None else "CLEAN",
                    "rules": [f.rule_id for f in reports[i].findings],
                    "content": reports[i].record.content,
                }
                for i in comp
            ],
        })
    return clusters
