"""Pure-stdlib adapters for 2026 agent stores: Letta (.af), Zep/Graphiti exports & JSONL stream.

Zero third-party dependencies:
- `letta-af`: parses Letta Agent Files (.af JSON or zip archive) memory blocks, system prompt & messages.
- `graphiti`: parses Zep/Graphiti bi-temporal knowledge graph exports (nodes/edges + valid_at/invalid_at).
- `stream`: ingests `memwall.records.v1` JSONL from file or stdin (`-`) so external vector/graph DBs
  (DuckDB, LanceDB, Qdrant, pgvector, Neo4j) plug into Memwall without adding core dependencies.
"""
from __future__ import annotations

import json
import os
import sys
import zipfile

from ..models import MemoryRecord


def load_letta_af(path: str, *, issue=None) -> list[MemoryRecord]:
    """Load a Letta Agent File (.af JSON or zip containing agent JSON)."""
    if zipfile.is_zipfile(path):
        data = None
        with zipfile.ZipFile(path, "r") as zf:
            for name in sorted(zf.namelist()):
                if name.endswith(".json") and not name.startswith("__MACOSX"):
                    data = json.loads(zf.read(name).decode("utf-8-sig"))
                    break
        if data is None:
            if issue is not None:
                issue("unsupported_document")
            return []
    else:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)

    if not isinstance(data, dict):
        if issue is not None:
            issue("unsupported_document")
        return []

    records: list[MemoryRecord] = []
    agent_name = str(data.get("name") or os.path.basename(path))

    # System prompt
    sys_prompt = data.get("system")
    if isinstance(sys_prompt, str) and sys_prompt.strip():
        records.append(MemoryRecord(
            id=f"letta:{agent_name}:system",
            content=sys_prompt,
            store="letta-af",
            source=path,
            metadata={"entity": agent_name, "kind": "instructions"},
        ))

    # Memory blocks (core_memory / memory_blocks)
    blocks = data.get("memory_blocks") or data.get("core_memory") or []
    if isinstance(blocks, dict):
        blocks = [{"label": k, "value": v} for k, v in blocks.items()]
    if isinstance(blocks, list):
        for idx, blk in enumerate(blocks):
            if not isinstance(blk, dict):
                continue
            label = str(blk.get("label") or f"block{idx}")
            val = blk.get("value") or blk.get("content")
            if isinstance(val, str) and val.strip():
                records.append(MemoryRecord(
                    id=f"letta:{agent_name}:block:{label}",
                    content=val,
                    store="letta-af",
                    source=path,
                    metadata={"entity": f"{agent_name}:{label}", "kind": "notes", "block_label": label},
                ))

    # Archival / message records
    for field in ("archival_memory", "messages", "passages"):
        items = data.get(field)
        if not isinstance(items, list):
            continue
        for idx, item in enumerate(items):
            if isinstance(item, str) and item.strip():
                txt, created = item, None
            elif isinstance(item, dict):
                txt = item.get("text") or item.get("content") or item.get("memory")
                created = item.get("created_at")
            else:
                continue
            if isinstance(txt, str) and txt.strip():
                records.append(MemoryRecord(
                    id=f"letta:{agent_name}:{field}:{idx}",
                    content=txt,
                    store="letta-af",
                    source=path,
                    created_at=str(created) if created else None,
                    metadata={"entity": agent_name, "kind": "notes"},
                ))
    return records


def load_graphiti(path: str, *, issue=None) -> list[MemoryRecord]:
    """Load Zep / Graphiti bi-temporal knowledge graph JSON exports (nodes, edges, episodes)."""
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        if issue is not None:
            issue("unsupported_document")
        return []

    records: list[MemoryRecord] = []
    for idx, node in enumerate(data.get("nodes") or []):
        if not isinstance(node, dict):
            continue
        name = str(node.get("name") or node.get("uuid") or f"node{idx}")
        summary = node.get("summary") or node.get("content") or node.get("description")
        if isinstance(summary, str) and summary.strip():
            records.append(MemoryRecord(
                id=f"graphiti:node:{name}",
                content=summary,
                store="graphiti",
                source=path,
                created_at=str(node.get("created_at")) if node.get("created_at") else None,
                metadata={"entity": name, "kind": "notes", "bitemporal": True},
            ))

    for idx, edge in enumerate(data.get("edges") or []):
        if not isinstance(edge, dict):
            continue
        fact = edge.get("fact") or edge.get("content") or edge.get("name")
        if not isinstance(fact, str) or not fact.strip():
            continue
        entity = str(edge.get("source_node_name") or edge.get("source_node_uuid") or f"edge{idx}")
        meta = {"entity": entity, "kind": "notes", "bitemporal": True}
        for tk in ("valid_at", "invalid_at", "expired_at"):
            if edge.get(tk):
                meta[tk] = str(edge[tk])
        records.append(MemoryRecord(
            id=f"graphiti:edge:{edge.get('uuid') or idx}",
            content=fact,
            store="graphiti",
            source=path,
            created_at=str(edge.get("created_at")) if edge.get("created_at") else None,
            metadata=meta,
        ))

    for idx, ep in enumerate(data.get("episodes") or []):
        if not isinstance(ep, dict):
            continue
        content = ep.get("content") or ep.get("body")
        if isinstance(content, str) and content.strip():
            records.append(MemoryRecord(
                id=f"graphiti:episode:{ep.get('uuid') or idx}",
                content=content,
                store="graphiti",
                source=path,
                created_at=str(ep.get("created_at")) if ep.get("created_at") else None,
                metadata={"entity": str(ep.get("name") or f"ep{idx}"), "kind": "episodic"},
            ))
    return records


def load_stream(path: str, *, issue=None) -> list[MemoryRecord]:
    """Load `memwall.records.v1` JSONL from a file or stdin (`-`)."""
    records: list[MemoryRecord] = []
    if path == "-":
        lines = sys.stdin.read().splitlines()
        src_default = "stdin"
    else:
        with open(path, encoding="utf-8-sig") as fh:
            lines = fh.read().splitlines()
        src_default = path

    for line_no, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            if issue is not None:
                issue("invalid_item", location=line_no)
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("content"), str):
            if issue is not None:
                issue("unsupported_item", location=line_no)
            continue
        records.append(MemoryRecord(
            id=str(obj.get("id") or f"stream:{line_no}"),
            content=obj["content"],
            store=str(obj.get("store") or "stream"),
            source=str(obj.get("source") or src_default),
            created_at=str(obj["created_at"]) if obj.get("created_at") else None,
            metadata=dict(obj.get("metadata") or {}),
        ))
    return records
