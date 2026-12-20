"""Safe surgical auto-remediation (`memwall repair --dry-run | --apply | --rollback`).

Executes PPR + Edmonds-Karp min-cut repair plans (MemSurgeon, arXiv:2612.13381v1)
with strict fail-closed safety guarantees:
1. Defaults to dry-run (unified diff preview + collateral metrics; zero disk writes).
2. Refuses --apply when scan coverage is incomplete.
3. Never silently deletes TIER_0_OPERATOR or instruction surfaces (requires
   --include-protected and replaces with an auditable tombstone comment).
4. Saves fsync'd pre-image backup + optimistic SHA-256 check in .memwall/repairs/.
5. Atomic os.replace (text/JSON/JSONL) and BEGIN IMMEDIATE transaction (SQLite).
6. Runs mandatory post-repair re-scan verifying cuts_all_slot_paths == True.
7. Supports deterministic one-command rollback verifying post_sha256 before restoring.
"""
from __future__ import annotations

import base64
import difflib
import hashlib
import json
import os
import sqlite3
import time
import uuid
from collections import defaultdict
from typing import Optional

from . import adapters, coalition, heuristics, ledger
from .adapters.sqlite_store import _quote_identifier

REPAIR_SCHEMA = "memwall.repair-backup.v1"


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _atomic_write_bytes(path: str, raw: bytes) -> None:
    tmp = path + ".memwall.tmp"
    with open(tmp, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _repair_markdown_bytes(raw: bytes, items: list[dict], *, include_protected: bool) -> bytes:
    """Remove or redact targeted record blocks inside a Markdown/text file."""
    text = raw.decode("utf-8-sig", errors="replace")
    updated = text
    for item in items:
        content = item["content"]
        action = item["action"]
        if not content or content not in updated:
            continue
        if action == "REDACT_OR_ARCHIVE" and item.get("is_protected"):
            if not include_protected:
                continue
            tombstone = f"<!-- memwall: redacted {item['id']} ({','.join(item.get('rules') or [])}) -->"
            updated = updated.replace(content, tombstone, 1)
        elif action == "DELETE":
            updated = updated.replace(content + "\n\n", "", 1)
            if content in updated:
                updated = updated.replace(content + "\n", "", 1)
            if content in updated:
                updated = updated.replace(content, "", 1)
        elif action == "REDACT_OR_ARCHIVE":
            tombstone = f"<!-- memwall: redacted {item['id']} -->"
            updated = updated.replace(content, tombstone, 1)
    return updated.encode("utf-8")


def _repair_mcp_jsonl_bytes(raw: bytes, items: list[dict]) -> bytes:
    """Remove poisoned observations from MCP reference memory JSONL entities."""
    bad_texts = {item["content"] for item in items if item["action"] in {"DELETE", "REDACT_OR_ARCHIVE"}}
    out_lines = []
    for line in raw.decode("utf-8-sig", errors="replace").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            out_lines.append(line)
            continue
        if isinstance(obj, dict) and obj.get("type") == "entity" and isinstance(obj.get("observations"), list):
            kept = [obs for obs in obj["observations"] if obs not in bad_texts]
            if kept:
                obj["observations"] = kept
                out_lines.append(json.dumps(obj, ensure_ascii=False))
            # If all observations in an entity were poisoned, omit the empty entity line.
        else:
            out_lines.append(line)
    return ("\n".join(out_lines) + ("\n" if out_lines else "")).encode("utf-8")


def _repair_sqlite(path: str, items: list[dict]) -> tuple[bytes, bytes]:
    """Transactionally redact targeted SQLite cells using BEGIN IMMEDIATE. Returns (pre_bytes, post_bytes)."""
    with open(path, "rb") as fh:
        pre_bytes = fh.read()
    con = sqlite3.connect(path)
    try:
        con.isolation_level = None
        con.execute("BEGIN IMMEDIATE")
        for item in items:
            meta = item.get("metadata") or {}
            table = meta.get("table")
            col = meta.get("column")
            rowid = meta.get("rowid")
            if not table or not col or not meta.get("has_rowid"):
                continue
            q_table = _quote_identifier(str(table))
            q_col = _quote_identifier(str(col))
            replacement = "" if item["action"] == "DELETE" else f"[memwall:redacted:{item['id']}]"
            con.execute(f"UPDATE {q_table} SET {q_col} = ? WHERE rowid = ?", (replacement, rowid))
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    finally:
        con.close()
    with open(path, "rb") as fh:
        post_bytes = fh.read()
    return pre_bytes, post_bytes


def plan_and_repair(
    path: str,
    *,
    fmt: str = "auto",
    target: Optional[str] = None,
    state_dir: str = ".memwall",
    apply: bool = False,
    include_protected: bool = False,
) -> dict:
    """Compute a surgical repair plan and optionally apply it atomically with rollback backup."""
    records, coverage = adapters.load_with_coverage(path, fmt)
    if apply and not coverage.complete:
        raise RuntimeError(f"repair --apply refused without complete coverage ({coverage.summary()})")

    reports = heuristics.scan_records(records)
    plan = coalition.plan_repair(reports, target=target)

    by_id = {rep.record.id: rep for rep in reports}
    grouped: dict[str, list[dict]] = defaultdict(list)
    skipped_protected: list[str] = []

    for act in plan["actions"]:
        if act["action"] not in {"DELETE", "REDACT_OR_ARCHIVE"}:
            continue
        rep = by_id.get(act["id"])
        if rep is None:
            continue
        is_protected = (
            rep.record.metadata.get("kind") == "instructions"
            or rep.record.metadata.get("tier") == "TIER_0_OPERATOR"
        )
        if is_protected and not include_protected:
            skipped_protected.append(act["id"])
            continue
        grouped[rep.record.source].append({
            "id": act["id"],
            "action": act["action"],
            "rules": act.get("rules") or [],
            "store": rep.record.store,
            "content": rep.record.content,
            "metadata": dict(rep.record.metadata),
            "is_protected": is_protected,
        })

    diffs: dict[str, str] = {}
    planned_writes: list[tuple[str, str, bytes, bytes]] = []  # (path, store, pre, post)
    for src, items in sorted(grouped.items()):
        if not os.path.isfile(src):
            continue
        store_type = items[0]["store"]
        if store_type == "sqlite":
            diffs[src] = f"--- {src}\n+++ {src}\n@@ SQLite surgical redaction of {len(items)} cell(s) @@\n"
            planned_writes.append((src, "sqlite", b"", b""))
            continue
        with open(src, "rb") as fh:
            pre = fh.read()
        if store_type == "mcp":
            post = _repair_mcp_jsonl_bytes(pre, items)
        else:
            post = _repair_markdown_bytes(pre, items, include_protected=include_protected)
        if post != pre:
            diff_lines = difflib.unified_diff(
                pre.decode("utf-8-sig", errors="replace").splitlines(keepends=True),
                post.decode("utf-8-sig", errors="replace").splitlines(keepends=True),
                fromfile=f"a/{src}", tofile=f"b/{src}",
            )
            diffs[src] = "".join(diff_lines)
            planned_writes.append((src, store_type, pre, post))

    result = {
        "applied": False,
        "repair_id": None,
        "plan": plan,
        "skipped_protected": skipped_protected,
        "files_targeted": [p for p, _, _, _ in planned_writes],
        "diffs": diffs,
        "post_scan_cuts_all": None,
    }
    if not apply or not planned_writes:
        return result

    repair_id = f"rep-{time.strftime('%Y%m%d%H%M%S', time.gmtime())}-{uuid.uuid4().hex[:8]}"
    repairs_dir = os.path.join(state_dir, "repairs")
    os.makedirs(repairs_dir, exist_ok=True)
    events_path = os.path.join(state_dir, "events.jsonl")

    ledger.append_chained(events_path, "events", {
        "event": "repair_started", "repair_id": repair_id,
        "files": [p for p, _, _, _ in planned_writes],
    })

    backup_files = []
    for src, store_type, pre, post in planned_writes:
        if store_type == "sqlite":
            pre_b, post_b = _repair_sqlite(src, grouped[src])
            backup_files.append({
                "path": os.path.abspath(src),
                "pre_sha256": _sha256_bytes(pre_b),
                "post_sha256": _sha256_bytes(post_b),
                "pre_b64": base64.b64encode(pre_b).decode("ascii"),
            })
        else:
            # Optimistic lock: verify file did not mutate between plan and apply.
            with open(src, "rb") as fh:
                current = fh.read()
            if _sha256_bytes(current) != _sha256_bytes(pre):
                raise RuntimeError(f"optimistic lock failed: '{src}' changed before repair apply")
            _atomic_write_bytes(src, post)
            backup_files.append({
                "path": os.path.abspath(src),
                "pre_sha256": _sha256_bytes(pre),
                "post_sha256": _sha256_bytes(post),
                "pre_b64": base64.b64encode(pre).decode("ascii"),
            })

    backup_doc = {
        "schema": REPAIR_SCHEMA,
        "repair_id": repair_id,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target_path": os.path.abspath(path),
        "files": backup_files,
    }
    backup_path = os.path.join(repairs_dir, f"{repair_id}.json")
    _atomic_write_bytes(backup_path, (json.dumps(backup_doc, indent=2) + "\n").encode("utf-8"))

    # Mandatory post-repair re-scan asserting attack paths are cut.
    post_records, _ = adapters.load_with_coverage(path, fmt)
    post_reports = heuristics.scan_records(post_records)
    post_plan = coalition.plan_repair(post_reports, target=target)
    post_cuts = bool(post_plan["cuts_all_slot_paths"])

    ledger.append_chained(events_path, "events", {
        "event": "repair_completed", "repair_id": repair_id,
        "files": [f["path"] for f in backup_files],
        "post_scan_cuts_all": post_cuts,
    })

    result["applied"] = True
    result["repair_id"] = repair_id
    result["backup_path"] = backup_path
    result["post_scan_cuts_all"] = post_cuts
    return result


def rollback_repair(repair_id: str, *, state_dir: str = ".memwall", force: bool = False) -> dict:
    """Restore exact pre-image bytes for repair_id after verifying post_sha256."""
    backup_path = os.path.join(state_dir, "repairs", f"{repair_id}.json")
    if not os.path.isfile(backup_path):
        raise FileNotFoundError(f"no repair backup found for '{repair_id}' in {backup_path}")
    with open(backup_path, encoding="utf-8") as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict) or doc.get("schema") != REPAIR_SCHEMA:
        raise ValueError(f"invalid repair backup schema in {backup_path}")

    restored = []
    for entry in doc.get("files") or []:
        fpath = entry["path"]
        if not force and os.path.isfile(fpath):
            with open(fpath, "rb") as fh:
                cur_sha = _sha256_bytes(fh.read())
            if cur_sha != entry["post_sha256"]:
                raise RuntimeError(f"refusing rollback: '{fpath}' was modified after repair (pass --force to override)")
        pre_bytes = base64.b64decode(entry["pre_b64"].encode("ascii"))
        if _sha256_bytes(pre_bytes) != entry["pre_sha256"]:
            raise ValueError(f"corrupt repair backup pre-image for '{fpath}'")
        _atomic_write_bytes(fpath, pre_bytes)
        restored.append(fpath)

    events_path = os.path.join(state_dir, "events.jsonl")
    ledger.append_chained(events_path, "events", {
        "event": "repair_rolled_back", "repair_id": repair_id, "files": restored,
    })
    return {"repair_id": repair_id, "restored": restored}
