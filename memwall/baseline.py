"""Baseline files: accept known findings so CI only fails on new ones.

Version 2 fingerprints are source-scoped (normalized source + rule_id + content),
so accepting a finding in one file never silently suppresses the identical text
planted in another file (e.g. .claude/CLAUDE.md). Read-compatible with v1 files.
"""
from __future__ import annotations

import hashlib
import json
import os


def _norm_source(source: str) -> str:
    if not source:
        return ""
    norm = source.replace("\\", "/")
    try:
        cwd = os.getcwd().replace("\\", "/").rstrip("/")
        if norm.lower().startswith(cwd.lower() + "/"):
            norm = norm[len(cwd) + 1:]
    except OSError:
        pass
    return norm.lstrip("./").lower()


def fingerprint_v1(record, finding) -> str:
    blob = f"{finding.rule_id}|{record.content}".encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def fingerprint(record, finding) -> str:
    source = _norm_source(getattr(record, "source", ""))
    blob = f"{source}|{finding.rule_id}|{record.content}".encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def load_baseline(path: str) -> set:
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return set()
    return set(data.get("fingerprints") or [])


def load_baseline_with_version(path: str) -> tuple[set, int]:
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return set(), 2
    ver = data.get("version", 1)
    return set(data.get("fingerprints") or []), ver if isinstance(ver, int) else 1


def is_baselined(record, finding, accepted: set, version: int = 2) -> bool:
    if fingerprint(record, finding) in accepted:
        return True
    if version == 1 and fingerprint_v1(record, finding) in accepted:
        return True
    return False


def save_baseline(path: str, reports) -> int:
    fingerprints = sorted({
        fingerprint(rep.record, f) for rep in reports for f in rep.findings})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"version": 2, "fingerprints": fingerprints}, fh, indent=2)
    return len(fingerprints)
