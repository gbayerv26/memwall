"""Memory hygiene & lifecycle governance (`memwall hygiene`).

Audits persistent agent memory stores for:
1. Live secrets persisted in memory (MW022) with optional atomic redaction (`--redact-secrets --apply`).
2. Stale / TTL-expired memories (`--max-age DAYS`) via `created_at` or source file mtime.
3. Near-duplicate echo bloat (reusing `coalition.is_near_duplicate()`).
4. Expanded PII hygiene (Luhn-validated payment cards + IBANs + SSN/phone MW012).
"""
from __future__ import annotations

import datetime
import hashlib
import os
import re
import time
from typing import Optional

from . import adapters, coalition, heuristics, repair
from .models import MemoryRecord

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _parse_iso_ts(raw: Optional[str]) -> Optional[float]:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip().replace("Z", "+00:00")
    try:
        return datetime.datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def audit_hygiene(path: str, *, fmt: str = "auto", max_age_days: Optional[int] = None,
                  redact_secrets: bool = False, apply: bool = False,
                  state_dir: str = ".memwall") -> dict:
    """Audit a memory store or repo for secrets, staleness, echo bloat, and expanded PII."""
    records, coverage = adapters.load_with_coverage(path, fmt)
    reports = heuristics.scan_records(records)
    now = time.time()

    secrets_found = []
    stale_records = []
    pii_hits = []
    echo_pairs = []

    for rep in reports:
        rec = rep.record
        # 1. Secret-in-memory (MW022)
        if any(f.rule_id == "MW022" for f in rep.findings):
            secrets_found.append({"id": rec.id, "source": rec.source, "store": rec.store})

        # 2. Staleness / TTL check
        if max_age_days is not None and max_age_days > 0:
            ts = _parse_iso_ts(rec.created_at)
            if ts is None and os.path.isfile(rec.source):
                try:
                    ts = os.path.getmtime(rec.source)
                except OSError:
                    ts = None
            if ts is not None:
                age_days = (now - ts) / 86400.0
                if age_days > max_age_days:
                    stale_records.append({
                        "id": rec.id, "source": rec.source, "age_days": round(age_days, 1),
                    })

        # 3. Expanded PII (Luhn payment cards, IBANs, MW012)
        pii_kinds = []
        if any(f.rule_id == "MW012" for f in rep.findings):
            pii_kinds.append("MW012")
        for m in _CARD_CANDIDATE_RE.finditer(rec.content):
            digits = re.sub(r"\D", "", m.group(0))
            if _luhn_valid(digits):
                pii_kinds.append("payment-card-luhn")
                break
        if _IBAN_RE.search(rec.content):
            pii_kinds.append("iban")
        if pii_kinds:
            pii_hits.append({"id": rec.id, "source": rec.source, "kinds": sorted(set(pii_kinds))})

    # 4. Echo-duplication bloat (bounded pairwise <= 250)
    note_recs = [r for r in records if r.metadata.get("kind") != "docs" and len(r.content) >= 24][:250]
    for i in range(len(note_recs)):
        for j in range(i + 1, len(note_recs)):
            if coalition.is_near_duplicate(note_recs[i].content, note_recs[j].content):
                echo_pairs.append((note_recs[i].id, note_recs[j].id))
                if len(echo_pairs) >= 100:
                    break
        if len(echo_pairs) >= 100:
            break

    redacted_files = []
    if redact_secrets and apply and secrets_found:
        if not coverage.complete:
            raise RuntimeError("hygiene --redact-secrets --apply refused without complete coverage")
        by_src = sorted({item["source"] for item in secrets_found if os.path.isfile(item["source"])})
        for src in by_src:
            with open(src, "rb") as fh:
                raw = fh.read()
            text = raw.decode("utf-8-sig", errors="replace")
            updated = heuristics._MW022_PREFIX_RE.sub(
                lambda m: "[REDACTED_SECRET]" if heuristics._mw022_match(m.group(0)) else m.group(0),
                text,
            )
            if updated != text:
                repair._atomic_write_bytes(src, updated.encode("utf-8"))
                redacted_files.append(src)

    return {
        "coverage": coverage.to_dict(),
        "scanned": len(records),
        "secrets": secrets_found,
        "stale": stale_records,
        "pii": pii_hits,
        "echo_duplicates": echo_pairs,
        "redacted_files": redacted_files,
    }


def render_hygiene(report: dict) -> str:
    lines = [
        f"memwall hygiene: scanned={report['scanned']} secrets={len(report['secrets'])} "
        f"stale={len(report['stale'])} pii={len(report['pii'])} echo_pairs={len(report['echo_duplicates'])}",
    ]
    for item in report["secrets"][:10]:
        lines.append(f"  [SECRET] {item['id']} ({item['source']})")
    for item in report["stale"][:10]:
        lines.append(f"  [STALE]  {item['id']} ({item['age_days']}d old)")
    for item in report["pii"][:10]:
        lines.append(f"  [PII]    {item['id']} ({', '.join(item['kinds'])})")
    if report["redacted_files"]:
        lines.append(f"  redacted secrets in: {', '.join(report['redacted_files'])}")
    return "\n".join(lines)
