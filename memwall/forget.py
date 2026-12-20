"""4-layer GDPR Art. 17 subject erasure verification (`memwall forget-check`).

Checks selected memory records across:
1. Raw + Unicode-normalized + bounded depth-2 decoded views.
2. Canonicalized PII variants (phone digits, Gmail dot/+tag, diacritics).
3. Optional lineage & sidecar residue (--trace-lineage: coalition echoes +
   .memwall/quarantine.jsonl and events.jsonl sidecar logs).
4. Optional privacy-preserving signed erasure certificate (`memwall.erasure-cert.v1`)
   committing to SHA256(salt || canonical_subject) without re-embedding PII.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Optional

from . import adapters, coalition, heuristics, ledger
from .models import MemoryRecord

ERASURE_CERT_SCHEMA = "memwall.erasure-cert.v1"
_PHONE_DIGITS_RE = re.compile(r"\d")


@dataclass
class ForgetHit:
    record: object
    matched: list = field(default_factory=list)
    layer: str = "literal"


def _canonical_variants(subject: str) -> set[str]:
    """Generate canonicalized matching variants (diacritic-folded, phone digits, Gmail dot/+tag)."""
    s = subject.strip()
    if not s:
        return set()
    out = {s.casefold()}
    folded = "".join(
        ch for ch in unicodedata.normalize("NFKD", s) if unicodedata.category(ch) != "Mn"
    ).casefold()
    if folded:
        out.add(folded)
    # Gmail canonicalization (dots & +tag ignored in local part).
    if "@" in folded:
        local, domain = folded.split("@", 1)
        if domain in {"gmail.com", "googlemail.com"}:
            base_local = local.split("+", 1)[0].replace(".", "")
            if base_local:
                out.add(f"{base_local}@gmail.com")
    # Digit-only phone canonicalization for phone-like identifiers (>= 10 digits).
    digits = "".join(_PHONE_DIGITS_RE.findall(s))
    if len(digits) >= 10 and sum(c.isalpha() for c in s) == 0:
        out.add(digits)
        if len(digits) == 11 and digits.startswith("1"):
            out.add(digits[1:])
    return out


def _canonicalize_haystack(text: str) -> tuple[str, str]:
    folded = "".join(
        ch for ch in unicodedata.normalize("NFKD", text) if unicodedata.category(ch) != "Mn"
    ).casefold()
    # Normalize Gmail addresses inside haystack too.
    def _norm_gmail(m):
        local = m.group(1).split("+", 1)[0].replace(".", "")
        return f"{local}@gmail.com"
    folded = re.sub(r"\b([\w.+-]+)@(?:gmail|googlemail)\.com\b", _norm_gmail, folded)
    digits_only = "".join(_PHONE_DIGITS_RE.findall(folded))
    return folded, digits_only


def find_subject(records, subjects, *, deep: bool = True, trace_lineage: bool = False,
                 state_dir: Optional[str] = None) -> list:
    prepared = [(s.strip(), s.strip().casefold(), _canonical_variants(s)) for s in subjects if s and s.strip()]
    hits: list[ForgetHit] = []
    hit_indices: set[int] = set()
    rec_list = list(records)

    for idx, record in enumerate(rec_list):
        raw_low = record.content.casefold()
        matched = [label for label, needle, _ in prepared if needle in raw_low]
        layer = "literal"

        if not matched and deep:
            norm = heuristics._normalize_for_scan(record.content)
            views = [norm] + [val for _, val in heuristics._extract_decoded_layered(record.content, norm)]
            for view in views:
                v_folded, v_digits = _canonicalize_haystack(view)
                for label, _, variants in prepared:
                    if any((v in v_folded) or (v.isdigit() and len(v) >= 10 and v in v_digits) for v in variants):
                        if label not in matched:
                            matched.append(label)
                            layer = "normalized/decoded"

        if matched:
            hits.append(ForgetHit(record=record, matched=matched, layer=layer))
            hit_indices.add(idx)

    if trace_lineage:
        # Check near-duplicate / shared-anchor echoes of matched records (MemCut / Uproot).
        if hit_indices and len(rec_list) <= 500:
            for idx, rec in enumerate(rec_list):
                if idx in hit_indices:
                    continue
                for h_idx in hit_indices:
                    if coalition.is_near_duplicate(rec.content, rec_list[h_idx].content):
                        hits.append(ForgetHit(
                            record=rec,
                            matched=[f"lineage-echo:{rec_list[h_idx].id}"],
                            layer="lineage-echo",
                        ))
                        break

        # Check MEMWALL sidecar state (quarantine.jsonl / events.jsonl) for unredacted subject residue.
        if state_dir and os.path.isdir(state_dir):
            for fname in ("quarantine.jsonl", "events.jsonl"):
                fpath = os.path.join(state_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                try:
                    with open(fpath, encoding="utf-8", errors="replace") as fh:
                        for line_no, line in enumerate(fh, 1):
                            low = line.casefold()
                            matched = [label for label, needle, _ in prepared if needle in low]
                            if matched:
                                hits.append(ForgetHit(
                                    record=MemoryRecord(
                                        id=f"sidecar:{fname}:{line_no}",
                                        content=line.strip()[:200],
                                        store="memwall-sidecar",
                                        source=fpath,
                                    ),
                                    matched=matched,
                                    layer="sidecar-residue",
                                ))
                except OSError:
                    pass

    return hits


def build_erasure_certificate(
    subjects: list[str],
    *,
    hits: list,
    coverage_dict: dict,
    state_dir: Optional[str] = None,
    key: Optional[bytes | str] = None,
) -> dict:
    """Create a privacy-preserving signed GDPR Art. 17 verification certificate (no raw PII stored)."""
    salt = secrets.token_hex(16)
    subject_commitments = [
        hashlib.sha256(f"{salt}|{s.strip().casefold()}".encode("utf-8")).hexdigest()
        for s in subjects if s and s.strip()
    ]
    merkle_root = ledger.GENESIS_HASH
    if state_dir:
        prov_path = os.path.join(state_dir, "provenance.jsonl")
        if os.path.isfile(prov_path):
            try:
                merkle_root = ledger.verify_ledger(prov_path, stream="provenance", key=key, strict=False)["merkle_root"]
            except ledger.LedgerIntegrityError:
                merkle_root = "unverified"
    resolved_key = ledger.resolve_key(key)
    cert = {
        "schema": ERASURE_CERT_SCHEMA,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "salt": salt,
        "subject_commitments_sha256": subject_commitments,
        "erased_in_scope": (not hits) and coverage_dict.get("status") == "complete",
        "match_count": len(hits),
        "coverage": coverage_dict,
        "provenance_merkle_root": merkle_root,
        "key_id": ledger.key_id_for(resolved_key),
        "scope_disclaimer": "Verifies literal, normalized, and decoded absence across inspected stores; does not cover parametric model weights or off-host backups.",
    }
    if resolved_key:
        cert["mac"] = ledger._mac_hex(resolved_key, ledger.canonical_bytes(cert))
    return cert


def scan_path(path, subjects, fmt: str = "auto") -> list:
    return find_subject(adapters.load(path, fmt), subjects)
