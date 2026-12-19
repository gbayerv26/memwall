"""Tamper-evident hash-chained ledgers, RFC 6962 Merkle roots, and signed state.

Pure Python 3.9+ stdlib implementation supporting:
- Mode A (default zero-config): SHA-256 hash chain + RFC 6962 Merkle root.
- Mode B (optional MEMWALL_LEDGER_KEY): HMAC-SHA256 authentication.
- Mode C (optional detached anchor file): tail-truncation & rollback detection.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from contextlib import contextmanager
from typing import Optional

from .contracts import ContractError, strict_loads

GENESIS_HASH = "0" * 64
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
SIGNED_STATE_SCHEMA = "memwall.signed-state.v1"
LEDGER_ENVELOPE_SCHEMA = "memwall.ledger-row.v1"
ANCHOR_SCHEMA = "memwall.ledger-anchor.v1"


class LedgerIntegrityError(RuntimeError):
    """Raised when a hash-chained ledger, signed state file, or anchor fails verification."""


@contextmanager
def file_lock(path: str, wait: bool = True, timeout: float = 5.0):
    """OS-owned advisory lock, automatically released when a process dies."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "a+b") as fh:
        if os.fstat(fh.fileno()).st_size == 0:
            fh.write(b"\0")
            fh.flush()
        deadline = time.monotonic() + (timeout if wait else 0.0)
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise LedgerIntegrityError("state busy or lock unavailable") from exc
                time.sleep(0.01)
        try:
            yield
        finally:
            if os.name == "nt":
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fh, fcntl.LOCK_UN)


def canonical_bytes(obj: object) -> bytes:
    """Deterministic canonical JSON bytes (sorted keys, no NaN/Inf, compact)."""
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_key(key: Optional[bytes | str] = None) -> Optional[bytes]:
    """Resolve optional ledger HMAC key (64 hex chars or UTF-8 secret derived via SHA-256)."""
    raw = os.environ.get("MEMWALL_LEDGER_KEY") if key is None else key
    if raw is None:
        return None
    if isinstance(raw, bytes):
        return raw if raw else None
    text = str(raw).strip()
    if not text:
        return None
    if len(text) == 64:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    return hashlib.sha256(text.encode("utf-8")).digest()


def key_id_for(key: Optional[bytes]) -> Optional[str]:
    return sha256_hex(key)[:8] if key else None


def _mac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def merkle_leaf(payload_bytes: bytes) -> bytes:
    """RFC 6962 domain-separated leaf hash."""
    return hashlib.sha256(LEAF_PREFIX + payload_bytes).digest()


def merkle_root(leaves: list[bytes]) -> str:
    """RFC 6962 domain-separated Merkle root hex over ordered leaf digests."""
    if not leaves:
        return GENESIS_HASH
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hashlib.sha256(NODE_PREFIX + level[i] + level[i + 1]).digest())
            else:
                nxt.append(level[i])
        level = nxt
    return level[0].hex()


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _is_envelope(obj: object) -> bool:
    return isinstance(obj, dict) and obj.get("schema") == LEDGER_ENVELOPE_SCHEMA and "body" in obj


def _chain_digest(seq: int, prev_chain: str, leaf_sha: str, ts: str, stream: str, kid: Optional[str]) -> str:
    return sha256_hex(canonical_bytes({
        "seq": seq,
        "prev_chain_sha256": prev_chain,
        "leaf_sha256": leaf_sha,
        "ts": ts,
        "stream": stream,
        "key_id": kid,
    }))


def _mac_payload(alg: str, seq: int, prev_chain: str, leaf_sha: str, chain_sha: str,
                 ts: str, stream: str, kid: Optional[str]) -> bytes:
    return canonical_bytes({
        "alg": alg,
        "chain_sha256": chain_sha,
        "key_id": kid,
        "leaf_sha256": leaf_sha,
        "prev_chain_sha256": prev_chain,
        "seq": seq,
        "stream": stream,
        "ts": ts,
    })


def _read_tail_state(path: str) -> tuple[int, str]:
    """Read last chained row's (next_seq, prev_chain_sha256) efficiently."""
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return 0, GENESIS_HASH
    with open(path, "rb") as fh:
        size = fh.seek(0, os.SEEK_END)
        # Read a bounded suffix to locate the last non-empty line.
        chunk = min(size, 65536)
        fh.seek(size - chunk)
        tail = fh.read(chunk)
    lines = [ln for ln in tail.splitlines() if ln.strip()]
    if not lines:
        return 0, GENESIS_HASH
    try:
        last = strict_loads(lines[-1])
    except ContractError:
        return 0, GENESIS_HASH
    if _is_envelope(last) and type(last.get("seq")) is int and isinstance(last.get("chain_sha256"), str):
        return last["seq"] + 1, last["chain_sha256"]
    return 0, GENESIS_HASH


def _lock_path(path: str) -> str:
    parent = os.path.dirname(path) or "."
    base = os.path.basename(path)
    return os.path.join(parent, f".{base}.lock")


def append_chained(path: str, stream: str, body: dict, *,
                   key: Optional[bytes | str] = None,
                   ts: Optional[str] = None) -> dict:
    """Append a hash-chained (and optionally HMAC-authenticated) envelope line."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    resolved_key = resolve_key(key)
    alg = "hmac-sha256" if resolved_key else "sha256-chain"
    kid = key_id_for(resolved_key)
    stamp = ts or _utc_now()
    leaf_sha = merkle_leaf(canonical_bytes(body)).hex()

    with file_lock(_lock_path(path)):
        seq, prev_chain = _read_tail_state(path)
        chain_sha = _chain_digest(seq, prev_chain, leaf_sha, stamp, stream, kid)
        mac = _mac_hex(resolved_key, _mac_payload(alg, seq, prev_chain, leaf_sha, chain_sha, stamp, stream, kid)) if resolved_key else None
        env = {
            "schema": LEDGER_ENVELOPE_SCHEMA,
            "alg": alg,
            "stream": stream,
            "seq": seq,
            "ts": stamp,
            "prev_chain_sha256": prev_chain,
            "leaf_sha256": leaf_sha,
            "chain_sha256": chain_sha,
            "key_id": kid,
            "mac": mac,
            "body": body,
        }
        line = canonical_bytes(env) + b"\n"
        with open(path, "ab") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    return env


def iter_ledger_bodies(path: str, *, strict: bool = False, stream: Optional[str] = None,
                       key: Optional[bytes | str] = None):
    """Yield decoded body dicts from a chained or legacy JSONL ledger.

    When strict=True, raises LedgerIntegrityError on any corruption or chain violation.
    """
    if not os.path.exists(path):
        return
    if strict:
        res = verify_ledger(path, stream=stream, key=key, strict=True)
        for body in res["bodies"]:
            yield body
        return
    with open(path, "rb") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            try:
                obj = strict_loads(raw)
            except ContractError:
                continue
            if _is_envelope(obj) and isinstance(obj.get("body"), dict):
                yield obj["body"]
            elif isinstance(obj, dict):
                yield obj


def verify_ledger(path: str, *, stream: Optional[str] = None,
                  key: Optional[bytes | str] = None,
                  anchor: Optional[dict] = None,
                  strict: bool = False) -> dict:
    """Verify hash chain, optional HMAC, RFC 6962 Merkle root, and optional external anchor.

    Returns a summary dict on success; raises LedgerIntegrityError on any tamper or corruption.
    """
    resolved_key = resolve_key(key)
    if not os.path.exists(path):
        if anchor is not None and anchor.get("seq", -1) >= 0:
            raise LedgerIntegrityError(f"ledger missing for anchored stream '{stream or path}'")
        return {
            "path": path,
            "stream": stream,
            "valid": True,
            "count": 0,
            "legacy_unchained": 0,
            "last_seq": -1,
            "chain_sha256": GENESIS_HASH,
            "merkle_root": GENESIS_HASH,
            "bodies": [],
        }

    leaves: list[bytes] = []
    bodies: list[dict] = []
    expected_seq = 0
    prev_chain = GENESIS_HASH
    legacy_unchained = 0
    seen_chained = False

    with open(path, "rb") as fh:
        for line_no, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            if not raw.endswith(b"\n"):
                raise LedgerIntegrityError(f"line {line_no}: missing trailing newline (truncated write)")
            try:
                obj = strict_loads(raw)
            except ContractError as exc:
                raise LedgerIntegrityError(f"line {line_no}: {exc}") from exc
            if not isinstance(obj, dict):
                raise LedgerIntegrityError(f"line {line_no}: expected JSON object")

            if not _is_envelope(obj):
                if strict or seen_chained:
                    raise LedgerIntegrityError(f"line {line_no}: unchained row in chained ledger")
                legacy_unchained += 1
                bodies.append(obj)
                continue

            seen_chained = True
            row_stream = obj.get("stream")
            if stream is not None and row_stream != stream:
                raise LedgerIntegrityError(f"line {line_no}: stream mismatch ({row_stream!r} != {stream!r})")
            seq = obj.get("seq")
            if type(seq) is not int or seq != expected_seq:
                raise LedgerIntegrityError(f"line {line_no}: seq mismatch (got {seq!r}, expected {expected_seq})")
            if obj.get("prev_chain_sha256") != prev_chain:
                raise LedgerIntegrityError(f"line {line_no}: prev_chain_sha256 mismatch")
            body = obj.get("body")
            if not isinstance(body, dict):
                raise LedgerIntegrityError(f"line {line_no}: body must be an object")
            leaf_bytes = merkle_leaf(canonical_bytes(body))
            leaf_hex = leaf_bytes.hex()
            if obj.get("leaf_sha256") != leaf_hex:
                raise LedgerIntegrityError(f"line {line_no}: leaf_sha256 mismatch")
            ts = obj.get("ts")
            if not isinstance(ts, str) or not ts:
                raise LedgerIntegrityError(f"line {line_no}: missing timestamp")
            kid = obj.get("key_id")
            chain_sha = _chain_digest(seq, prev_chain, leaf_hex, ts, row_stream, kid)
            if obj.get("chain_sha256") != chain_sha:
                raise LedgerIntegrityError(f"line {line_no}: chain_sha256 mismatch")
            alg = obj.get("alg")
            mac = obj.get("mac")
            if alg == "hmac-sha256":
                if resolved_key is None:
                    if strict:
                        raise LedgerIntegrityError(f"line {line_no}: HMAC key required to verify hmac-sha256 row")
                else:
                    if kid != key_id_for(resolved_key):
                        raise LedgerIntegrityError(f"line {line_no}: HMAC key_id mismatch")
                    expected_mac = _mac_hex(
                        resolved_key, _mac_payload(alg, seq, prev_chain, leaf_hex, chain_sha, ts, row_stream, kid)
                    )
                    if not isinstance(mac, str) or not hmac.compare_digest(mac, expected_mac):
                        raise LedgerIntegrityError(f"line {line_no}: HMAC verification failed")
            elif strict and resolved_key is not None:
                raise LedgerIntegrityError(f"line {line_no}: unsigned row when HMAC key is required")

            leaves.append(leaf_bytes)
            bodies.append(body)
            prev_chain = chain_sha
            expected_seq += 1

    root = merkle_root(leaves)
    last_seq = expected_seq - 1

    if anchor is not None:
        if not isinstance(anchor, dict):
            raise LedgerIntegrityError("invalid anchor object")
        a_seq = anchor.get("seq", -1)
        a_chain = anchor.get("chain_sha256")
        a_root = anchor.get("merkle_root")
        if last_seq < a_seq:
            raise LedgerIntegrityError(f"ledger truncated behind anchor (seq {last_seq} < anchored {a_seq})")
        if last_seq == a_seq:
            if a_chain and prev_chain != a_chain:
                raise LedgerIntegrityError("ledger chain_sha256 diverges from anchor")
            if a_root and root != a_root:
                raise LedgerIntegrityError("ledger merkle_root diverges from anchor")
        elif a_seq >= 0:
            # Verify anchored prefix root/chain still match at sequence a_seq.
            prefix_root = merkle_root(leaves[:a_seq + 1])
            if a_root and prefix_root != a_root:
                raise LedgerIntegrityError("ledger history rewritten before anchored seq")

    return {
        "path": path,
        "stream": stream,
        "valid": True,
        "count": len(leaves),
        "legacy_unchained": legacy_unchained,
        "last_seq": last_seq,
        "chain_sha256": prev_chain,
        "merkle_root": root,
        "bodies": bodies,
    }


def make_anchor(path: str, stream: str, *, key: Optional[bytes | str] = None) -> dict:
    """Create a detached anchor checkpoint for a ledger stream."""
    resolved_key = resolve_key(key)
    info = verify_ledger(path, stream=stream, key=resolved_key, strict=False)
    anchor = {
        "schema": ANCHOR_SCHEMA,
        "stream": stream,
        "seq": info["last_seq"],
        "chain_sha256": info["chain_sha256"],
        "merkle_root": info["merkle_root"],
        "ts": _utc_now(),
        "key_id": key_id_for(resolved_key),
    }
    if resolved_key:
        anchor["mac"] = _mac_hex(resolved_key, canonical_bytes(anchor))
    return anchor


def write_signed_state(path: str, payload: dict, *, key: Optional[bytes | str] = None) -> dict:
    """Atomically write a payload wrapped in memwall.signed-state.v1."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    resolved_key = resolve_key(key)
    alg = "hmac-sha256" if resolved_key else "sha256"
    kid = key_id_for(resolved_key)
    payload_sha = sha256_hex(canonical_bytes(payload))

    with file_lock(_lock_path(path)):
        revision = 1
        if os.path.exists(path):
            try:
                with open(path, "rb") as fh:
                    existing = strict_loads(fh.read())
                if isinstance(existing, dict) and type(existing.get("revision")) is int:
                    revision = existing["revision"] + 1
            except (OSError, ContractError):
                pass
        meta = {
            "schema": SIGNED_STATE_SCHEMA,
            "alg": alg,
            "key_id": kid,
            "payload_sha256": payload_sha,
            "revision": revision,
        }
        mac = _mac_hex(resolved_key, canonical_bytes(meta)) if resolved_key else None
        envelope = dict(meta, mac=mac, payload=payload)
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(canonical_bytes(envelope) + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    return envelope


def read_signed_state(path: str, *, key: Optional[bytes | str] = None,
                      allow_legacy: bool = True) -> Optional[dict]:
    """Read and verify a memwall.signed-state.v1 file.

    Returns None if file does not exist. Raises LedgerIntegrityError on tamper/corruption.
    """
    if not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        data = strict_loads(raw)
    except (OSError, ContractError) as exc:
        raise LedgerIntegrityError(f"cannot read signed state {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise LedgerIntegrityError(f"signed state {path}: expected JSON object")

    if data.get("schema") != SIGNED_STATE_SCHEMA:
        if allow_legacy and "schema" not in data and ("sessions" in data or "tools" in data or "fingerprints" in data):
            return data
        raise LedgerIntegrityError(f"signed state {path}: unexpected schema")

    payload = data.get("payload")
    if not isinstance(payload, dict):
        raise LedgerIntegrityError(f"signed state {path}: invalid payload")
    payload_sha = sha256_hex(canonical_bytes(payload))
    if data.get("payload_sha256") != payload_sha:
        raise LedgerIntegrityError(f"signed state {path}: payload_sha256 mismatch")

    resolved_key = resolve_key(key)
    alg = data.get("alg")
    kid = data.get("key_id")
    revision = data.get("revision")
    if type(revision) is not int or revision < 1:
        raise LedgerIntegrityError(f"signed state {path}: invalid revision")
    if alg == "hmac-sha256" and resolved_key is not None:
        if kid != key_id_for(resolved_key):
            raise LedgerIntegrityError(f"signed state {path}: key_id mismatch")
        meta = {
            "schema": SIGNED_STATE_SCHEMA,
            "alg": alg,
            "key_id": kid,
            "payload_sha256": payload_sha,
            "revision": revision,
        }
        expected_mac = _mac_hex(resolved_key, canonical_bytes(meta))
        mac = data.get("mac")
        if not isinstance(mac, str) or not hmac.compare_digest(mac, expected_mac):
            raise LedgerIntegrityError(f"signed state {path}: HMAC verification failed")
    return payload
