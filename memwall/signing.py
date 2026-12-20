"""OS-native asymmetric signing (ssh-keygen -Y), Git-note anchoring & compliance bundles.

Zero Python third-party dependencies:
- Uses preinstalled OpenSSH 8.0+ `ssh-keygen -Y sign|verify` (Ed25519 & FIDO2 hardware keys)
  with strict cryptographic namespace separation (`-n memwall.lock.v1`, etc.).
- Anchors Merkle checkpoints in Git notes (`refs/notes/memwall-anchors`) to defeat rollback.
- Exports offline-verifiable compliance evidence bundles (`tar.gz`) mapped to
  EU AI Act Art. 12/14, NIST AI 600-1 (MS-2.8-003, GV-6.1-008), and OWASP ASI06.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
from typing import Optional

from . import __version__, ledger

BUNDLE_SCHEMA = "memwall.compliance-bundle.v1"
DEFAULT_GIT_NOTE_REF = "refs/notes/memwall-anchors"


def has_ssh_keygen() -> bool:
    return shutil.which("ssh-keygen") is not None


def sign_file_ssh(path: str, key_path: str, *, namespace: str = "memwall.lock.v1",
                  sig_out: Optional[str] = None) -> str:
    """Sign a file with OS-native `ssh-keygen -Y sign` (supports Ed25519 & FIDO2 sk-ssh keys)."""
    if not has_ssh_keygen():
        raise RuntimeError("ssh-keygen not found on PATH (install OpenSSH 8.0+ for asymmetric signing)")
    abs_target = os.path.abspath(path)
    abs_key = os.path.abspath(key_path)
    proc = subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", abs_key, "-n", namespace, abs_target],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ssh-keygen sign failed: {proc.stderr.strip() or proc.stdout.strip()}")
    generated = abs_target + ".sig"
    if sig_out and os.path.abspath(sig_out) != generated:
        os.replace(generated, sig_out)
        return sig_out
    return generated


def verify_file_ssh(path: str, sig_path: str, allowed_signers: str, *,
                    identity: str, namespace: str = "memwall.lock.v1") -> bool:
    """Verify an OpenSSH detached signature against an allowed_signers file."""
    if not has_ssh_keygen():
        raise RuntimeError("ssh-keygen not found on PATH")
    with open(path, "rb") as fh:
        payload = fh.read()
    proc = subprocess.run(
        [
            "ssh-keygen", "-Y", "verify",
            "-f", os.path.abspath(allowed_signers),
            "-I", identity,
            "-n", namespace,
            "-s", os.path.abspath(sig_path),
        ],
        input=payload, capture_output=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ledger.LedgerIntegrityError(f"SSH signature verification failed: {err}")
    return True


def anchor_to_git_note(repo: str, anchor: dict, *, ref: str = DEFAULT_GIT_NOTE_REF,
                       target_rev: str = "HEAD") -> str:
    """Persist a signed Merkle anchor into a Git note (`refs/notes/memwall-anchors`)."""
    note_body = json.dumps(anchor, indent=2, sort_keys=True) + "\n"
    proc = subprocess.run(
        ["git", "-C", os.path.abspath(repo), "notes", f"--ref={ref}", "add", "-f", "-m", note_body, target_rev],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git notes add failed: {proc.stderr.strip()}")
    return ref


def read_git_note_anchor(repo: str, *, ref: str = DEFAULT_GIT_NOTE_REF,
                         target_rev: str = "HEAD") -> dict:
    """Read a Merkle anchor checkpoint back from Git notes."""
    proc = subprocess.run(
        ["git", "-C", os.path.abspath(repo), "notes", f"--ref={ref}", "show", target_rev],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if proc.returncode != 0:
        raise ledger.LedgerIntegrityError(f"git notes show failed ({ref}): {proc.stderr.strip()}")
    data = json.loads(proc.stdout)
    if not isinstance(data, dict) or data.get("schema") != ledger.ANCHOR_SCHEMA:
        raise ledger.LedgerIntegrityError("git note does not contain a valid memwall anchor")
    return data


def export_compliance_bundle(
    state_dir: str,
    out_path: str,
    *,
    lockfile_path: Optional[str] = None,
    key: Optional[bytes | str] = None,
) -> dict:
    """Export an offline-verifiable compliance evidence tarball (EU AI Act / NIST AI 600-1 / OWASP ASI06)."""
    abs_state = os.path.abspath(state_dir)
    resolved_key = ledger.resolve_key(key)
    streams_summary = {}
    anchors = {}
    proofs = {}
    bundle_files: dict[str, bytes] = {}

    for stream, fname in (("provenance", "provenance.jsonl"), ("events", "events.jsonl")):
        fpath = os.path.join(abs_state, fname)
        info = ledger.verify_ledger(fpath, stream=stream, key=resolved_key, strict=False)
        streams_summary[stream] = {
            "count": info["count"],
            "legacy_unchained": info["legacy_unchained"],
            "last_seq": info["last_seq"],
            "chain_sha256": info["chain_sha256"],
            "merkle_root": info["merkle_root"],
        }
        if info["count"] > 0:
            anc = ledger.make_anchor(fpath, stream, key=resolved_key)
            anchors[stream] = anc
            bundle_files[f"anchors/{stream}.anchor.json"] = ledger.canonical_bytes(anc) + b"\n"
            # Include a selective RFC 6962 inclusion proof for the head entry (no full raw log dump needed).
            head_receipt = ledger.prove_entry(fpath, info["last_seq"], stream=stream, key=resolved_key)
            proofs[stream] = head_receipt
            bundle_files[f"proofs/{stream}.head.proof.json"] = ledger.canonical_bytes(head_receipt) + b"\n"

    lock_sha = None
    if lockfile_path and os.path.isfile(lockfile_path):
        with open(lockfile_path, "rb") as fh:
            lock_raw = fh.read()
        lock_sha = ledger.sha256_hex(lock_raw)
        bundle_files["memwall.lock"] = lock_raw

    manifest = {
        "schema": BUNDLE_SCHEMA,
        "memwall_version": __version__,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "compliance_mappings": [
            "OWASP-ASI06 (Memory & Context Poisoning)",
            "OWASP-ASI07 (Insecure Inter-Agent Communication)",
            "NIST-AI-600-1 (MS-2.8-003, GV-6.1-008)",
            "EU-AI-Act (Art. 12 Record-Keeping, Art. 14 Human Oversight)",
        ],
        "streams": streams_summary,
        "lockfile_sha256": lock_sha,
        "file_digests": {name: ledger.sha256_hex(raw) for name, raw in sorted(bundle_files.items())},
        "key_id": ledger.key_id_for(resolved_key),
    }
    if resolved_key:
        manifest["mac"] = ledger._mac_hex(resolved_key, ledger.canonical_bytes(manifest))
    bundle_files["manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8") + b"\n"

    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with tarfile.open(out_path, "w:gz") as tf:
        for name, raw in sorted(bundle_files.items()):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(raw)
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(raw))
    return manifest


def verify_compliance_bundle(bundle_path: str, *, key: Optional[bytes | str] = None) -> dict:
    """Verify a memwall compliance bundle tarball offline."""
    resolved_key, keyring = ledger.resolve_verify_keys(key)
    members: dict[str, bytes] = {}
    with tarfile.open(bundle_path, "r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile() or m.name.startswith("/") or ".." in m.name.split("/"):
                raise ledger.LedgerIntegrityError(f"unsafe bundle entry: {m.name}")
            fh = tf.extractfile(m)
            members[m.name] = fh.read() if fh else b""

    if "manifest.json" not in members:
        raise ledger.LedgerIntegrityError("bundle missing manifest.json")
    manifest = json.loads(members["manifest.json"].decode("utf-8"))
    if not isinstance(manifest, dict) or manifest.get("schema") != BUNDLE_SCHEMA:
        raise ledger.LedgerIntegrityError("invalid compliance bundle schema")

    mac = manifest.get("mac")
    if mac is not None or resolved_key is not None:
        if keyring:
            vkey = keyring.get(manifest.get("key_id"))
            if vkey is None or not isinstance(mac, str):
                raise ledger.LedgerIntegrityError("bundle manifest HMAC key_id mismatch or missing mac")
            unsigned = {k: v for k, v in manifest.items() if k != "mac"}
            if not ledger.hmac.compare_digest(mac, ledger._mac_hex(vkey, ledger.canonical_bytes(unsigned))):
                raise ledger.LedgerIntegrityError("bundle manifest HMAC verification failed")

    for name, expected_sha in (manifest.get("file_digests") or {}).items():
        if name not in members:
            raise ledger.LedgerIntegrityError(f"bundle missing declared file: {name}")
        if ledger.sha256_hex(members[name]) != expected_sha:
            raise ledger.LedgerIntegrityError(f"bundle file digest mismatch: {name}")

    # Verify every embedded RFC 6962 proof against its bundled anchor.
    for stream in ("provenance", "events"):
        p_name = f"proofs/{stream}.head.proof.json"
        a_name = f"anchors/{stream}.anchor.json"
        if p_name in members:
            receipt = json.loads(members[p_name].decode("utf-8"))
            anchor = json.loads(members[a_name].decode("utf-8")) if a_name in members else None
            ledger.verify_proof_receipt(receipt, anchor=anchor, key=key)

    return manifest
