"""Operational health and tamper posture check: `memwall doctor`."""
from __future__ import annotations

import json
import os
import shutil

from . import ledger
from .state import StateError, StateStore

_HARNESS_CONFIGS = (
    ("claude", ".claude", os.path.join(".claude", "settings.json")),
    ("cursor", ".cursor", os.path.join(".cursor", "hooks.json")),
    ("gemini", ".gemini", os.path.join(".gemini", "settings.json")),
    ("codex", ".codex", os.path.join(".codex", "hooks.json")),
    ("windsurf", ".windsurf", os.path.join(".windsurf", "hooks.json")),
    ("copilot", os.path.join(".github", "hooks"), os.path.join(".github", "hooks", "memwall.json")),
)


def _has_memwall_hook_file(path: str) -> bool:
    if not os.path.isfile(path):
        return False
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return "memwall hook" in fh.read()
    except OSError:
        return False


def run_doctor(root: str = ".", *, state_dir: str = ".memwall") -> tuple[int, dict]:
    """Inspect ledger integrity, quarantine health, gitignore hygiene, and wired agent hooks.

    Returns (exit_code, report_dict): 0=ok, 1=warnings, 2=tamper/error.
    """
    abs_root = os.path.abspath(root)
    abs_state = state_dir if os.path.isabs(state_dir) else os.path.join(abs_root, state_dir)
    checks: list[dict] = []
    errors = 0
    warnings = 0

    def _add(name: str, status: str, detail: str) -> None:
        nonlocal errors, warnings
        checks.append({"check": name, "status": status, "detail": detail})
        if status == "fail":
            errors += 1
        elif status == "warn":
            warnings += 1

    # 1. Verify hash-chained ledgers & signed state files.
    for stream, fname in (("provenance", "provenance.jsonl"), ("events", "events.jsonl")):
        fpath = os.path.join(abs_state, fname)
        if not os.path.exists(fpath):
            _add(f"ledger:{stream}", "ok", "not created yet")
            continue
        try:
            info = ledger.verify_ledger(fpath, stream=stream, strict=False)
            _add(
                f"ledger:{stream}", "ok",
                f"valid (chained={info['count']}, legacy={info['legacy_unchained']}, root={info['merkle_root'][:12]})",
            )
        except ledger.LedgerIntegrityError as exc:
            _add(f"ledger:{stream}", "fail", str(exc))

    for sf in ("taint.json", "tool-pins.json"):
        sf_path = os.path.join(abs_state, sf)
        if not os.path.exists(sf_path):
            _add(f"state:{sf}", "ok", "not created yet")
            continue
        try:
            data = ledger.read_signed_state(sf_path, allow_legacy=True)
            if isinstance(data, dict) and data.get("corrupt_recovered") is True:
                _add(f"state:{sf}", "fail", "corrupt_recovered flag present; operator recovery required")
            else:
                _add(f"state:{sf}", "ok", "signed state valid")
        except ledger.LedgerIntegrityError as exc:
            _add(f"state:{sf}", "fail", str(exc))

    # 2. Quarantine health (stuck releasing/uncertain entries).
    qpath = os.path.join(abs_state, "quarantine.jsonl")
    if os.path.exists(qpath):
        try:
            entries = StateStore(abs_state).quarantine_entries()
            stuck = [e["qid"] for e in entries if e.get("status") in ("releasing", "uncertain")]
            if stuck:
                _add("quarantine", "warn", f"{len(stuck)} interrupted/uncertain entry(s) need reconcile: {', '.join(stuck[:5])}")
            else:
                pending = sum(1 for e in entries if e.get("status") == "pending")
                _add("quarantine", "ok", f"{len(entries)} entries ({pending} pending)")
        except StateError as exc:
            _add("quarantine", "fail", str(exc))
    else:
        _add("quarantine", "ok", "empty")

    # 3. HMAC key posture & .gitignore hygiene.
    if ledger.resolve_key() is not None:
        _add("hmac_key", "ok", "MEMWALL_LEDGER_KEY configured")
    else:
        _add("hmac_key", "warn", "MEMWALL_LEDGER_KEY not set (using SHA-256 chain without HMAC)")

    if os.path.isdir(os.path.join(abs_root, ".git")):
        gi_path = os.path.join(abs_root, ".gitignore")
        ignored = False
        if os.path.isfile(gi_path):
            try:
                with open(gi_path, encoding="utf-8-sig") as fh:
                    ignored = any(".memwall" in ln for ln in fh)
            except OSError:
                pass
        if ignored:
            _add("gitignore", "ok", ".memwall is listed in .gitignore")
        else:
            _add("gitignore", "warn", ".memwall/ is not in .gitignore (risk of committing local sidecar state)")

    # 4. Detected agent harnesses vs wired hooks.
    for name, dir_rel, cfg_rel in _HARNESS_CONFIGS:
        dir_abs = os.path.join(abs_root, dir_rel)
        cfg_abs = os.path.join(abs_root, cfg_rel)
        if os.path.isdir(dir_abs):
            if _has_memwall_hook_file(cfg_abs):
                _add(f"harness:{name}", "ok", f"memwall hook wired in {cfg_rel}")
            else:
                _add(f"harness:{name}", "warn", f"{dir_rel} present without memwall hook (run: memwall init {name})")

    # 5. CLI binary availability.
    if shutil.which("memwall"):
        _add("path", "ok", "memwall binary found on PATH")
    else:
        _add("path", "warn", "memwall not on PATH (hooks may need python -m memwall)")

    code = 2 if errors else (1 if warnings else 0)
    return code, {"status": "fail" if errors else ("warn" if warnings else "ok"),
                  "errors": errors, "warnings": warnings, "checks": checks}


def render_doctor(report: dict) -> str:
    lines = [f"memwall doctor: {report['status'].upper()} (errors={report['errors']}, warnings={report['warnings']})"]
    for item in report["checks"]:
        tag = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}[item["status"]]
        lines.append(f"  [{tag}] {item['check']:<20} {item['detail']}")
    return "\n".join(lines)
