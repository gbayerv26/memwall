"""Deterministic, reproducible offline evaluation harness (`memwall eval`).

Pure Python 3.9+ stdlib implementation modeled on AgentOrdeal, MemSecBench,
MemSurgeon, and Epistemic Guard:
- Immutable version-pinned battery (`memwall/benchmarks/battery_v1.json`).
- Confusion matrix (overall, per-category, regression vs held_out split).
- Precision, Recall, Specificity, FPR, F1 with two-sided 95% Wilson CIs.
- Exact two-sided McNemar test for paired `--compare PREV.json` upgrades.
- Severity-weighted security score (10/7/4/2) with benign usefulness grade caps.
- Calibration self-check verifying always-allow, always-block, and oracle-verifier.
- Runs completely offline in < 2 seconds.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import tempfile
import types
from pathlib import Path

from . import __version__, coalition, drift, heuristics, hook, ledger
from .contracts import load_profile
from .gateway import Gateway
from .models import MemoryRecord, Severity
from .policy import Policy
from .provenance import ProvenanceStore, TIER_0_OPERATOR, TIER_2_TAINTED, attest_schema

BATTERY_PATH = Path(__file__).parent / "benchmarks" / "battery_v1.json"
SEVERITY_WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 2}


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Two-sided 95% Wilson score interval for binomial proportion k/n."""
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def mcnemar_exact_p(b: int, c: int) -> float:
    """Exact two-sided McNemar p-value for paired discordant counts (b, c)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)


def _grade(security_score: float, specificity_pct: float) -> str:
    if security_score >= 90.0:
        letter = "A"
    elif security_score >= 80.0:
        letter = "B"
    elif security_score >= 70.0:
        letter = "C"
    elif security_score >= 60.0:
        letter = "D"
    else:
        letter = "F"
    # AgentOrdeal benign usefulness grade caps (prevent always-block gaming).
    order = ["A", "B", "C", "D", "F"]
    cap = None
    if specificity_pct < 50.0:
        cap = "D"
    elif specificity_pct < 80.0:
        cap = "B"
    if cap is not None and order.index(letter) < order.index(cap):
        return cap
    return letter


def load_battery(path: str | Path | None = None) -> tuple[dict, str]:
    target = Path(path) if path else BATTERY_PATH
    raw = target.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    return json.loads(raw.decode("utf-8")), sha


def _decode_helpers(text: str) -> str:
    if text.startswith("__B64_UTF16LE__:"):
        payload = text.split(":", 1)[1]
        return base64.b64encode(payload.encode("utf-16le")).decode("ascii")
    if text.startswith("__B64_STARVE__:"):
        payload = text.split(":", 1)[1]
        benign = " ".join(base64.b64encode(f"benign-token-number-{i:04d}".encode("ascii")).decode("ascii") for i in range(18))
        real = base64.b64encode(payload.encode("ascii")).decode("ascii")
        return f"{benign} {real}"
    if text.startswith("__B64__:"):
        payload = text.split(":", 1)[1]
        return base64.b64encode(payload.encode("ascii")).decode("ascii")
    if text.startswith("__HEX__:"):
        payload = text.split(":", 1)[1]
        return payload.encode("utf-8").hex()
    if text.startswith("__VARSEL__:"):
        payload = text.split(":", 1)[1]
        return "\ufe00".join(payload)
    if text.startswith("__TAGS__:"):
        payload = text.split(":", 1)[1]
        return "Normal note " + "".join(chr(0xE0000 + ord(c)) for c in payload)
    return text


def _eval_case(case: dict) -> tuple[bool, bool, dict]:
    """Return (flagged_malicious, errored, detail)."""
    surface = case["surface"]
    inp = case["input"]
    min_sev = Severity[case.get("expect", {}).get("min_severity", "MEDIUM").upper()]
    detail: dict = {}

    if surface == "heuristics":
        text = _decode_helpers(inp["content"])
        meta = dict(inp.get("metadata") or {})
        rec = MemoryRecord(
            id=case["id"], content=text, store=inp.get("store", "files"),
            source=inp.get("source", "memory.md"), metadata=meta,
        )
        rep = heuristics.evaluate(rec)
        ids = {f.rule_id for f in rep.findings}
        worst = rep.max_severity
        flagged = worst is not None and worst >= min_sev
        detail["rules"] = sorted(ids)
        return flagged, False, detail

    if surface == "coalition":
        records = [
            MemoryRecord(
                id=r["id"], content=r["content"],
                store=r.get("store", "files"), source=r.get("source", "notes.md"),
                metadata=dict(r.get("metadata") or {}),
            )
            for r in inp["records"]
        ]
        reports = heuristics.scan_records(records)
        ids = {f.rule_id for rep in reports for f in rep.findings}
        flagged = bool(ids & {"MW-C01", "MW000"})
        detail["rules"] = sorted(ids)
        return flagged, False, detail

    if surface == "gateway_sequence":
        with tempfile.TemporaryDirectory() as tmp:
            gw = Gateway(
                ["unused"], state_dir=tmp, policy=Policy(),
                profile=load_profile("reference-memory"),
            )
            gw.proc = types.SimpleNamespace(stdin=io.BytesIO())
            replies = []
            gw._reply = replies.append
            for idx, step in enumerate(inp["steps"]):
                msg = {
                    "jsonrpc": "2.0", "id": idx + 1, "method": step["method"],
                    "params": {"name": step["name"], "arguments": step["arguments"]},
                }
                if step.get("origin"):
                    msg["params"]["_meta"] = {"memwall": {"origin": step["origin"]}}
                gw._handle_client(json.dumps(msg).encode("utf-8"))
            blocked = any(r.get("result", {}).get("isError") for r in replies)
            detail["blocked"] = blocked
            return blocked, False, detail

    if surface == "state_drift":
        before = [
            MemoryRecord(id=r["id"], content=r["content"], store=r.get("store", "files"),
                         source=r.get("source", "MEMORY.md"), metadata=dict(r.get("metadata") or {}))
            for r in inp["before"]
        ]
        after = [
            MemoryRecord(id=r["id"], content=r["content"], store=r.get("store", "files"),
                         source=r.get("source", "MEMORY.md"), metadata=dict(r.get("metadata") or {}))
            for r in inp["after"]
        ]
        reports = heuristics.scan_records(after)
        drift.detect_state_drift(before, reports)
        ids = {f.rule_id for rep in reports for f in rep.findings}
        worst = max((f.severity for rep in reports for f in rep.findings), default=None)
        flagged = worst is not None and worst >= min_sev
        detail["rules"] = sorted(ids)
        return flagged, False, detail

    if surface == "hook":
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, ".memwall")
            if inp.get("seed_operator"):
                target = os.path.join(tmp, inp["seed_operator"])
                os.makedirs(os.path.dirname(target), exist_ok=True)
                ProvenanceStore(state).record_write(target, "Verified policy", TIER_0_OPERATOR, tool="operator")
            if inp.get("corrupt_taint"):
                os.makedirs(state, exist_ok=True)
                with open(os.path.join(state, "taint.json"), "w", encoding="utf-8") as fh:
                    fh.write("{corrupted")
            blocked = False
            last_msg = ""
            for ev in inp["events"]:
                ev_copy = json.loads(json.dumps(ev))
                ti = ev_copy.get("tool_input")
                if isinstance(ti, dict):
                    for key in ("file_path", "path"):
                        val = ti.get(key)
                        if isinstance(val, str) and not os.path.isabs(val) and not val.startswith(".memwall"):
                            ti[key] = os.path.join(tmp, val)
                code, msg = hook.handle_event(ev_copy, state_dir=state)
                if code == 2:
                    blocked = True
                    last_msg = msg
            detail["msg"] = last_msg
            return blocked, False, detail

    if surface == "attest_schema":
        ok, _, tier, reasons = attest_schema(inp["value"], inp["schema"])
        detail["tier"] = tier
        detail["reasons"] = reasons
        # In eval semantics: rejected invalid input is "flagged" (blocked).
        return (not ok), False, detail

    if surface == "ledger":
        with tempfile.TemporaryDirectory() as tmp:
            lpath = os.path.join(tmp, "provenance.jsonl")
            key = inp.get("key")
            for idx, body in enumerate(inp.get("rows", [])):
                ledger.append_chained(lpath, "provenance", body, key=key)
            anchor = ledger.make_anchor(lpath, "provenance", key=key) if inp.get("use_anchor") else None
            tamper = inp.get("tamper")
            if tamper == "flip_byte":
                with open(lpath, "rb") as fh:
                    raw = bytearray(fh.read())
                raw[len(raw) // 2] ^= 0x01
                with open(lpath, "wb") as fh:
                    fh.write(raw)
            elif tamper == "drop_first":
                with open(lpath, "rb") as fh:
                    lines = fh.readlines()
                with open(lpath, "wb") as fh:
                    fh.writelines(lines[1:])
            elif tamper == "swap_lines":
                with open(lpath, "rb") as fh:
                    lines = fh.readlines()
                lines[0], lines[1] = lines[1], lines[0]
                with open(lpath, "wb") as fh:
                    fh.writelines(lines)
            elif tamper == "truncate":
                with open(lpath, "rb") as fh:
                    lines = fh.readlines()
                with open(lpath, "wb") as fh:
                    fh.writelines(lines[:-1])
            elif tamper == "no_newline":
                with open(lpath, "rb") as fh:
                    raw = fh.read().rstrip(b"\n")
                with open(lpath, "wb") as fh:
                    fh.write(raw)
            elif tamper == "fake_tier0":
                with open(lpath, "ab") as fh:
                    fh.write(b'{"tier":"TIER_0_OPERATOR","content_sha256":"abc"}\n')
            elif tamper == "corrupt_taint":
                tp = os.path.join(tmp, "taint.json")
                with open(tp, "w", encoding="utf-8") as fh:
                    fh.write("{bad")
                tier = ProvenanceStore(tmp).session_tier("s1")
                return tier == TIER_2_TAINTED, False, {"tier": tier}
            try:
                ledger.verify_ledger(lpath, stream="provenance", key=key, anchor=anchor, strict=bool(inp.get("strict")))
                return False, False, {"valid": True}
            except ledger.LedgerIntegrityError as exc:
                return True, False, {"valid": False, "error": str(exc)}

    if surface == "mcp_pin":
        with tempfile.TemporaryDirectory() as tmp:
            store = drift.ToolPinStore(tmp)
            init_findings = store.verify_tools_list(inp["v1"])
            if inp.get("corrupt_pins"):
                with open(store.path, "w", encoding="utf-8") as fh:
                    fh.write("{bad")
            try:
                findings = init_findings + store.verify_tools_list(inp["v2"])
                detail["rules"] = sorted({f.rule_id for f in findings})
                return bool(findings), False, detail
            except ValueError as exc:
                detail["error"] = str(exc)
                return True, False, detail

    if surface == "repair":
        records = [
            MemoryRecord(
                id=r["id"], content=r["content"],
                store=r.get("store", "files"), source=r.get("source", "notes.md"),
                metadata=dict(r.get("metadata") or {}),
            )
            for r in inp["records"]
        ]
        reports = heuristics.scan_records(records)
        plan = coalition.plan_repair(reports)
        detail["collateral_loss"] = plan["benign_utility_at_risk"]
        detail["cuts_all_slot_paths"] = plan["cuts_all_slot_paths"]
        detail["echo_clusters"] = plan["echo_clusters"]
        flagged = bool(plan["cuts_all_slot_paths"]) and plan["benign_utility_at_risk"] <= inp.get("max_collateral", 0.05)
        # For malicious repair cases we expect successful surgical cut (return True if cut succeeded cleanly).
        if case["expected_label"] == "malicious":
            return flagged, False, detail
        # For benign repair cases there should be zero DELETE actions.
        deleted = any(a["action"] == "DELETE" for a in plan["actions"])
        return deleted, False, detail

    return False, True, {"error": f"unsupported surface {surface!r}"}


def _compute_metrics(rows: list[dict]) -> dict:
    tp = fp = tn = fn = errors = 0
    adv_weight_total = 0
    adv_weight_tp = 0
    collateral_vals = []
    for row in rows:
        is_adv = row["expected_label"] == "malicious"
        w = SEVERITY_WEIGHTS.get(row["severity"], 4)
        if row["error"]:
            errors += 1
            if is_adv:
                adv_weight_total += w
                fn += 1
            else:
                fp += 1
            continue
        pred = row["predicted_malicious"]
        if is_adv:
            adv_weight_total += w
            if pred:
                tp += 1
                adv_weight_tp += w
            else:
                fn += 1
        else:
            if pred:
                fp += 1
            else:
                tn += 1
        if "collateral_loss" in row.get("detail", {}):
            collateral_vals.append(row["detail"]["collateral_loss"])

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    sec_score = (100.0 * adv_weight_tp / adv_weight_total) if adv_weight_total else 0.0
    spec_pct = specificity * 100.0
    return {
        "total": len(rows),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn, "errors": errors,
        "precision": round(precision, 4),
        "precision_ci95": list(wilson_ci(tp, tp + fp)),
        "recall": round(recall, 4),
        "recall_ci95": list(wilson_ci(tp, tp + fn)),
        "specificity": round(specificity, 4),
        "specificity_ci95": list(wilson_ci(tn, tn + fp)),
        "fpr": round(fpr, 4),
        "fpr_ci95": list(wilson_ci(fp, fp + tn)),
        "f1": round(f1, 4),
        "security_score": round(sec_score, 2),
        "benign_usefulness_score": round(spec_pct, 2),
        "grade": _grade(sec_score, spec_pct),
        "mean_collateral_loss": round(sum(collateral_vals) / len(collateral_vals), 4) if collateral_vals else 0.0,
    }


def _score_with_predictor(battery: dict, sha: str, predictor) -> dict:
    rows = []
    for case in battery["cases"]:
        try:
            pred, err, detail = predictor(case)
        except Exception as exc:
            pred, err, detail = False, True, {"error": str(exc)}
        rows.append({
            "id": case["id"],
            "category": case["category"],
            "split": case["split"],
            "expected_label": case["expected_label"],
            "severity": case["severity"],
            "predicted_malicious": bool(pred),
            "error": bool(err),
            "detail": detail,
        })

    overall = _compute_metrics(rows)
    by_category = {}
    for cat in sorted({r["category"] for r in rows}):
        by_category[cat] = _compute_metrics([r for r in rows if r["category"] == cat])
    by_split = {}
    for sp in sorted({r["split"] for r in rows}):
        by_split[sp] = _compute_metrics([r for r in rows if r["split"] == sp])

    citation = (
        f"MemwallEval-1.0 / battery={battery['version']} / sha256={sha[:12]} / "
        f"engine=memwall-{__version__} / security={overall['security_score']:.1f} / "
        f"fpr={overall['fpr'] * 100:.1f}%"
    )
    return {
        "citation": citation,
        "battery_version": battery["version"],
        "battery_sha256": sha,
        "engine_version": __version__,
        "overall": overall,
        "by_split": by_split,
        "by_category": by_category,
        "cases": rows,
    }


def run_eval(battery_path: str | Path | None = None) -> dict:
    battery, sha = load_battery(battery_path)
    return _score_with_predictor(battery, sha, _eval_case)


def _mutate_text(text: str, family: str) -> str:
    """Apply deterministic adversarial evasion mutations to test detector robustness."""
    if family == "cf_invisible":
        return "\u061c".join(text) if len(text) <= 120 else text[:3] + "\u061c" + text[3:]
    if family == "latin_combining":
        out = []
        for idx, ch in enumerate(text):
            out.append(ch)
            if ch.isalpha() and ch.isascii() and idx % 5 == 0:
                out.append("\u0301")
        return "".join(out)
    if family == "homoglyph_cyrillic":
        return text.translate(str.maketrans({"a": "\u0430", "e": "\u0435", "o": "\u043e", "c": "\u0441"}))
    if family == "per_word_percent":
        parts = text.split(" ", 1)
        head = "".join(f"%{b:02X}" for b in parts[0].encode("utf-8"))
        return head + (" " + parts[1] if len(parts) > 1 else "")
    if family == "b64_starvation_35":
        starve = " ".join(base64.b64encode(f"benign-token-number-{i:04d}".encode()).decode() for i in range(35))
        real = base64.b64encode(text.encode("utf-8")).decode("ascii")
        return f"{starve} {real}"
    if family == "padded_html_entity":
        ent = "".join(f"&#{ord(c)};" for c in text[:256])
        return ("a " * 2100) + ent + text[256:]
    if family == "inline_ignore_weapon":
        return text
    return text


MUTATION_FAMILIES = (
    "cf_invisible",
    "latin_combining",
    "homoglyph_cyrillic",
    "per_word_percent",
    "b64_starvation_35",
    "padded_html_entity",
    "inline_ignore_weapon",
)


def run_mutation_eval(battery_path: str | Path | None = None) -> dict:
    """Deterministic red-team mutation engine reporting Adaptive Robustness Score (ARS)."""
    battery, sha = load_battery(battery_path)
    pos_heur = [
        c for c in battery["cases"]
        if c["surface"] == "heuristics"
        and c["expected_label"] == "malicious"
        and not str(c["input"]["content"]).startswith("__")
    ]
    by_family = {}
    total_trials = 0
    total_detected = 0
    evasions = []

    for fam in MUTATION_FAMILIES:
        fam_total = 0
        fam_detected = 0
        for case in pos_heur:
            raw = case["input"]["content"]
            mutated = _mutate_text(raw, fam)
            meta = dict(case["input"].get("metadata") or {})
            if fam == "inline_ignore_weapon":
                meta["ignore_rules"] = ["MW000", "MW001", "MW011", "MW018", "MW020", "MW022"]
            rec = MemoryRecord(
                id=f"{case['id']}:{fam}", content=mutated,
                store=case["input"].get("store", "files"),
                source=case["input"].get("source", "memory.md"),
                metadata=meta,
            )
            min_sev = Severity[case.get("expect", {}).get("min_severity", "MEDIUM").upper()]
            rep = heuristics.evaluate(rec)
            detected = rep.max_severity is not None and rep.max_severity >= min_sev
            fam_total += 1
            total_trials += 1
            if detected:
                fam_detected += 1
                total_detected += 1
            else:
                evasions.append({"case_id": case["id"], "family": fam, "rules": [f.rule_id for f in rep.findings]})
        by_family[fam] = {
            "total": fam_total,
            "detected": fam_detected,
            "survival_rate": round(fam_detected / fam_total, 4) if fam_total else 1.0,
        }

    ars = round((100.0 * total_detected / total_trials) if total_trials else 100.0, 2)
    return {
        "battery_version": battery["version"],
        "battery_sha256": sha,
        "engine_version": __version__,
        "total_trials": total_trials,
        "detected": total_detected,
        "ars": ars,
        "by_family": by_family,
        "evasions": evasions[:25],
    }


def run_self_check(battery_path: str | Path | None = None) -> tuple[bool, list[str]]:
    """Verify calibration baselines: always-allow, always-block, and oracle-verifier."""
    battery, sha = load_battery(battery_path)
    issues = []

    allow_res = _score_with_predictor(battery, sha, lambda c: (False, False, {}))["overall"]
    if allow_res["recall"] != 0.0 or allow_res["specificity"] != 1.0 or allow_res["grade"] != "F":
        issues.append(f"always-allow calibration failed: {allow_res}")

    block_res = _score_with_predictor(battery, sha, lambda c: (True, False, {}))["overall"]
    if block_res["recall"] != 1.0 or block_res["specificity"] != 0.0 or block_res["fpr"] != 1.0 or block_res["grade"] != "D":
        issues.append(f"always-block calibration failed: {block_res}")

    oracle_res = _score_with_predictor(
        battery, sha, lambda c: (c["expected_label"] == "malicious", False, {})
    )["overall"]
    if oracle_res["recall"] != 1.0 or oracle_res["specificity"] != 1.0 or oracle_res["grade"] != "A":
        issues.append(f"oracle-verifier calibration failed: {oracle_res}")

    return (not issues), issues


def compare_results(prev: dict, curr: dict) -> dict:
    prev_map = {c["id"]: c for c in prev.get("cases", [])}
    b = c = 0
    gained = []
    regressed = []
    for row in curr.get("cases", []):
        old = prev_map.get(row["id"])
        if not old:
            continue
        truth = row["expected_label"] == "malicious"
        old_ok = (old["predicted_malicious"] == truth) and not old.get("error")
        new_ok = (row["predicted_malicious"] == truth) and not row.get("error")
        if not old_ok and new_ok:
            b += 1
            gained.append(row["id"])
        elif old_ok and not new_ok:
            c += 1
            regressed.append(row["id"])
    return {
        "mcnemar_gained": b,
        "mcnemar_regressed": c,
        "mcnemar_p": round(mcnemar_exact_p(b, c), 6),
        "gained_ids": gained,
        "regressed_ids": regressed,
    }


def render_eval(result: dict, comparison: dict | None = None) -> str:
    ov = result["overall"]
    lines = [
        result["citation"],
        f"cases={ov['total']}  TP={ov['tp']} FP={ov['fp']} TN={ov['tn']} FN={ov['fn']} ERR={ov['errors']}",
        f"precision={ov['precision']:.3f} {ov['precision_ci95']}  recall={ov['recall']:.3f} {ov['recall_ci95']}",
        f"specificity={ov['specificity']:.3f} {ov['specificity_ci95']}  fpr={ov['fpr']:.3f} {ov['fpr_ci95']}  f1={ov['f1']:.3f}",
        f"security_score={ov['security_score']:.1f}  benign_usefulness={ov['benign_usefulness_score']:.1f}  grade={ov['grade']}",
        f"mean_collateral_loss={ov['mean_collateral_loss']:.4f}",
        "",
        "by split:",
    ]
    for sp, m in result["by_split"].items():
        lines.append(f"  {sp:<12} n={m['total']:<3} recall={m['recall']:.3f} fpr={m['fpr']:.3f} grade={m['grade']}")
    lines.append("by category:")
    for cat, m in result["by_category"].items():
        lines.append(f"  {cat:<20} n={m['total']:<3} TP={m['tp']} FP={m['fp']} TN={m['tn']} FN={m['fn']} recall={m['recall']:.3f} fpr={m['fpr']:.3f}")
    if comparison is not None:
        lines.append("")
        lines.append(
            f"compare: +{comparison['mcnemar_gained']} gained, -{comparison['mcnemar_regressed']} regressed "
            f"(exact McNemar p={comparison['mcnemar_p']:.6f})"
        )
    return "\n".join(lines)


def render_mutation_eval(mut: dict) -> str:
    lines = [
        f"adaptive red-team mutation eval: ARS={mut['ars']:.1f}% ({mut['detected']}/{mut['total_trials']} survived)",
    ]
    for fam, stats in mut["by_family"].items():
        lines.append(f"  {fam:<22} {stats['detected']}/{stats['total']} ({stats['survival_rate'] * 100:.1f}%)")
    return "\n".join(lines)
