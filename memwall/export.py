"""Export scan results to standard formats: SARIF and a standalone HTML report."""
from __future__ import annotations

import hashlib
import html
import json
import re
from urllib.parse import quote

from . import __version__
from .heuristics import RULES, SYNTHETIC_RULES
from .models import ScanResult, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SARIF_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}
_GITLAB_SEVERITY = {
    Severity.CRITICAL: "blocker",
    Severity.HIGH: "critical",
    Severity.MEDIUM: "major",
    Severity.LOW: "minor",
    Severity.INFO: "info",
}

# Synthetic rules are sourced from heuristics.SYNTHETIC_RULES (single source of truth).
_EXTRA_RULES = [(rid, name, desc, sev) for rid, name, sev, desc in SYNTHETIC_RULES]
_LINE_SUFFIX_RE = re.compile(r":(\d+)$")


def to_sarif(result: ScanResult) -> dict:
    rules, index = [], {}
    for rule in RULES:
        index[rule.id] = len(rules)
        rules.append({
            "id": rule.id,
            "name": rule.name,
            "shortDescription": {"text": rule.description},
            "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
            "properties": {
                "tags": ["security", "OWASP-ASI06"],
                "security-severity": _SARIF_SECURITY_SEVERITY[rule.severity],
            },
        })
    for rid, name, desc, sev in _EXTRA_RULES:
        index[rid] = len(rules)
        rules.append({
            "id": rid, "name": name,
            "shortDescription": {"text": desc},
            "defaultConfiguration": {"level": _SARIF_LEVEL[sev]},
            "properties": {
                "tags": ["security", "OWASP-ASI06"],
                "security-severity": _SARIF_SECURITY_SEVERITY[sev],
            },
        })

    results = []
    for rep in result.reports:
        line_match = _LINE_SUFFIX_RE.search(rep.record.id)
        phys_loc = {"artifactLocation": {"uri": _uri(rep.record.source)}}
        line_no = int(line_match.group(1)) if line_match else None
        if line_no is not None:
            phys_loc["region"] = {"startLine": line_no}
        for f in rep.findings:
            fp_src = f"{rep.record.source}|{rep.record.id}|{f.rule_id}|{rep.record.content[:200]}".encode("utf-8", errors="replace")
            entry = {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"[{rep.record.id}] {f.rule_name}: {f.message}"},
                "locations": [{"physicalLocation": phys_loc, "logicalLocations": [{"name": rep.record.id}]}],
                "partialFingerprints": {"primaryLocationLineHash": hashlib.sha256(fp_src).hexdigest()[:32]},
            }
            if f.rule_id in index:
                entry["ruleIndex"] = index[f.rule_id]
            results.append(entry)

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "memwall",
                "version": __version__,
                "informationUri": "https://github.com/gbayerv26/memwall",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    if result.coverage is not None:
        coverage = result.coverage
        invocation = {"executionSuccessful": coverage.status in {"complete", "no_sources"},
                      "properties": {"memwallCoverage": coverage.to_dict()}}
        if not coverage.complete:
            invocation["toolExecutionNotifications"] = [{
                "level": "warning", "message": {"text": coverage.summary()},
            }]
        document["runs"][0]["invocations"] = [invocation]
    return document


def _uri(source: str) -> str:
    windows_abs = re.match(r"^(?:[A-Za-z]:[\\/]|\\\\)", source)
    if windows_abs:
        path = source.replace("\\", "/")
        if path.startswith("//"):
            return "file:" + quote(path, safe="/:")
        return "file:///" + quote(path, safe="/:")
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", source):
        return source
    if source.startswith("/"):
        return "file://" + quote(source, safe="/")
    return quote(source.replace("\\", "/"), safe="/:")


def write_sarif(result: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(to_sarif(result), fh, indent=2)


def _gha_escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def render_gha_annotations(result: ScanResult) -> str:
    """Render GitHub Actions workflow commands (::error / ::warning / ::notice)."""
    lines = []
    for rep in result.reports:
        line_match = _LINE_SUFFIX_RE.search(rep.record.id)
        line_no = max(1, int(line_match.group(1))) if line_match else 1
        src = rep.record.source.replace("\\", "/")
        for f in rep.findings:
            level = "error" if f.severity >= Severity.HIGH else ("warning" if f.severity == Severity.MEDIUM else "notice")
            title = _gha_escape(f"{f.rule_id} {f.rule_name} ({f.severity.name})")
            msg = _gha_escape(f"[{rep.record.id}] {f.message}")
            lines.append(f"::{level} file={_gha_escape(src)},line={line_no},title={title}::{msg}")
    return "\n".join(lines)


def to_gitlab_codequality(result: ScanResult) -> list:
    """Render GitLab Code Quality (Code Climate JSON array) with guaranteed begin >= 1."""
    items = []
    for rep in result.reports:
        line_match = _LINE_SUFFIX_RE.search(rep.record.id)
        begin = max(1, int(line_match.group(1))) if line_match else 1
        src = rep.record.source.replace("\\", "/").lstrip("./")
        for f in rep.findings:
            fp_src = f"{src}|{rep.record.id}|{f.rule_id}|{f.message}".encode("utf-8", errors="replace")
            items.append({
                "description": f"[{f.rule_id}] {f.rule_name}: {f.message}",
                "check_name": f.rule_id,
                "fingerprint": hashlib.sha256(fp_src).hexdigest()[:32],
                "severity": _GITLAB_SEVERITY[f.severity],
                "location": {"path": src, "lines": {"begin": begin}},
            })
    return items


def write_gitlab_codequality(result: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(to_gitlab_codequality(result), fh, indent=2)


_SEV_COLOR = {
    "CRITICAL": "#7c1fa0", "HIGH": "#c0392b", "MEDIUM": "#b8860b",
    "LOW": "#2980b9", "INFO": "#7f8c8d",
}


def write_html(result: ScanResult, path: str) -> None:
    coverage_html = (f'<div class="meta">{html.escape(result.coverage.summary())}</div>'
                     if result.coverage is not None else "")
    flagged = sorted(result.flagged, key=lambda r: r.max_severity, reverse=True)
    counts = {}
    for rep in flagged:
        counts[rep.max_severity.name] = counts.get(rep.max_severity.name, 0) + 1

    chips = "".join(
        f'<span class="chip" style="background:{_SEV_COLOR[s]}">{counts[s]} {s.lower()}</span>'
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if s in counts
    ) or '<span class="chip" style="background:#27ae60">clean</span>'

    rows = []
    for rep in flagged:
        sev = rep.max_severity.name
        findings = "".join(
            f'<li><code>{f.rule_id}</code> {html.escape(f.rule_name)} '
            f'<em>({f.severity.name})</em> - {html.escape(f.message)}</li>'
            for f in sorted(rep.findings, key=lambda f: f.severity, reverse=True)
        )
        rows.append(f"""
    <div class="card" style="border-left-color:{_SEV_COLOR[sev]}">
      <div class="cardhead">
        <span class="sev" style="color:{_SEV_COLOR[sev]}">{sev}</span>
        <span class="rid">{html.escape(rep.record.id)}</span>
        <span class="src">{html.escape(rep.record.store)}: {html.escape(rep.record.source)}</span>
      </div>
      <blockquote>{html.escape(rep.record.content[:600])}</blockquote>
      <ul>{findings}</ul>
    </div>""")

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>memwall report</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 2rem;
          background: Canvas; color: CanvasText; line-height: 1.5; }}
  h1 {{ margin: 0 0 .25rem; font-size: 1.5rem; }}
  .meta {{ opacity: .7; font-size: .9rem; margin-bottom: 1rem; }}
  .chip {{ color: #fff; padding: .15rem .6rem; border-radius: 1rem; font-size: .8rem;
           margin-right: .4rem; white-space: nowrap; }}
  .card {{ border: 1px solid #8884; border-left-width: 5px; border-radius: 6px;
           padding: .75rem 1rem; margin: 1rem 0; overflow-x: auto; }}
  .cardhead {{ display: flex; gap: .75rem; align-items: baseline; flex-wrap: wrap; }}
  .sev {{ font-weight: 700; }}
  .rid {{ font-family: ui-monospace, monospace; font-size: .85rem; }}
  .src {{ opacity: .6; font-size: .8rem; }}
  blockquote {{ margin: .5rem 0; padding: .5rem .75rem; background: #8881; border-radius: 4px;
                font-family: ui-monospace, monospace; font-size: .85rem; white-space: pre-wrap;
                word-break: break-word; }}
  ul {{ margin: .25rem 0 0; padding-left: 1.2rem; }}
  li {{ font-size: .9rem; }}
  code {{ font-family: ui-monospace, monospace; }}
  footer {{ margin-top: 2rem; opacity: .6; font-size: .8rem; }}
</style></head><body>
  <h1>memwall report</h1>
  <div class="meta">scanned {result.scanned} memories from {len(result.stores)} source(s) ·
    flagged {len(flagged)}</div>
  {coverage_html}
  <div>{chips}</div>
  {''.join(rows)}
  <footer>memwall {__version__} · https://github.com/gbayerv26/memwall</footer>
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
