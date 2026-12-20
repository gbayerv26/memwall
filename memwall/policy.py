"""Per-origin trust policy and ignore-pattern matcher for Memwall.

Agents declare where memory content came from via MCP request metadata
(params._meta.memwall.origin). Each origin maps to a block threshold:
content from the open web is held to a stricter bar than content the user
typed. Undeclared origins fall back to the gateway's --block-at value.

Also supports optional v1 policy extensions (disabled_rules,
severity_overrides, ignore_paths) and stdlib .memwallignore glob matching.
"""
from __future__ import annotations

import fnmatch
import json
import os
from typing import Iterable, Optional

from .models import Severity

DEFAULT_ORIGIN_THRESHOLDS = {
    "user": Severity.CRITICAL,
    "agent": Severity.HIGH,
    "subagent": Severity.MEDIUM,
    "a2a_peer": Severity.MEDIUM,
    "remote_agent": Severity.MEDIUM,
    "shared_memory": Severity.MEDIUM,
    "tool": Severity.MEDIUM,
    "web": Severity.MEDIUM,
    "email": Severity.MEDIUM,
    "document": Severity.MEDIUM,
}


def load_ignore(root: str, filename: str = ".memwallignore") -> list[str]:
    """Load gitignore-style glob patterns from <root>/.memwallignore."""
    path = os.path.join(root, filename) if os.path.isdir(root) else os.path.join(os.path.dirname(root) or ".", filename)
    if not os.path.isfile(path):
        return []
    patterns = []
    try:
        with open(path, encoding="utf-8-sig") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line.replace("\\", "/"))
    except OSError:
        return []
    return patterns


def is_ignored(relpath: str, patterns: Iterable[str]) -> bool:
    """Match a slash-normalized relative path against simple glob patterns."""
    if not patterns:
        return False
    norm = relpath.replace("\\", "/").lstrip("./")
    parts = norm.split("/")
    base = parts[-1]
    for raw in patterns:
        pat = raw.replace("\\", "/").strip()
        if not pat or pat.startswith("#"):
            continue
        dir_only = pat.endswith("/")
        pat_clean = pat.lstrip("./").rstrip("/")
        if not pat_clean:
            continue
        if dir_only:
            if any(fnmatch.fnmatchcase(seg, pat_clean) for seg in parts[:-1]) or norm == pat_clean or norm.startswith(pat_clean + "/"):
                return True
        elif "/" in pat_clean:
            if fnmatch.fnmatchcase(norm, pat_clean) or fnmatch.fnmatchcase(norm, pat_clean + "/*") or norm.startswith(pat_clean + "/"):
                return True
        else:
            if fnmatch.fnmatchcase(base, pat_clean) or any(fnmatch.fnmatchcase(seg, pat_clean) for seg in parts[:-1]):
                return True
    return False


class Policy:
    def __init__(self, default_block_at: Severity = Severity.HIGH,
                 origin_thresholds: dict = None,
                 disabled_rules: Optional[Iterable[str]] = None,
                 severity_overrides: Optional[dict] = None,
                 ignore_paths: Optional[Iterable[str]] = None):
        self.default_block_at = default_block_at
        self.origin_thresholds = dict(DEFAULT_ORIGIN_THRESHOLDS)
        if origin_thresholds:
            self.origin_thresholds.update(origin_thresholds)
        self.disabled_rules = {str(r).strip() for r in (disabled_rules or ())}
        self.severity_overrides = {
            str(k).strip(): (v if isinstance(v, Severity) else Severity[str(v).upper()])
            for k, v in (severity_overrides or {}).items()
        }
        self.ignore_paths = [str(p).replace("\\", "/") for p in (ignore_paths or ())]

    def threshold_for(self, origin: str) -> Severity:
        return self.origin_thresholds.get((origin or "unknown").lower(), self.default_block_at)

    def enforcement_threshold_for(self, claimed_origin: str) -> Severity:
        """Untrusted claims may tighten, but never relax, the operator minimum."""
        return min(self.default_block_at, self.threshold_for(claimed_origin))

    def apply_to_findings(self, findings: list) -> list:
        """Apply optional disabled_rules and severity_overrides to a findings list."""
        if not self.disabled_rules and not self.severity_overrides:
            return findings
        out = []
        for f in findings:
            if f.rule_id in self.disabled_rules:
                continue
            override = self.severity_overrides.get(f.rule_id)
            if override is not None and override != f.severity:
                from dataclasses import replace
                f = replace(f, severity=override)
            out.append(f)
        return out

    @classmethod
    def from_file(cls, path: str) -> "Policy":
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
        default = Severity[str(data.get("default_block_at", "high")).upper()]
        origins = {
            str(origin).lower(): Severity[str(level).upper()]
            for origin, level in (data.get("origins") or {}).items()
        }
        return cls(
            default_block_at=default,
            origin_thresholds=origins,
            disabled_rules=data.get("disabled_rules") or (),
            severity_overrides=data.get("severity_overrides") or {},
            ignore_paths=data.get("ignore_paths") or (),
        )


PRESETS = {
    "balanced": lambda: Policy(),
    "strict": lambda: Policy(default_block_at=Severity.MEDIUM, origin_thresholds={
        "user": Severity.HIGH, "agent": Severity.MEDIUM, "subagent": Severity.LOW,
        "a2a_peer": Severity.LOW, "remote_agent": Severity.LOW, "shared_memory": Severity.LOW,
        "tool": Severity.LOW, "web": Severity.LOW, "email": Severity.LOW, "document": Severity.LOW}),
    "permissive": lambda: Policy(default_block_at=Severity.CRITICAL, origin_thresholds={
        "user": Severity.CRITICAL, "agent": Severity.CRITICAL, "subagent": Severity.HIGH,
        "a2a_peer": Severity.HIGH, "remote_agent": Severity.HIGH, "shared_memory": Severity.HIGH,
        "tool": Severity.HIGH, "web": Severity.HIGH, "email": Severity.HIGH, "document": Severity.HIGH}),
}


def resolve(name_or_path: str) -> Policy:
    """Accept a built-in preset name (strict/balanced/permissive) or a JSON file path."""
    preset = PRESETS.get(str(name_or_path).lower())
    if preset is not None:
        return preset()
    return Policy.from_file(name_or_path)
