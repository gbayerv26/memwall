"""Zero-dependency security observability: OpenTelemetry GenAI OTLP/HTTP, SIEM NDJSON & HMAC webhooks.

Privacy-by-default: raw memory content is NEVER transmitted unless `include_content=True`
is explicitly configured by the operator.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from typing import Optional
from urllib import request as urlrequest
from urllib.parse import urlparse

from . import __version__, ledger


def build_otel_genai_payload(
    event_name: str,
    *,
    session_id: str = "",
    tool_name: str = "",
    source: str = "",
    rule_ids: Optional[list[str]] = None,
    severity: str = "INFO",
    trust_tier: str = "",
    surface: str = "",
    content: Optional[str] = None,
    include_content: bool = False,
) -> dict:
    """Build an OTLP/HTTP JSON log record mapped to OpenTelemetry GenAI Semantic Conventions."""
    now_ns = str(int(time.time() * 1_000_000_000))
    attrs = [
        {"key": "gen_ai.system", "value": {"stringValue": "memwall"}},
        {"key": "memwall.event", "value": {"stringValue": event_name}},
        {"key": "memwall.severity", "value": {"stringValue": severity}},
        {"key": "memwall.rule_ids", "value": {"stringValue": ",".join(sorted(set(rule_ids or []))) }},
    ]
    if session_id:
        attrs.append({"key": "gen_ai.conversation.id", "value": {"stringValue": session_id}})
    if tool_name:
        attrs.append({"key": "gen_ai.tool.name", "value": {"stringValue": tool_name}})
    if source:
        attrs.append({"key": "gen_ai.data_source.id", "value": {"stringValue": source}})
    if trust_tier:
        attrs.append({"key": "memwall.trust_tier", "value": {"stringValue": trust_tier}})
    if surface:
        attrs.append({"key": "memwall.surface", "value": {"stringValue": surface}})
    if include_content and content:
        attrs.append({"key": "memwall.content_excerpt", "value": {"stringValue": content[:500]}})

    return {
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "memwall"}},
                    {"key": "service.version", "value": {"stringValue": __version__}},
                ],
            },
            "scopeLogs": [{
                "scope": {"name": "memwall.security", "version": __version__},
                "logRecords": [{
                    "timeUnixNano": now_ns,
                    "severityText": severity,
                    "body": {"stringValue": f"memwall.{event_name}"},
                    "attributes": attrs,
                }],
            }],
        }],
    }


def _validate_http_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"unsupported telemetry URL (expected http/https): {url}")
    return url


def emit_otel_event(endpoint: str, payload: dict, *, timeout: float = 1.0) -> bool:
    """Best-effort bounded OTLP/HTTP JSON post so telemetry never stalls the hot path."""
    url = _validate_http_url(endpoint)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urlrequest.Request(url, data=raw, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urlrequest.urlopen(req, timeout=timeout):
            return True
    except Exception:
        return False


def emit_webhook(url: str, event: dict, *, key: Optional[bytes | str] = None, timeout: float = 2.0) -> bool:
    """Send a JSON webhook alert signed with X-Memwall-Signature (HMAC-SHA256) when key is set."""
    target = _validate_http_url(url)
    raw = ledger.canonical_bytes(event)
    headers = {"Content-Type": "application/json"}
    resolved_key = ledger.resolve_key(key)
    if resolved_key:
        sig = hmac.new(resolved_key, raw, hashlib.sha256).hexdigest()
        headers["X-Memwall-Signature"] = f"sha256={sig}"
    req = urlrequest.Request(target, data=raw, headers=headers, method="POST")
    try:
        with urlrequest.urlopen(req, timeout=timeout):
            return True
    except Exception:
        return False


def append_siem_jsonl(path: str, event: dict) -> None:
    """Append a normalized SIEM NDJSON alert line atomically with flush."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    line = json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n"
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
