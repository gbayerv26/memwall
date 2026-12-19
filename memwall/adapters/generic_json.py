"""Fallback adapter for generic JSON memory dumps."""
from __future__ import annotations

import json

from ..models import MemoryRecord
from .identity import json_identity

_CONTENT_FIELDS = ("content", "memory", "text", "observation", "value", "fact", "note")


def load(path: str, *, issue=None) -> list:
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        for key in ("results", "items", "memories", "data", "records"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]
    if not isinstance(data, list):
        data = [data]

    records = []
    for idx, item in enumerate(data):
        if issue is not None:
            if isinstance(item, dict):
                fields = [item[key] for key in _CONTENT_FIELDS if key in item]
                if not fields or any(value is not None and not isinstance(value, str) for value in fields):
                    issue("unsupported_item", location=idx + 1)
            elif not isinstance(item, str):
                issue("unsupported_item", location=idx + 1)
        if isinstance(item, str):
            segments = [(None, item)] if item else []
        elif isinstance(item, dict):
            # Inspect ALL populated string content fields (avoid multi-key shadowing).
            segments = [
                (f, item[f])
                for f in _CONTENT_FIELDS
                if isinstance(item.get(f), str) and item[f]
            ]
        else:
            continue
        if segments:
            key, namespace = json_identity(item)
            base_id = str(item.get("id", f"item-{idx}")) if isinstance(item, dict) else f"item-{idx}"
            for pos, (field_name, content) in enumerate(segments):
                records.append(MemoryRecord(
                    native_key=key if pos == 0 else None,
                    inventory_namespace=namespace,
                    inventory_locator=f"item[{idx}]" if pos == 0 else f"item[{idx}].{field_name}",
                    id=base_id if pos == 0 else f"{base_id}:{field_name}",
                    content=content,
                    store="json",
                    source=path,
                ))
    return records
