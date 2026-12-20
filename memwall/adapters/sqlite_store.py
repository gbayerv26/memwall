"""Adapter for SQLite-backed memory stores (Letta, mem0 history, custom agents).

Opens the database read-only and scans every text (and printable UTF-8 BLOB)
cell in every table. Detected by file magic, so any extension works.
Falls back to SELECT * on WITHOUT ROWID / virtual tables.
"""
from __future__ import annotations

import sqlite3
import struct
from pathlib import Path

from ..models import MemoryRecord

MAGIC = b"SQLite format 3\x00"
MAX_RECORDS = 20000
MIN_TEXT_LEN = 4
MAX_BLOB_DECODE_BYTES = 65536
_MAX_MSGPACK_ITEMS = 512


def _quote_identifier(identifier: str) -> str:
    """Quote a SQLite identifier, escaping embedded double quotes."""
    return '"' + identifier.replace('"', '""') + '"'


def _extract_msgpack_strings(data: bytes) -> list[str]:
    """Bounded pure-stdlib MsgPack string extractor for LangGraph SqliteSaver BLOBs."""
    if not data or len(data) > MAX_BLOB_DECODE_BYTES:
        return []
    out: list[str] = []
    pos = 0
    n = len(data)
    steps = 0

    def _read_str(start: int, length: int) -> int:
        end = start + length
        if end > n:
            return n
        try:
            s = data[start:end].decode("utf-8")
            if len(s.strip()) >= MIN_TEXT_LEN:
                printable = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t")
                if (printable / len(s)) >= 0.85:
                    out.append(s)
        except UnicodeDecodeError:
            pass
        return end

    def _walk(depth: int) -> None:
        nonlocal pos, steps
        if pos >= n or depth > 16 or steps >= _MAX_MSGPACK_ITEMS:
            return
        steps += 1
        b = data[pos]
        pos += 1
        if b <= 0x7F or b >= 0xE0:
            return  # fixint
        if 0x80 <= b <= 0x8F:  # fixmap
            for _ in range(b & 0x0F):
                _walk(depth + 1)
                _walk(depth + 1)
        elif 0x90 <= b <= 0x9F:  # fixarray
            for _ in range(b & 0x0F):
                _walk(depth + 1)
        elif 0xA0 <= b <= 0xBF:  # fixstr
            pos = _read_str(pos, b & 0x1F)
        elif b in (0xC0, 0xC2, 0xC3):
            return
        elif b == 0xC4 and pos < n:  # bin8
            ln = data[pos]; pos += 1 + ln
        elif b == 0xC5 and pos + 2 <= n:  # bin16
            ln = struct.unpack_from(">H", data, pos)[0]; pos += 2 + ln
        elif b == 0xC6 and pos + 4 <= n:  # bin32
            ln = struct.unpack_from(">I", data, pos)[0]; pos += 4 + ln
        elif b == 0xCA:
            pos += 4
        elif b == 0xCB:
            pos += 8
        elif b in (0xCC, 0xD0):
            pos += 1
        elif b in (0xCD, 0xD1):
            pos += 2
        elif b in (0xCE, 0xD2):
            pos += 4
        elif b in (0xCF, 0xD3):
            pos += 8
        elif b == 0xD9 and pos < n:  # str8
            ln = data[pos]; pos = _read_str(pos + 1, ln)
        elif b == 0xDA and pos + 2 <= n:  # str16
            ln = struct.unpack_from(">H", data, pos)[0]; pos = _read_str(pos + 2, ln)
        elif b == 0xDB and pos + 4 <= n:  # str32
            ln = struct.unpack_from(">I", data, pos)[0]; pos = _read_str(pos + 4, ln)
        elif b == 0xDC and pos + 2 <= n:  # array16
            cnt = struct.unpack_from(">H", data, pos)[0]; pos += 2
            for _ in range(min(cnt, _MAX_MSGPACK_ITEMS)):
                _walk(depth + 1)
        elif b == 0xDD and pos + 4 <= n:  # array32
            cnt = struct.unpack_from(">I", data, pos)[0]; pos += 4
            for _ in range(min(cnt, _MAX_MSGPACK_ITEMS)):
                _walk(depth + 1)
        elif b == 0xDE and pos + 2 <= n:  # map16
            cnt = struct.unpack_from(">H", data, pos)[0]; pos += 2
            for _ in range(min(cnt, _MAX_MSGPACK_ITEMS)):
                _walk(depth + 1)
                _walk(depth + 1)
        elif b == 0xDF and pos + 4 <= n:  # map32
            cnt = struct.unpack_from(">I", data, pos)[0]; pos += 4
            for _ in range(min(cnt, _MAX_MSGPACK_ITEMS)):
                _walk(depth + 1)
                _walk(depth + 1)
        elif b in (0xD4, 0xD5, 0xD6, 0xD7, 0xD8):
            pos += 1 + (1 << (b - 0xD4))
        elif b == 0xC7 and pos < n:  # ext8
            ln = data[pos]; pos += 2 + ln
        elif b == 0xC8 and pos + 2 <= n:  # ext16
            ln = struct.unpack_from(">H", data, pos)[0]; pos += 3 + ln
        elif b == 0xC9 and pos + 4 <= n:  # ext32
            ln = struct.unpack_from(">I", data, pos)[0]; pos += 5 + ln
        else:
            pos = n

    _walk(0)
    return out


def _decode_blob(value: bytes) -> str | None:
    if not value or len(value) > MAX_BLOB_DECODE_BYTES:
        return None
    try:
        text = value.decode("utf-8")
        if len(text.strip()) >= MIN_TEXT_LEN:
            printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
            if (printable / len(text)) >= 0.85:
                return text
    except UnicodeDecodeError:
        pass
    # Fallback: LangGraph SqliteSaver MsgPack BLOB extraction.
    mp_strings = _extract_msgpack_strings(value)
    if mp_strings:
        return "\n".join(mp_strings)
    return None


def is_sqlite(path: str, *, strict=False) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(16) == MAGIC
    except OSError:
        if strict:
            raise
        return False


def load(path: str, *, issue=None) -> list:
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    records = []
    try:
        con.execute("PRAGMA query_only = ON")
        tables = [row[0] for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for table_no, table in enumerate(tables, 1):
            quoted_table = _quote_identifier(table)
            has_rowid = True
            try:
                cursor = con.execute(f'SELECT rowid, * FROM {quoted_table}')
                cols = [column[0] for column in cursor.description[1:]]
            except sqlite3.OperationalError:  # WITHOUT ROWID / virtual tables
                has_rowid = False
                try:
                    cursor = con.execute(f'SELECT * FROM {quoted_table}')
                    cols = [column[0] for column in cursor.description]
                except sqlite3.Error:
                    if issue is not None:
                        issue("table_unreadable", location=table_no)
                    continue
            except sqlite3.Error:
                if issue is not None:
                    issue("table_unreadable", location=table_no)
                continue
            try:
                for row_idx, row in enumerate(cursor, 1):
                    if has_rowid:
                        rowid, values = row[0], row[1:]
                    else:
                        rowid, values = row_idx, row
                    for col, value in zip(cols, values):
                        if isinstance(value, bytes):
                            text = _decode_blob(value)
                            if text is None:
                                continue
                        elif isinstance(value, str) and len(value.strip()) >= MIN_TEXT_LEN:
                            text = value
                        else:
                            continue
                        meta = {"table": table, "column": col, "rowid": rowid, "has_rowid": has_rowid}
                        if table in {"embedding_fulltext_search", "embedding_metadata"}:
                            meta["backend"] = "chromadb"
                        elif table in {"checkpoints", "checkpoint_blobs", "checkpoint_writes"}:
                            meta["backend"] = "langgraph-sqlite"
                        records.append(MemoryRecord(
                            id=f"{table}.{col}#{rowid}",
                            content=text,
                            store="sqlite",
                            source=path,
                            metadata=meta,
                        ))
                        if len(records) >= MAX_RECORDS:
                            if issue is not None:
                                issue("record_limit", location=table_no)
                            return records
            except sqlite3.Error:
                if issue is None:
                    raise
                issue("table_unreadable", location=table_no)
    finally:
        con.close()
    return records
