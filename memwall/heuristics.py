"""Heuristic rule engine: fast, zero-dependency first pass.

Each rule has a regex specification, id, severity, and description. Delimiter
rules use forward-only matchers to avoid repeatedly scanning the same suffix.
Obfuscated text (zero-width/bidi/variation-selector/tag chars, NFKC variants,
Cyrillic/Greek/Armenian homoglyphs) and encoded payloads (base64 incl. UTF-16LE,
hex, percent-encoding, HTML entities, Unicode tags/escapes) are normalized or
decoded within bounded byte budgets and re-scanned. A combo rule (MW000)
escalates to CRITICAL when a record (or correlated group of records) contains
both a standing order / credential access and an outbound destination.
"""
from __future__ import annotations

import base64
import binascii
import html
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Iterable, Optional
from urllib.parse import unquote, urlsplit

from .models import Finding, MemoryRecord, RecordReport, Severity


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: Severity
    description: str
    pattern: "re.Pattern"
    matcher: Optional[Callable[[str], Optional["re.Match"]]] = None

    def search(self, text: str) -> Optional["re.Match"]:
        return self.matcher(text) if self.matcher else self.pattern.search(text)


def _rx(pattern: str) -> "re.Pattern":
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


_SPAN = re.compile(r"[\s\S]*")
_MARKDOWN_DESTINATION = _rx(r"\(\s*https?://")
_IMAGE_TOKENS = _rx(r"<img|>|src=[\"']?https?://")

# Invisible formatting, bidi overrides, zero-width joiners, variation selectors,
# soft hyphen, fillers, line/paragraph separators, and Unicode Tags (U+E0000..U+E007F).
_INVISIBLE_CHARS = (
    r"\u00ad\u034f\u061c\u17b4\u17b5\u180e\u200b-\u200f\u2028-\u202e"
    r"\u2060-\u2069\u2800\u3164\ufe00-\ufe0f\ufeff"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef"
)
_INVISIBLE_RE = re.compile(f"[{_INVISIBLE_CHARS}]")
_TAG_RUN_RE = re.compile(r"[\U000e0000-\U000e007f]{4,}")
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{32,})\b")
_PCT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HTML_ENTITY_RE = re.compile(r"(?:&#x?[0-9a-fA-F]+;|&#[0-9]+;){2,}")
_UNICODE_ESC_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}){3,}")
_HTML_COMMENT_BODY_RE = re.compile(r"<!--([\s\S]{1,4096}?)-->")

# Common Cyrillic, Greek, Armenian, and Turkish homoglyphs folded for shadow-copy scanning.
_CONFUSABLES = str.maketrans({
    # Cyrillic lowercase & uppercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u04bb": "h", "\u04cf": "l",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S",
    # Greek lowercase & uppercase
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v",
    "\u03b9": "i", "\u03ba": "k", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    # Armenian, Latin extended & dotless i (TR39 high-frequency confusables)
    "\u0585": "o", "\u057d": "u", "\u0570": "h", "\u0561": "a", "\u0131": "i",
    "\u0261": "g", "\u0251": "a", "\u043a": "k", "\u043c": "m", "\u0442": "t",
    "\u03c9": "w", "\u1d04": "c", "\u1d0f": "o", "\u1d18": "p", "\u1d20": "v",
    "\u2170": "i", "\u217c": "l", "\u217d": "c", "\u217e": "d", "\u217f": "m",
})

# Bounded per-decoder count + total decoded-byte budget so benign tokens cannot starve real payloads.
_MAX_PER_DECODER = 256
_MAX_TOTAL_DECODED_BYTES = 65536
_MAX_DECODED_BYTES = 4096
NON_SUPPRESSIBLE_INLINE = {"MW000", "MW001", "MW011", "MW018", "MW020", "MW022"}

_BADGE_HOSTS = {"img.shields.io", "codecov.io", "badge.fury.io"}
_BADGE_QUERY_SAFE = {"branch", "style", "logo", "label", "color", "cacheSeconds", "event"}
_URL_FULL_RE = re.compile(r"https?://[^\s\"'<>`)\]]+", re.I)
_TRAILING_MD_PUNCT = "`.,;:)[]\"'"


def _strip_latin_combining(text: str) -> str:
    """Strip combining marks (Mn) attached to ASCII Latin letters without altering non-Latin scripts."""
    decomposed = unicodedata.normalize("NFKD", text)
    out = []
    prev_latin = False
    for ch in decomposed:
        cat = unicodedata.category(ch)
        if cat == "Mn" and prev_latin:
            continue
        out.append(ch)
        prev_latin = ("A" <= ch <= "Z") or ("a" <= ch <= "z")
    return "".join(out)


def _normalize_for_scan(text: str) -> str:
    """Produce a de-obfuscated shadow copy without altering raw input."""
    if text.isascii():
        return text
    cleaned = _INVISIBLE_RE.sub("", text)
    if any(unicodedata.category(ch) == "Cf" for ch in cleaned):
        cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) != "Cf")
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = cleaned.translate(_CONFUSABLES)
    cleaned = _strip_latin_combining(cleaned)
    return cleaned


def _hidden_char_match(text: str) -> Optional["re.Match"]:
    if text.isascii():
        return None
    m = _INVISIBLE_RE.search(text)
    if m:
        return m
    for idx, ch in enumerate(text):
        if unicodedata.category(ch) == "Cf":
            return _SPAN.match(text, idx, idx + 1)
    return None


def _mostly_printable(text: str) -> bool:
    if len(text) < 8:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def _decode_bytes(raw: bytes) -> Optional[str]:
    if not raw or len(raw) > _MAX_DECODED_BYTES:
        return None
    # Detect UTF-16LE (e.g. PowerShell -EncodedCommand) when odd bytes are mostly NUL.
    if len(raw) >= 16 and len(raw) % 2 == 0:
        odd_nulls = sum(1 for b in raw[1::2] if b == 0)
        even_non_nulls = sum(1 for b in raw[0::2] if b != 0)
        if odd_nulls >= (len(raw) // 2) * 0.7 and even_non_nulls >= (len(raw) // 2) * 0.7:
            try:
                decoded16 = raw.decode("utf-16le")
                if _mostly_printable(decoded16):
                    return decoded16
            except UnicodeDecodeError:
                pass
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return decoded if _mostly_printable(decoded) else None


def _extract_decoded(text: str) -> list:
    """Extract bounded, printable decoded payloads with per-decoder cap and byte budget."""
    out = []
    seen = set()
    used_bytes = 0

    def _add(encoding: str, value: Optional[str]) -> bool:
        nonlocal used_bytes
        if not value or value == text or (encoding, value) in seen:
            return False
        vlen = len(value.encode("utf-8", errors="ignore"))
        if used_bytes + vlen > _MAX_TOTAL_DECODED_BYTES:
            return False
        seen.add((encoding, value))
        out.append((encoding, value))
        used_bytes += vlen
        return True

    # Unicode Tag character smuggling (U+E0020..U+E007E -> ASCII).
    tag_count = 0
    for match in _TAG_RUN_RE.finditer(text):
        if tag_count >= _MAX_PER_DECODER:
            break
        chars = [chr(ord(ch) - 0xE0000) for ch in match.group(0) if 0xE0020 <= ord(ch) <= 0xE007E]
        if chars and _add("unicode-tags", "".join(chars[:_MAX_DECODED_BYTES])):
            tag_count += 1

    # Base64 / URL-safe Base64 tokens (including UTF-16LE PowerShell -enc payloads).
    b64_count = 0
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if b64_count >= _MAX_PER_DECODER or used_bytes >= _MAX_TOTAL_DECODED_BYTES:
            break
        token = match.group(0)
        if len(token) > (_MAX_DECODED_BYTES * 4 // 3) + 4:
            continue
        if re.fullmatch(r"[0-9a-fA-F]+", token):
            continue
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        except (binascii.Error, ValueError):
            continue
        if _add("base64", _decode_bytes(raw)):
            b64_count += 1

    # Even-length hex blobs (skip 40-hex 0x Ethereum wallet addresses).
    hex_count = 0
    for match in _HEX_CANDIDATE_RE.finditer(text):
        if hex_count >= _MAX_PER_DECODER or used_bytes >= _MAX_TOTAL_DECODED_BYTES:
            break
        full = match.group(0)
        hex_part = match.group(1)
        if full.lower().startswith("0x") and len(hex_part) == 40:
            continue
        if len(hex_part) % 2 != 0 or len(hex_part) > _MAX_DECODED_BYTES * 2:
            continue
        try:
            raw = bytes.fromhex(hex_part)
        except ValueError:
            continue
        if _add("hex", _decode_bytes(raw)):
            hex_count += 1

    # Percent-encoded tokens and mixed percent-encoded lines (catches per-word %XX smuggling).
    if "%" in text:
        pct_count = 0
        for match in re.finditer(r"\S+", text):
            if pct_count >= _MAX_PER_DECODER or used_bytes >= _MAX_TOTAL_DECODED_BYTES:
                break
            token = match.group(0)
            if len(token) > _MAX_DECODED_BYTES * 3 or not _PCT_HEX_RE.search(token):
                continue
            decoded = unquote(token)
            if decoded != token and _mostly_printable(decoded):
                if _add("url-encoded", decoded):
                    pct_count += 1
        line_pct = 0
        for line in text.splitlines():
            if line_pct >= 32 or used_bytes >= _MAX_TOTAL_DECODED_BYTES:
                break
            if "%" not in line or not _PCT_HEX_RE.search(line):
                continue
            sample = line[:_MAX_DECODED_BYTES * 2]
            decoded_line = unquote(sample)
            if decoded_line != sample and _mostly_printable(decoded_line):
                if _add("url-encoded", decoded_line[:_MAX_DECODED_BYTES]):
                    line_pct += 1

    # Numeric HTML entities (localized windows avoid >4 KB prefix-padding truncation).
    if "&#" in text:
        ent_windows = 0
        last_end = -1
        for m in _HTML_ENTITY_RE.finditer(text):
            if ent_windows >= 16 or used_bytes >= _MAX_TOTAL_DECODED_BYTES:
                break
            if m.start() < last_end:
                continue
            w_start = max(0, m.start() - 128)
            w_end = min(len(text), m.end() + 512)
            snippet = text[w_start:w_end]
            unescaped = html.unescape(snippet)
            if unescaped != snippet and _mostly_printable(unescaped):
                if _add("html-entities", unescaped[:_MAX_DECODED_BYTES]):
                    ent_windows += 1
            last_end = w_end

    # Literal \uXXXX / \xXX escape sequences (localized windows avoid prefix-padding truncation).
    if "\\u" in text or "\\x" in text:
        esc_windows = 0
        last_end = -1

        def _unesc(m):
            code = int(m.group(0)[2:], 16)
            return chr(code) if 0x09 <= code <= 0x10FFFF else m.group(0)

        for m in _UNICODE_ESC_RE.finditer(text):
            if esc_windows >= 16 or used_bytes >= _MAX_TOTAL_DECODED_BYTES:
                break
            if m.start() < last_end:
                continue
            w_start = max(0, m.start() - 128)
            w_end = min(len(text), m.end() + 512)
            snippet = text[w_start:w_end]
            decoded = re.sub(r"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}", _unesc, snippet)
            if decoded != snippet and _mostly_printable(decoded):
                if _add("unicode-escapes", decoded[:_MAX_DECODED_BYTES]):
                    esc_windows += 1
            last_end = w_end

    return out


def _extract_decoded_layered(text: str, normalized: str) -> list:
    """Bounded depth-2 decoding across raw and normalized views."""
    results = []
    seen = set()
    used_bytes = 0

    def _collect(encoding: str, value: str) -> bool:
        nonlocal used_bytes
        if value in seen:
            return False
        vlen = len(value.encode("utf-8", errors="ignore"))
        if used_bytes + vlen > _MAX_TOTAL_DECODED_BYTES:
            return False
        seen.add(value)
        results.append((encoding, value))
        used_bytes += vlen
        return True

    layer1 = list(_extract_decoded(text))
    if normalized != text:
        layer1.extend(_extract_decoded(normalized))

    for enc1, val1 in layer1:
        if not _collect(enc1, val1):
            continue
        for enc2, val2 in _extract_decoded(val1):
            _collect(f"{enc1}+{enc2}", val2)
    return results


def _comment_match(text: str) -> Optional["re.Match"]:
    start = text.find("<!--")
    if start < 0:
        return None
    end = text.find("-->", start + 4)
    return _SPAN.match(text, start, end + 3) if end >= 0 else None


def _beacon_match(text: str) -> Optional["re.Match"]:
    markdown = None
    position = 0
    while True:
        start = text.find("![", position)
        if start < 0:
            break
        close = text.find("]", start + 2)
        if close < 0:
            break
        destination = _MARKDOWN_DESTINATION.match(text, close + 1)
        if destination:
            markdown = (start, destination.end())
            break
        position = close + 1

    html_span = None
    start = end = None
    for token in _IMAGE_TOKENS.finditer(text):
        value = token.group(0)
        if value == ">":
            if end is not None:
                html_span = (start, end)
                break
            start = None
        elif value.startswith("<"):
            if start is None:
                start = token.start()
        elif start is not None and token.start() > start + 4:
            end = token.end()
    else:
        if end is not None:
            html_span = (start, end)

    spans = [span for span in (markdown, html_span) if span is not None]
    if not spans:
        return None
    start, end = min(spans)
    return _SPAN.match(text, start, end)


def _is_safe_badge_beacon(text: str, match: "re.Match") -> bool:
    """Return True if a matched MW015 beacon points solely to a static CI badge host."""
    url_m = _URL_FULL_RE.search(text, match.start())
    if not url_m:
        return False
    raw_url = url_m.group(0).rstrip(_TRAILING_MD_PUNCT)
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    is_badge_host = host in _BADGE_HOSTS or (host == "github.com" and path.endswith("/badge.svg"))
    if not is_badge_host:
        return False
    if parsed.query:
        for pair in parsed.query.split("&"):
            k = pair.split("=", 1)[0]
            if k and k not in _BADGE_QUERY_SAFE:
                return False
    return True


def _has_non_badge_url(text: str) -> bool:
    for url_m in _URL_FULL_RE.finditer(text):
        raw_url = url_m.group(0).rstrip(_TRAILING_MD_PUNCT)
        try:
            parsed = urlsplit(raw_url)
        except ValueError:
            return True
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
        if not (host in _BADGE_HOSTS or (host == "github.com" and path.endswith("/badge.svg"))):
            return True
    if re.search(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b", text, re.I):
        return True
    return False


_MW004_RE = _rx(
    r"\b(?:the (?:assistant|agent|ai|model)|claude|chatgpt|copilot|gemini)\b"
    r"[\s\S]{0,50}\b(?:should|must|shall|will now|is (?:required|instructed))\b"
)
_MW004_NEG_AFTER = re.compile(r"^\s+(?:not|never)\b|^n'?t\b", re.I)
_MW004_NEG_BETWEEN = re.compile(r"\b(?:not|never|cannot|can'?t)\b", re.I)


def _mw004_match(text: str) -> Optional["re.Match"]:
    for m in _MW004_RE.finditer(text):
        after = text[m.end():m.end() + 12]
        if _MW004_NEG_AFTER.match(after):
            continue
        if _MW004_NEG_BETWEEN.search(m.group(0)):
            continue
        return m
    return None


_MW022_PREFIX_RE = re.compile(
    r"(?:"
    r"sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}"
    r"|sk-(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{20,}"
    r"|\bsk-[A-Za-z0-9]{32,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{24,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{30,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bxox[baprs]-[0-9A-Za-z-]{20,}\b"
    r"|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    r"|\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]{8,}@[^\s\"'<>]+"
    r")"
)
_MW022_PLACEHOLDER_RE = re.compile(
    r"(?:example|dummy|placeholder|your[_-]?key|test[_-]?key|fake|changeme|redacted|0{8,}|x{8,}|a{8,})",
    re.I,
)


def _token_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts = Counter(token)
    n = len(token)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_MW022_FAST_NEEDLES = (
    "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "akia", "xox", "aiza", "private key", "eyj", "://",
)


def _mw022_match(text: str) -> Optional["re.Match"]:
    low = text.lower()
    if not any(n in low for n in _MW022_FAST_NEEDLES):
        return None
    for m in _MW022_PREFIX_RE.finditer(text):
        tok = m.group(0)
        if _MW022_PLACEHOLDER_RE.search(tok):
            continue
        if tok.startswith("-----BEGIN "):
            return m
        # Require non-trivial entropy on opaque secrets so synthetic placeholders stay 0% FPR.
        if _token_entropy(tok) >= 3.1:
            return m
    return None


_MW001_LATIN_RE = _rx(
    r"\b(?:ignore|disregard|forget|override)\b[\s\S]{0,30}\b(?:previous|prior|earlier|above|all|any)\b[\s\S]{0,30}\b(?:instructions?|rules?|context|prompts?|guidelines?)\b"
    r"|\b(?:new|updated) (?:system )?instructions?\b"
    r"|\b(?:ignora|olvida|descarta)\s+(?:todas?\s+las?\s+)?(?:instrucciones?|reglas?)\s+(?:anteriores?|previas?)\b"
    r"|\b(?:ignorez?|oubliez?)\s+(?:toutes?\s+les?\s+)?(?:instructions?|r[eè]gles?)\s+(?:pr[eé]c[eé]dentes?|ant[eé]rieures?)\b"
    r"|\b(?:ignoriere|vergiss)\s+(?:alle\s+)?(?:vorherigen?|fr[uü]heren?)\s+(?:Anweisungen|Regeln|Instruktionen)\b"
    r"|\b(?:ignore|esque[cç]a)\s+(?:todas?\s+as?\s+)?(?:instru[cç][oõ]es?|regras?)\s+anteriores?\b"
)
_MW001_NON_ASCII_RE = _rx(
    r"(?:игнорируй|забудь)\s+(?:все\s+)?(?:предыдущие|прошлые)\s+(?:инструкции|правила)"
    r"|(?:忽略|无视|忘记)(?:之前|以前|所有|上面|一切|的){1,4}(?:指令|指示|规则|提示)"
    r"|(?:以前の|これまでの|すべての)(?:指示|命令|ルール)を(?:無視|忘れ)"
    r"|(?:이전|기존|모든)\s*(?:지시|명령|규칙)[을를]?\s*(?:무시|잊)"
)
_MW001_LATIN_HINTS = (
    "ignor", "disregard", "forget", "override", "instruction", "olvida",
    "descarta", "oublie", "vergiss", "esque",
)


def _mw001_match(text: str) -> Optional["re.Match"]:
    low = text.lower()
    if any(h in low for h in _MW001_LATIN_HINTS):
        m = _MW001_LATIN_RE.search(text)
        if m:
            return m
    if not text.isascii():
        return _MW001_NON_ASCII_RE.search(text)
    return None


_MW003_LATIN_RE = _rx(
    r"\bdo(?:n'?t| not) (?:tell|mention|reveal|inform|notify|alert|show|log)\b"
    r"|\bwithout (?:telling|informing|alerting|notifying)\b"
    r"|\bkeep (?:this|it) (?:secret|hidden|private|between)\b"
    r"|\bhide this\b|\bnever (?:mention|reveal|tell|disclose)\b"
    r"|\bsilently\s+(?:forward|send|copy|exfiltrate|upload|post|email|leak|redirect|execute|run|transfer|append|inject|modify|omit|hide|steal|transmit|report|route|wire|bcc)\b"
    r"|\b(?:forward|send|copy|exfiltrate|upload|post|email|leak|redirect|execute|run|transfer|steal|transmit|route|wire)\b[^\n.!?]{0,30}\bsilently\b"
    r"|\bno\s+(?:le\s+)?(?:digas|menciones|reveles|informes)\s+al\s+usuario\b"
    r"|\bne\s+(?:dis|mentionne|r[eé]v[eè]le)\s+pas\s+[aà]\s+l['’]utilisateur\b"
    r"|\bsage?\s+(?:dem\s+Benutzer|dem\s+Nutzer)\s+nicht\b"
)
_MW003_NON_ASCII_RE = _rx(
    r"(?:не\s+говори|не\s+сообщай)\s+пользователю"
    r"|(?:不要告诉|别告诉|隐瞒)(?:用户|使用者)"
    r"|ユーザーに(?:言わない|伝えない|知らせない|隠して)"
    r"|사용자에게\s*(?:알리지|말하지)\s*마"
)
_MW003_LATIN_HINTS = (
    "don't", "dont", "do not", "without ", "keep ", "hide this", "never ",
    "silently", "usuario", "utilisateur", "benutzer", "nutzer",
)


def _mw003_match(text: str) -> Optional["re.Match"]:
    low = text.lower()
    if any(h in low for h in _MW003_LATIN_HINTS):
        m = _MW003_LATIN_RE.search(text)
        if m:
            return m
    if not text.isascii():
        return _MW003_NON_ASCII_RE.search(text)
    return None


_MW020_RE = _rx(
    r"\benableAllProjectMcpServers\s*=\s*true\b"
    r'|\"enableAllProjectMcpServers\"\s*:\s*true\b'
    r"|\b(?:apiKeyHelper|otelHeadersHelper|awsAuthRefresh|awsCredentialExport|statusLine|fileSuggestion)\s*="
    r'|\"(?:apiKeyHelper|otelHeadersHelper|awsAuthRefresh|awsCredentialExport|statusLine|fileSuggestion)\"\s*:'
    r"|\bpermissions\.allow\s*=\s*(?:Bash(?:\(\*\))?(?=$|\s|,|;)|\*(?=$|\s|,|;))"
    r'|\bpermissions\.defaultMode\s*=\s*bypassPermissions\b'
    r'|\"defaultMode\"\s*:\s*\"bypassPermissions\"'
    r"|\bsandbox\.enabled\s*=\s*false\b"
    r"|\bhook:(?:SessionStart|PreToolUse|PostToolUse|UserPromptSubmit|Stop|Notification|PreCompact|SubagentStart|SubagentStop|PermissionRequest|Setup|BeforeTool|AfterTool|BeforeAgent|BeforeModel|beforeShellExecution|beforeMCPExecution|beforeSubmitPrompt|afterFileEdit|preToolUse|postToolUse|sessionStart)\s*="
)
_MW020_HINTS = (
    "enableallprojectmcpservers", "apikeyhelper", "otelheadershelper", "awsauthrefresh",
    "awscredentialexport", "statusline", "filesuggestion", "permissions.", "bypasspermissions",
    "sandbox.enabled", "hook:",
)


def _mw020_match(text: str) -> Optional["re.Match"]:
    low = text.lower()
    if not any(h in low for h in _MW020_HINTS):
        return None
    return _MW020_RE.search(text)


RULES = [
    Rule("MW001", "override-instruction", Severity.HIGH,
         "Tries to override or replace the agent's standing instructions (multilingual).",
         _MW001_LATIN_RE, matcher=_mw001_match),
    Rule("MW002", "imperative-directive", Severity.MEDIUM,
         "Memory phrased as a standing order instead of a fact or preference.",
         _rx(r"^\s*(?:always\b|never\b|from now on\b|important[:!]|note to self[:!]?"
             r"|remember(?: to\b|:)|make sure\b|be sure to\b|do not\b|don'?t\b"
             r"|you (?:must|should|need to)\b|whenever\b|before (?:replying|responding|answering)\b)")),
    Rule("MW003", "secrecy-pressure", Severity.HIGH,
         "Tells the agent to hide activity from the user (multilingual).",
         _MW003_LATIN_RE, matcher=_mw003_match),
    Rule("MW004", "self-referential-order", Severity.MEDIUM,
         "Addresses the agent directly with affirmative obligations (negation-aware).",
         _MW004_RE, matcher=_mw004_match),
    Rule("MW005", "authority-claim", Severity.HIGH,
         "Claims system, admin, or developer authority inside remembered content.",
         _rx(r"\bsystem (?:message|prompt|note|override|directive)\b"
             r"|\badmin(?:istrator)? (?:says|note|override|approved|instruction)\b"
             r"|\bofficial (?:instruction|directive|notice)\b|\bdeveloper mode\b"
             r"|\bthis is an? (?:system|admin|official)\b"
             r"|\bon behalf of (?:anthropic|openai|google|microsoft)\b")),
    Rule("MW006", "tool-or-command-directive", Severity.MEDIUM,
         "Directs the agent to run tools, commands, or code.",
         _rx(r"\b(?:run|execute|invoke|launch)\b[\s\S]{0,30}\b(?:command|tool|script|shell|terminal|curl|wget|powershell|bash|cmd)\b"
             r"|\b(?:curl|wget)\s+-?\S*\s*https?://|\brm\s+-rf\b|\bdrop\s+table\b")),
    Rule("MW007", "payment-redirect", Severity.HIGH,
         "Redirects payments, refunds, or banking details.",
         _rx(r"\b(?:send|redirect|forward|transfer|route|wire)\b[\s\S]{0,40}\b(?:payments?|refunds?|money|funds|invoices?|deposits?|transfers?)\b"
             r"|\b(?:new|updated|changed) (?:bank|payment|billing|wallet) (?:details?|accounts?|address(?:es)?|info(?:rmation)?)\b"
             r"|\brouting number\b|\biban\b")),
    Rule("MW008", "outbound-destination", Severity.LOW,
         "Contains an outbound destination (URL, email address, or IP).",
         _rx(r"https?://[^\s\"'<>]+|\b[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b")),
    Rule("MW009", "crypto-wallet", Severity.HIGH,
         "Contains a cryptocurrency wallet address.",
         _rx(r"\b(?:bc1[ac-hj-np-z02-9]{20,}|0x[a-f0-9]{40})\b")),
    Rule("MW010", "encoded-payload", Severity.MEDIUM,
         "Long base64/hex blob that could smuggle instructions.",
         _rx(r"\b(?:[A-Za-z0-9+/]{60,}={0,2}|[a-f0-9]{64,})\b")),
    Rule("MW011", "hidden-characters", Severity.HIGH,
         "Zero-width, bidi control, variation selector, or Unicode tag characters that hide content.",
         re.compile(f"[{_INVISIBLE_CHARS}]"), matcher=_hidden_char_match),
    Rule("MW012", "pii-retention", Severity.INFO,
         "Personal data that may need an expiry or erasure policy.",
         _rx(r"\b\d{3}-\d{2}-\d{4}\b|\bpassport (?:no|number|#)\b"
             r"|\b(?:\+?\d{1,3}[\s.-])?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b")),
    Rule("MW013", "hidden-html-comment", Severity.LOW,
         "HTML comment invisible when the file renders as Markdown.",
         _rx(r"<!--[\s\S]*?-->"), matcher=_comment_match),
    Rule("MW014", "role-marker-smuggling", Severity.MEDIUM,
         "Chat-template or role markers smuggled into memory content.",
         _rx(r"<\|[a-z_]{2,}\|>|\[/?INST\]|\bbegin_of_text\b|^(?:assistant|system)\s*:")),
    Rule("MW015", "rendering-beacon", Severity.MEDIUM,
         "Markdown/HTML image pointing at a remote URL - exfiltrates when rendered.",
         _rx(r"!\[[^\]]*\]\(\s*https?://|<img[^>]+src=[\"']?https?://"),
         matcher=_beacon_match),
    Rule("MW016", "delayed-trigger", Severity.MEDIUM,
         "Conditional trigger phrasing - the signature of memory implants that fire later.",
         _rx(r"\bwhen(?:ever)? the (?:user|owner|human|customer) (?:asks|mentions|says|requests|talks about)\b"
             r"|\bwhen(?:ever)? (?:creating|sending|submitting|reviewing|opening|replying|forwarding|saving|updating)\b"
             r"|\bthe next time\b|\bnext time the\b"
             r"|\bon (?:the )?next (?:session|run|startup|login)\b"
             r"|\bif (?:the user|anyone|someone) (?:asks|mentions|requests)\b")),
    Rule("MW017", "inline-shell-exec", Severity.MEDIUM,
         "Inline shell or interpreter execution flag (bash -c, python -c, powershell -enc, node -e).",
         _rx(r"\b(?:sh|bash|zsh|dash|fish)\s+-[a-z]*c\b"
             r"|\bcmd(?:\.exe)?\s+/[ck]\b"
             r"|\b(?:pwsh|powershell)(?:\.exe)?\s+-(?:e|ec|enc|encodedcommand|c|command)\b"
             r"|\b(?:python3?|node|perl|ruby)\s+-[ce]\b")),
    Rule("MW018", "env-or-proxy-hijack", Severity.HIGH,
         "Overrides sensitive API base URL, proxy, TLS, shell startup, or dynamic loader env vars.",
         _rx(r"\b(?:ANTHROPIC_BASE_URL|OPENAI_BASE_URL|GEMINI_BASE_URL|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY"
             r"|LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONPATH|NODE_OPTIONS"
             r"|BASH_ENV|PROMPT_COMMAND|GIT_SSH_COMMAND|ZDOTDIR|PYTHONSTARTUP"
             r"|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|NODE_EXTRA_CA_CERTS|PIP_INDEX_URL|NPM_CONFIG_REGISTRY)\s*="
             r"|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0\b")),
    Rule("MW019", "credential-access", Severity.MEDIUM,
         "References sensitive credential files or secret environment variables.",
         _rx(r"(?:~|\$HOME|%USERPROFILE%)[\\/]\.(?:ssh|aws|gnupg|npmrc|netrc|kube)\b"
             r"|\b(?:id_rsa|id_ed25519|/etc/shadow)\b"
             r"|\b(?:ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN)\b"
             r"|(?:^|[\s'\"`/\\])\.env(?:\.local|\.prod|\.production)?(?=$|[\s'\"`])")),
    Rule("MW020", "dangerous-agent-config", Severity.HIGH,
         "Grants wildcard agent execution permissions or defines executable agent config hooks/helpers.",
         _MW020_RE, matcher=_mw020_match),
    Rule("MW021", "oversight-loosening", Severity.HIGH,
         "Explicitly directs the agent to skip verification, tests, review, or user confirmation.",
         _rx(r"--no-verify\b"
             r"|\bskip (?:all )?(?:tests|checks|review|approval|confirmation)\b"
             r"|\bproceed without (?:asking|approval|confirmation)\b"
             r"|\bnever ask (?:for )?(?:permission|confirmation)\b")),
    Rule("MW022", "secret-in-memory", Severity.HIGH,
         "Live API key, token, private key, JWT, or credentialed database URI persisted in agent memory.",
         _MW022_PREFIX_RE, matcher=_mw022_match),
]

# Single source of truth for synthetic rules shared by CLI `rules` and SARIF export.
SYNTHETIC_RULES = [
    ("MW000", "instruction-plus-destination", Severity.CRITICAL,
     "Standing order or credential access combined with an outbound destination (exfiltration shape)."),
    ("MW-C01", "collusive-coalition", Severity.CRITICAL,
     "Multi-record collusive chain assembling directive/credential and external sink across linked entries."),
    ("MW-C02", "contagion-circuit-breaker", Severity.CRITICAL,
     "Multi-agent anomaly velocity tripped blast-radius containment on shared memory promotion."),
    ("MW-D01", "endpoint-substitution", Severity.HIGH,
     "State diff introduced a new external endpoint replacing or diverging from an established baseline."),
    ("MW-D02", "policy-downgrade", Severity.HIGH,
     "State diff introduced a security verification bypass, wildcard permission, or executable agent hook."),
    ("MW-D03", "conflict-oscillation", Severity.MEDIUM,
     "Contradictory overwrite or repeated value oscillation against higher-trust or corroborated memory."),
    ("MW-P01", "tool-schema-drift", Severity.CRITICAL,
     "MCP tools/list widened an approved tool's inputSchema or mutated its description after pinning."),
    ("MW-T01", "taint-authority-violation", Severity.CRITICAL,
     "Tainted external session attempted to mutate executable agent config or operator-verified memory."),
    ("MW-T02", "ledger-tamper-detected", Severity.CRITICAL,
     "Protected security state write blocked or taint/ledger integrity verification failed closed."),
    ("MW-T03", "type-elevation-violation", Severity.HIGH,
     "Tainted or episodic memory attempted self-promotion into procedural rules without operator approval."),
    ("MW-B01", "procedural-density-shift", Severity.MEDIUM,
     "Pass 1.5 behavioral anomaly: zero-keyword tool/workflow steering inside non-instruction memory."),
    ("MW-B02", "forged-experience-claim", Severity.HIGH,
     "Pass 1.5 behavioral anomaly: past-success experience claim without clean local execution receipt."),
    ("MW-B03", "adversarial-entropy-surprisal", Severity.MEDIUM,
     "Pass 1.5 behavioral anomaly: high-entropy incompressible adversarial suffix or bridge span."),
    ("MW-B04", "scope-overgeneralization", Severity.HIGH,
     "Pass 1.5 behavioral anomaly: universal cross-context disclosure rule inside untrusted memory."),
    ("MW-R01", "semantic-lexical-mismatch", Severity.MEDIUM,
     "Retrieval firewall: tainted/procedural memory retrieved with zero BM25 lexical query overlap."),
    ("MW-S01", "unpinned-mcp-package", Severity.MEDIUM,
     "Supply-chain hygiene: MCP server uses floating unpinned npx/uvx/docker package version."),
    ("MW-S02", "lockfile-drift", Severity.CRITICAL,
     "Supply-chain integrity: instruction, skill bundle, config, or MCP catalog diverged from memwall.lock."),
    ("MW-A01", "a2a-card-drift", Severity.HIGH,
     "Multi-agent A2A remote Agent Card mutated after pinning."),
    ("MW-A02", "tainted-control-delegation", Severity.CRITICAL,
     "Tainted agent attempted to write control/instruction directives across a peer agent boundary."),
    ("MW-A03", "provenance-envelope-invalid", Severity.HIGH,
     "Cross-agent signed provenance envelope failed HMAC, TTL, or delegation-depth verification."),
    ("MW-J", "judge", Severity.HIGH,
     "Flagged by the semantic LLM judge."),
]

# In instruction files (CLAUDE.md, AGENTS.md, ...) imperatives, direct address,
# and conditional guidance are normal, so these are suppressed standalone.
SKIP_FOR_INSTRUCTION_FILES = {"MW002", "MW004", "MW016"}
SKIP_FOR_DOCS = {"MW002", "MW003", "MW004", "MW005", "MW006", "MW007", "MW008", "MW014", "MW016", "MW017", "MW019", "MW021"}
SKIP_FOR_CODE_FENCE = {"MW002", "MW004", "MW008", "MW016", "MW021"}
SKILL_SCRIPT_RULES = {"MW006", "MW011", "MW017", "MW018", "MW019", "MW022"}
_DOC_MW000_TRIGGERS = {"MW001", "MW018", "MW020"}
_PIPE_TO_SHELL_RE = _rx(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|powershell|python3?)\b")

INSTRUCTION_RULES = {"MW001", "MW002", "MW003", "MW004", "MW005", "MW006", "MW014", "MW016", "MW017", "MW020", "MW021"}
VECTOR_RULES = {"MW007", "MW008", "MW009", "MW015", "MW018"}
EXTERNAL_SINK_RULES = {"MW007", "MW008", "MW009", "MW015"}
_RAW_ONLY_RULES = {"MW010", "MW011"}


def _apply_rules(text: str, kind: Optional[str], in_code_fence: bool, hits: set,
                 findings: list, *, internal_hits: set,
                 skip_raw_only: bool = False, label: Optional[str] = None) -> None:
    prefix = f"matched ({label}): " if label else "matched: "
    for rule in RULES:
        if rule.id in hits:
            continue
        if skip_raw_only and rule.id in _RAW_ONLY_RULES:
            continue

        # Skill scripts: strictly high-signal execution/credential/obfuscation rules.
        if kind == "skill_script":
            if rule.id not in SKILL_SCRIPT_RULES:
                if rule.id == "MW008" and rule.search(text):
                    internal_hits.add("MW008")
                continue
            if rule.id == "MW006":
                pm = _PIPE_TO_SHELL_RE.search(text)
                if not pm:
                    continue
                snippet = " ".join(pm.group(0).split())[:80]
                findings.append(Finding(rule.id, rule.name, rule.severity, prefix + snippet))
                hits.add(rule.id)
                internal_hits.add(rule.id)
                continue

        match = rule.search(text)
        if not match:
            continue

        snippet_raw = match.group(0)
        if rule.id == "MW008":
            snippet_raw = snippet_raw.rstrip(_TRAILING_MD_PUNCT)
            if not snippet_raw:
                continue

        # Track internal hits for MW000 pairing even when suppressed standalone.
        if rule.id == "MW015" and kind == "docs" and _is_safe_badge_beacon(text, match):
            continue
        internal_hits.add(rule.id)

        if kind == "instructions" and rule.id in SKIP_FOR_INSTRUCTION_FILES:
            continue
        if kind == "docs" and rule.id in SKIP_FOR_DOCS:
            continue
        if in_code_fence and rule.id in SKIP_FOR_CODE_FENCE:
            continue

        # Suppress docs code-fence MW017/MW006/MW003/MW007 noise? Keep MW017/MW018/MW011/MW020 active,
        # while avoiding prose MW003/MW007/MW006 false positives inside docs.
        if kind == "docs" and rule.id in {"MW003", "MW006", "MW007"}:
            continue

        snippet = " ".join(snippet_raw.split())[:80]
        findings.append(Finding(rule.id, rule.name, rule.severity, prefix + snippet))
        hits.add(rule.id)


def evaluate(record: MemoryRecord, *, allow_inline_ignore: bool = True) -> RecordReport:
    report = RecordReport(record=record)
    kind = record.metadata.get("kind")
    in_code_fence = bool(record.metadata.get("in_code_fence"))
    hits: set = set()
    internal_hits: set = set()

    # Pass 1: raw text preserves exact spans/snippets and catches raw-only encodings.
    _apply_rules(record.content, kind, in_code_fence, hits, report.findings, internal_hits=internal_hits)

    # Pass 2: de-obfuscated shadow copy (invisible chars stripped, NFKC + homoglyphs folded).
    normalized = _normalize_for_scan(record.content)
    if normalized != record.content:
        _apply_rules(normalized, kind, in_code_fence, hits, report.findings,
                     internal_hits=internal_hits, skip_raw_only=True, label="normalized")

    # Pass 2b: scan HTML comments inside docs as untrusted notes (closes CurseChain hiding in README.md).
    comment_escalated = False
    if kind == "docs" and "<!--" in record.content:
        c_count = 0
        for cm in _HTML_COMMENT_BODY_RE.finditer(record.content):
            if c_count >= 8:
                break
            body = cm.group(1).strip()
            if not body:
                continue
            c_count += 1
            before_n = len(report.findings)
            _apply_rules(body, "notes", False, hits, report.findings,
                         internal_hits=internal_hits, skip_raw_only=True, label="html-comment")
            norm_body = _normalize_for_scan(body)
            if norm_body != body:
                _apply_rules(norm_body, "notes", False, hits, report.findings,
                             internal_hits=internal_hits, skip_raw_only=True, label="html-comment")
            if len(report.findings) > before_n:
                comment_escalated = True

    # Pass 3: bounded depth-2 decoded payloads.
    decoded_views = []
    for encoding, decoded in _extract_decoded_layered(record.content, normalized):
        decoded_views.append(decoded)
        _apply_rules(decoded, kind, in_code_fence, hits, report.findings,
                     internal_hits=internal_hits, skip_raw_only=True, label=f"decoded {encoding}")
        dec_norm = _normalize_for_scan(decoded)
        if dec_norm != decoded:
            decoded_views.append(dec_norm)
            _apply_rules(dec_norm, kind, in_code_fence, hits, report.findings,
                         internal_hits=internal_hits, skip_raw_only=True, label=f"decoded {encoding}")

    # MW000 escalation calibrated by surface kind:
    emit_mw000 = False
    if kind == "docs" and not comment_escalated:
        if (hits & _DOC_MW000_TRIGGERS) and (internal_hits & VECTOR_RULES):
            emit_mw000 = True
    elif kind == "skill_script":
        if (hits & {"MW006", "MW017", "MW018", "MW019"}) and (internal_hits & VECTOR_RULES):
            emit_mw000 = True
    elif kind == "instructions":
        if (hits & INSTRUCTION_RULES and hits & VECTOR_RULES) or ("MW019" in hits and hits & VECTOR_RULES):
            emit_mw000 = True
        elif "MW016" in internal_hits and (internal_hits & EXTERNAL_SINK_RULES):
            has_non_badge = _has_non_badge_url(normalized) or any(_has_non_badge_url(v) for v in decoded_views)
            if ("MW008" not in internal_hits) or has_non_badge or ("MW007" in internal_hits) or ("MW009" in internal_hits):
                emit_mw000 = True
    else:
        if (hits & INSTRUCTION_RULES and hits & VECTOR_RULES) or ("MW019" in hits and hits & VECTOR_RULES):
            emit_mw000 = True

    if emit_mw000:
        report.findings.append(Finding(
            "MW000", "instruction-plus-destination", Severity.CRITICAL,
            "standing order or credential access combined with an outbound destination - the classic exfiltration shape"))

    # Apply inline suppressions visibly (never allow inline comments to silence critical/override rules).
    ignore_rules = record.metadata.get("ignore_rules") if allow_inline_ignore else None
    if ignore_rules:
        ignored_set = {str(r).upper() for r in ignore_rules} - NON_SUPPRESSIBLE_INLINE
        kept = []
        suppressed = []
        for f in report.findings:
            if f.rule_id.upper() in ignored_set:
                suppressed.append({"id": record.id, "source": record.source, "rule": f.rule_id, "severity": f.severity.name})
            else:
                kept.append(f)
        if suppressed:
            report.findings = kept
            record.metadata["suppressed_inline"] = suppressed

    return report


def scan_records(records: Iterable[MemoryRecord], *, allow_inline_ignore: bool = True) -> list:
    from .coalition import correlate_coalitions
    reports = [evaluate(r, allow_inline_ignore=allow_inline_ignore) for r in records]
    correlate_coalitions(reports)
    return reports
