"""memwall: scanner and runtime guard for AI agent memory stores.

Detects memory poisoning (injected standing orders, exfiltration vectors,
hidden payloads, collusive coalitions, state drift, schema widening) and
hygiene issues (retained PII) in agent memory.
"""

__version__ = "0.10.1"

from .adapters import load  # noqa: F401
from .heuristics import scan_records  # noqa: F401
from .sdk import Decision, Guard, MemoryBlockedError, ReadDecision, check, guard  # noqa: F401
