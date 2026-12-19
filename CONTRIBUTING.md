# Contributing

Thanks for helping harden agent memory. The bar for merging: zero runtime
dependencies in the core, and every behavior change covered by a test.

## Setup

```bash
git clone https://github.com/gbayerv26/memwall && cd memwall
pip install -e ".[dev]"
python -m unittest discover -s tests -t . -v
python -m memwall scan . --fail-on high
python -m memwall eval --self-check
```

## Adding a detection rule

1. Add the rule to `memwall/heuristics.py` with the next `MWxxx` id, a
   severity, and a one-line description of the attack shape it catches.
   (Synthetic rules emitted outside `RULES` live in `SYNTHETIC_RULES` so
   `memwall rules` and SARIF export stay in sync.)
2. Add tests in `tests/test_heuristics.py` in **both directions**: strings it
   must flag, and near-miss benign strings it must not flag. False-positive
   tests are as important as detection tests.
3. Decide whether the rule belongs in `INSTRUCTION_RULES` / `VECTOR_RULES`
   (MW000 escalation) and whether `docs`, `instructions`, `in_code_fence`, or
   `skill_script` surfaces should skip or scope it.

## Adding a store adapter

Create `memwall/adapters/<store>.py` exposing `load(path) -> list[MemoryRecord]`,
register it in `memwall/adapters/__init__.py` (ADAPTERS + detection), and add
a fixture plus a count test in `tests/test_adapters.py`.

## Style

100% pure Python 3.9+ standard library (core, judge, ledger, SDK, eval harness).
Match the existing code: type hints, small modules, no third-party runtime deps.
