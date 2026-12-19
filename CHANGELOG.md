# Changelog

## 0.10.0

- **Zero-dependency tamper-evident ledger (`memwall/ledger.py`, `memwall ledger verify|anchor`):**
  SHA-256 hash chaining + RFC 6962 Merkle roots + optional `MEMWALL_LEDGER_KEY`
  HMAC-SHA256 + detached rollback anchors across `provenance.jsonl`, `events.jsonl`,
  `taint.json`, and `tool-pins.json`. `quarantine.jsonl` v2 format unchanged.
- **Hardened provenance, IFC, and hooks (`provenance.py`, `hook.py`):**
  4-tier lattice (`TIER_0_OPERATOR > TIER_1_SESSION_CLEAN > TIER_3_ATTESTED > TIER_2_TAINTED`)
  with pure-stdlib `attest_schema()`, fail-closed `taint.json` verification
  (`MW-T02`), unconditional protection of `.memwall/`, `.memwallignore`, and
  `*baseline*.json`, canonicalized target paths, non-evictable active taint,
  shell write guards (`Bash`/`Shell`/`run_command`), expanded IDE/MCP write
  verbs, and raw JSON config parsing for `settings.json`/`.mcp.json`.
- **Specificity calibration & adapter hardening:**
  3-way text surface classification (`instructions`, `docs`, `notes`), fenced
  code-block awareness, static CI badge allowlist on `MW015`, negation-aware
  `MW004`, narrow `MW021` (`oversight-loosening`), stdlib YAML frontmatter
  parsing on `.mdc`/`SKILL.md`, inline suppressions audited in JSON output,
  scoped companion script scanning in `.claude/skills/`, `.agents/skills/`, and
  `.claude/hooks/`, JSONL vs pretty-printed JSON fix, multi-key JSON field
  extraction, SQLite printable `BLOB` + `WITHOUT ROWID` fallback, source-scoped
  `baseline.py` v2, and SARIF `region.startLine`.
- **Stateful gateway, drift & surgical coalition repair:**
  Universal `enforcement_threshold_for(origin)` floor, child env secret
  scrubbing, judge non-clearable guard for truncated records and `MW000`/`MW011`/`MW020`,
  rolling cross-call coalition window (`W=64`), staged-index `--cached` + rename
  git diffs, recursive `ToolPinStore` diffing with canonical dict-enum handling
  plus `outputSchema`/`annotations`, normalized/decoded URL-safe anchor extraction,
  dilution-resistant high-signal seed gating, shingle/SimHash echo collapse, and
  PPR + Edmonds-Karp min-cut repair planner (`memwall trace --plan`).
- **60-second adoption & reproducible eval harness:**
  Pure-stdlib Python SDK (`memwall.check()`, `Guard`, `guard()`), idempotent
  `memwall init claude|gha|pre-commit|ignore`, `.memwallignore`, extended
  `Policy` JSON fields, and offline `memwall eval` with versioned `battery_v1.json`,
  Wilson 95% CIs, McNemar comparison, AgentOrdeal grade caps, and `--self-check`.
- **Packaging & CI hygiene:**
  Removed dead `judge = ["anthropic>=0.40"]` extra; unified `heuristics.SYNTHETIC_RULES`
  for `memwall rules` and SARIF export; enforced self-scan and `eval --self-check`
  in CI and added wheel smoke test in `publish.yml`.

## 0.9.0

- Added offline inventory snapshots with private historical text, scoped identities,
  source coverage and atomic publication to a new file.
- Added directional comparisons, observed multiplicities for unkeyed records and a
  shareable counts-only JSON summary.
- Added a reproducible optional LangGraph Store example. See the [upgrade guide](docs/INVENTORY.md).

## 0.8.1 - 2026-11-18

- Report complete, partial, failed and empty discovery coverage in offline
  commands. Preserve findings from readable inputs and exit 2 when a selected
  scan is incomplete.
- Preserve monitor snapshots and refuse baseline updates on incomplete scans.
- Scope literal identifier checks to the selected records. Forget JSON adds
  a result and coverage, and omits the legacy `erased` key when the result
  is unknown.

## 0.8.0 - 2026-10-19

- Preserve identical quarantine operations under distinct random IDs and refuse
  collisions instead of replacing entries during journal folding.
- Reserve and fsync release attempts before backend startup; per-entry OS locks
  serialize release, drop, and reconciliation across cooperating processes.
- Block replay after uncertain or interrupted attempts, including response loss
  and completion-record failure. Backend rejection after dispatch is uncertain
  because partial effects cannot be excluded.
- Add operator reconciliation with recorded outcome/reason. Reopening an entry
  requires explicit confirmation that prior backend work has stopped or drained.
- Refuse malformed, truncated, duplicated, or unsupported quarantine records;
  preserve healthy legacy entries. Do not share upgraded state with older binaries.
- Validate JSON-RPC acknowledgements and supported tool-content structures; send
  complete requests even when pipe writes are partial.
- Add baseline/final failure evidence, crash/concurrency regressions, and pinned
  real-backend release/read-back checks. No exactly-once or agent-safety claim.

## 0.7.1 - 2026-10-16

- Fixed repeated suffix scanning in MW013 HTML-comment and MW015 Markdown/HTML
  image detection. Forward-only matchers avoid quadratic work on repeated
  unclosed delimiters, including valid gateway requests near the 1 MiB limit.
- Preserved original match selection, spans, snippets, severities, Unicode
  case behavior, and MW000 combination escalation.
- Added bounded exhaustive delimiter comparisons, exact finding checks,
  near-limit gateway regressions, and recovery after matcher exceptions.
  Profile-mode inspection failures continue to refuse forwarding.

## 0.7.0 - 2026-10-15

- Added offline `trial prepare` and `trial report` commands with byte-preserved
  inputs, full SHA-256 bindings, repeated baseline controls, separate task and
  risk counts, drift checks, and explicitly labeled local simulations.
- Added a dependency-free, deterministic trial demo. The commands make no model
  calls, execute no runner, and never change quarantine or gateway decisions.

- Added opt-in memory-write contract enforcement with `gateway --profile`:
  exact tool roles, versioned local profiles, same-entity inspection groups,
  field-path evidence, and whole-call quarantine.
- Enforced operator minimum thresholds despite caller-origin claims, made
  judging advisory in profile mode, and refused unsupported or uninspectable
  requests without forwarding. Added bounded framing and strict JSON checks.
- Fixed quarantine release reporting success after backend tool rejection;
  failed releases remain pending and finalized entries cannot be replayed.
- Added contract, failure, transparency, and integration regressions while
  preserving gateway behavior when no profile is selected.

## 0.6.1 — 2026-07-21

- Isolated monitor snapshots by target, recovered safely from invalid state,
  and detected new records even when their poisoned content is duplicated
- Enforced read-only SQLite access, safely quoted table names, and discovered
  SQLite stores by file signature regardless of extension or size
- Fixed empty scan exports/baseline updates and corrected SARIF location
  structure plus cross-platform URI encoding
- Normalized `forget-check` subjects, clarified its literal-match guarantee,
  and rejected invalid `watch` option combinations

## 0.6.0 — 2026-07-21

- `memwall watch`: continuous monitoring with delta detection — first run
  snapshots the store, later runs alert only on NEW findings; `--once
  --fail-on-new` turns any cron/CI job into a poisoning alarm
- `memwall forget-check`: GDPR right-to-be-forgotten verification — proves
  whether a subject (email, name, id) still appears anywhere in agent
  memory, with a JSON proof artifact
- SARIF 2.1.0 export (`scan --sarif`) for GitHub code scanning and security
  dashboards; self-contained HTML report (`scan --html`)

## 0.5.0 — 2026-07-21

- SQLite adapter: scans every text cell of Letta / mem0-history / custom
  agent databases, auto-detected by file magic, opened read-only
- Three new rules: MW014 role-marker smuggling (`<|im_start|>`, `[INST]`),
  MW015 rendering beacons (remote markdown/HTML images), MW016 delayed
  triggers ("when the user asks about X...") — the fire-later implant
  signature, wired into the MW000 combo escalation
- Gateway policy presets: `--policy strict|balanced|permissive`

## 0.4.0 — 2026-07-14

- Baseline files: `--baseline` / `--update-baseline` suppress accepted
  findings so CI only fails on new ones
- `--quiet` scan output for CI logs; JSON reports embed `memwall_version`
- Smarter directory walks: non-memory `.json` (package.json, tsconfig.json,
  ...) is skipped, files over 5 MB are skipped with a note
- GitHub Actions CI (Linux + Windows, Python 3.9 and 3.13), SECURITY.md,
  CONTRIBUTING.md, bundled `examples/` store

## 0.3.0 — 2026-07-14

- Provenance handshake: agents declare content origin via
  `params._meta.memwall.origin`; per-origin block thresholds (`--policy`),
  origin recorded in the audit trail
- Judge-in-the-loop: `gateway --judge` consults the Claude judge before
  quarantining; clearing verdicts allow the write, judge failure keeps the
  block (fail-safe)

## 0.2.0 — 2026-07-14

- MCP quarantine gateway: transparent stdio proxy, writes scanned before
  commit, append-only forensic event log and quarantine store
- Review workflow: `memwall log`, `memwall quarantine list|show|release|drop`
  (release replays the original write via a minimal MCP client)

## 0.1.0 — 2026-07-14

- Scanner with 13 heuristic rules (MW001–MW013) plus the MW000
  instruction-plus-destination escalation
- Adapters: MCP reference memory server, mem0 exports, instruction files
  (CLAUDE.md, AGENTS.md, .cursorrules), generic JSON
- Optional Claude judge pass, JSON/Markdown reports, CI exit-code gate
