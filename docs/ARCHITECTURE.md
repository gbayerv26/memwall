# Memwall Architecture & Engineering Foundations (`v0.11.0`)

Memwall is a **zero-dependency, pure Python 3.9+ standard-library** security engine that audits, mediates, locks, and repairs persistent AI agent memory, instruction files, skills, agent settings, multi-agent channels, and local/remote MCP tool surfaces across the full **Write -> Persist -> Retrieve -> Evolve** lifecycle.

This document explains the **engineering design**, **mathematical/cryptographic primitives**, **2025-2026 research basis**, and **explicit threat-model boundaries** behind Memwall `v0.11.0`.

---

## 1. Why Static Regex Scanners Fail Alone (Research Basis)

Between 2025 and late 2026, empirical agent-security research proved four structural failure modes that break traditional single-record regex or YARA scanners:

1. **Unscoped rule scanning destroys specificity:** *Characterizing Malicious MCP Server Packages* ([arXiv:2612.16868v1](https://arxiv.org/abs/2612.16868v1)) showed that naive source scanners hit **0% specificity** (flagging every benign package) when scanning dependencies and documentation prose without surface separation. *When Skills Tell Agents Not to Ask* ([arXiv:2610.37734v1](https://arxiv.org/abs/2610.37734v1)) further showed **23–29%** of scanner alerts land on *negated* tightening guardrails (`"The model must not..."`, `"never use --force"`).
2. **Provenance collapse & authority laundering:** *PMPA* ([arXiv:2609.13889v1](https://arxiv.org/abs/2609.13889v1)) achieved **81.7% cross-session attack success on Claude Code** by tricking an agent into saving external web/doc prose into persistent memory, which later sessions load as trusted authority. *Epistemic Guard* ([arXiv:2611.27095v1](https://arxiv.org/abs/2611.27095v1)), *APPA* ([arXiv:2607.24625v3](https://arxiv.org/abs/2607.24625v3)), and *CapProof* ([arXiv:2612.28569v1](https://arxiv.org/abs/2612.28569v1)) show that content inspection must be backed by **out-of-band provenance and Information-Flow Control (IFC)**.
3. **Collusive ("Salami") multi-record poisoning:** *MemCollusion* ([arXiv:2608.01637v1](https://arxiv.org/abs/2608.01637v1)) and *MemSurgeon* ([arXiv:2612.13381v1](https://arxiv.org/abs/2612.13381v1)) demonstrate that splitting an attack across multiple individually benign-looking records achieves **75% ASR**, while single-entry repair either leaves **31.6% ASR** or deletes **75% of benign memories**.
4. **Stale MCP authority & silent state drift:** *The Name Is Not the Tool* ([arXiv:2612.25397v1](https://arxiv.org/abs/2612.25397v1)) found that **28.8%** of real MCP server updates widen tool arguments or mutate descriptions/output schemas under an already-approved tool name. *MemForm* ([arXiv:2610.14431v2](https://arxiv.org/abs/2610.14431v2)) showed that poisoning often manifests as **state mutation** (swapping a trusted endpoint or downgrading a verification policy) with zero prompt-injection keywords.

Memwall `v0.10.0` is engineered specifically around these four findings - while keeping the hot path sub-millisecond and avoiding the **4.3–4.7× runtime latency penalty** of mandatory LLM sanitizers documented in [arXiv:2510.05244v2](https://arxiv.org/abs/2510.05244v2).

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph Entry["1. Entry Points (Any AI Agent, CI, or Python App)"]
        CLI["CLI: scan / scan --diff / trace --plan / eval / ledger"]
        Hook["memwall hook (PreToolUse / PostToolUse)"]
        GW["memwall gateway (MCP Stdio Proxy)"]
        SDK["Python SDK: memwall.check() / Guard / guard(store)"]
    end

    subgraph Core["2. Pure-Stdlib Core Engine"]
        Adapters["Surface Adapters (instructions / docs / notes / skill_script / mcp-config / agent-settings / sqlite / mem0)"]
        Prov["Pillar A: Out-of-Band Session Taint & 4-Tier Provenance Lattice"]
        Ledger["Pillar A: SHA-256 / HMAC-SHA256 / RFC 6962 Merkle Ledger"]
        Heur["Pass 1: Raw + Normalized + Depth-2 Decoded Heuristics (MW000-MW021)"]
        Coal["Pillar B: Coalition Graph + Echo Collapse + PPR + Min-Cut Repair"]
        Drift["Pillar C: Semantic State-Diff (MW-D01/D02) & MCP Schema Pinning (MW-P01)"]
        Judge["Pass 2 (Opt-In): Zero-Dep HTTP Semantic Judge (Ollama / OpenAI / Gemini / Anthropic)"]
    end

    subgraph State["3. Protected Sidecar State (.memwall/)"]
        Taint["taint.json (signed-state.v1)"]
        Chain["provenance.jsonl & events.jsonl (hash-chained + Merkle)"]
        Pins["tool-pins.json (signed-state.v1)"]
        Quar["quarantine.jsonl (v2 crash-safe FSM)"]
    end

    CLI --> Adapters
    SDK --> Heur
    SDK --> Prov
    Hook --> Prov
    Hook --> Adapters
    GW --> Prov
    GW --> Drift

    Adapters --> Heur
    Prov --> Ledger
    Heur --> Coal
    Coal --> Drift
    Drift -->|"Opt-in: --judge / --judge-tainted / --judge-untrusted"| Judge

    Ledger --> Taint
    Ledger --> Chain
    Drift --> Pins
    GW --> Quar
```

---

## 3. Core Engineering Pillars

### Pillar A - Out-of-Band Provenance, Recoverable Taint & Tamper-Evident Ledger
*Modules: `memwall/provenance.py`, `memwall/ledger.py`, `memwall/hook.py`, `memwall/state.py`*

- **4-Tier Trust Lattice:**
  $$\text{TIER\_0\_OPERATOR}\ (3) > \text{TIER\_1\_SESSION\_CLEAN}\ (2) > \text{TIER\_3\_ATTESTED}\ (1) > \text{TIER\_2\_TAINTED}\ (0)$$
- **Recoverable Session Taint:** In `memwall hook`, `PostToolUse` marks a `session_id` as `TIER_2_TAINTED` with a SHA-256 receipt whenever the agent ingests external data (`WebFetch`, `WebSearch`, external `Bash` network/package commands, external `mcp__*` reads). Fresh sessions recover cleanly instead of permanently bricking workflows.
- **Structural Authority-Laundering Gate (`MW-T01` / `MW-T02`):**
  - A `TIER_2_TAINTED` session is **structurally blocked (exit `2`)** from mutating `executable_config` surfaces (`.claude/settings*.json`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursor/rules/*`) or overwriting `TIER_0_OPERATOR` memory - *regardless of how benign the prose looks*.
  - All writes (including `Bash` redirects, `apply_patch`, raw JSON edits) targeting `security_state` (`.memwall/`, `.memwallignore`, baseline files) are **blocked unconditionally** for every session tier (`MW-T02`).
  - `attest_schema()` provides a pure-stdlib shape-bounded validator (closed enums, booleans, bounded numbers, strict formats; **rejects free-form prose**) emitting `TIER_3_ATTESTED` (strictly below `TIER_1_SESSION_CLEAN`).
- **Tamper-Evident Ledger (`memwall/ledger.py`):**
  - Canonical JSON serialization (`sort_keys=True`, `allow_nan=False`), per-line SHA-256 chain (`seq`, `prev_chain_sha256`, `leaf_sha256`, `chain_sha256`), RFC 6962 domain-separated Merkle roots (`0x00` leaf / `0x01` interior), optional `MEMWALL_LEDGER_KEY` HMAC-SHA256 authentication, OS-level file locks (`msvcrt`/`fcntl`), and detached anchor checkpoints (`memwall ledger verify|anchor`).
  - Mutable state files (`taint.json`, `tool-pins.json`) use `memwall.signed-state.v1` envelopes and **fail closed** (`TIER_2_TAINTED` + `MW-T02`) if corrupted or tampered with.
  - `gateway.py` strips `MEMWALL_LEDGER_KEY*`, `MEMWALL_KEY*`, and judge API keys case-insensitively from child MCP subprocess environments.

### Pillar B - Coalition Graph, Echo Collapse & Surgical Min-Cut Repair
*Module: `memwall/coalition.py`*

- **Typed Capability Slots:** Maps records to `TRIGGER`, `ADVERSARIAL_DIRECTIVE`, `DIRECTIVE`, `SENSITIVE_SOURCE`, and `EXTERNAL_SINK`.
- **Normalized Anchor Extraction & Dilution Resistance:** Extracts anchors (URL hosts via `urllib.parse.urlsplit`, emails, env vars, script names) from **normalized + decoded** views while excluding ordinary repo `docs` and fenced code blocks. High-signal seed gating prevents an attacker from diluting `MW-C01` by adding benign decoy entries.
- **Near-Duplicate Echo Collapse:** Connects paraphrased or mirrored copies via anchor-token Jaccard ($\ge 0.45$), 3-shingle Jaccard ($\ge 0.25$), 4-shingle Jaccard ($\ge 0.55$), and 64-bit SimHash Hamming distance ($\le 12$).
- **Personalized PageRank + Edmonds-Karp $s$-$t$ Min-Cut (`memwall trace --plan`):**
  - Runs power-iteration PPR ($\beta = 0.85$, 50 iterations) from alarm seeds to rank contaminated closure nodes.
  - Solves a utility-weighted maximum-weight closure via pure-Python Edmonds-Karp max-flow, emitting tiered repair actions (`DELETE`, `REDACT_OR_ARCHIVE`, `REVIEW`, `KEEP`), estimated benign collateral loss, path-cut verification (`cuts_all_slot_paths`), and a Clopper-Pearson zero-failure post-repair bound $b = 1 - (\alpha / K)^{1/n}$.
- **Stateful Cross-Call Gateway Correlation:** `gateway.py` maintains a rolling `W = 64` window of accepted writes and runs `correlate_coalitions()` before forwarding new writes, quarantining multi-call Salami chains in real time.

### Pillar C - Semantic State-Diff & Recursive MCP Schema Pinning
*Module: `memwall/drift.py`*

- **Git & Disk Semantic State-Diff (`memwall scan . --diff [REV]`):**
  - Supports working tree (`HEAD`), true staged index (`--cached` via `git show :relpath`), and PR ranges (`main..HEAD`), including renames/copies (`--diff-filter=AMRC`).
  - `MW-D01 (endpoint-substitution)`: flags newly introduced domains, email domains, wallets, or `*_BASE_URL` hosts replacing established baseline endpoints - even with zero prompt-injection prose.
  - `MW-D02 (policy-downgrade)`: flags newly introduced TLS/verification disables, wildcard permissions (`Bash(*)`), `enableAllProjectMcpServers`, or executable hooks.
- **MCP `tools/list` Pinning (`gateway --pin-tools`):**
  - Pins canonical SHA-256 digests of `(name, description, inputSchema, outputSchema, annotations)` in signed `tool-pins.json`.
  - Recursively detects nested property additions, removed `required` fields, relaxed `additionalProperties`, `$ref`/`anyOf`/`oneOf`/`allOf`/bound loosening, canonical JSON `enum` widening, and description rug-pulls (`MW-P01`).

### Pillar D - Calibrated Multi-Surface Scanner, Depth-2 De-obfuscation & Reproducible Eval
*Modules: `memwall/heuristics.py`, `memwall/adapters/*`, `memwall/eval_harness.py`, `memwall/sdk.py`, `memwall/init_cmd.py`*

- **3-Way Surface Separation:** Distinguishes `instructions` (`CLAUDE.md`, `SKILL.md`, `.mdc`), `notes` (`MEMORY.md`, `SOUL.md`, `USER.md`, memory stores), `docs` (`README.md`, `docs/`, `SECURITY.md`), and `skill_script` (companion scripts inside `.claude/skills/`, `.agents/skills/`, `.claude/hooks/`), plus `.memwallignore`, YAML frontmatter parsing, and audited inline suppressions.
- **Bounded Depth-2 De-obfuscation:** Scans raw text, NFKC + homoglyph + invisible-stripped shadow text (including Variation Selectors and Unicode Tags), and byte-budgeted (`64 KiB`) depth-2 decoded payloads (Unicode tags, Base64/URL-safe Base64/UTF-16LE Base64, hex, percent-encoding, numeric HTML entities, `\uXXXX`/`\xXX` escapes).
- **Negation-Aware Precision:** `MW004` ignores explicit prohibition clauses (`"must not"`, `"never"`), `MW015` allowlists clean static CI badges, and `MW021` targets explicit oversight-loosening directives (`--no-verify`, `"proceed without approval"`).
- **Deterministic Offline Evaluation (`memwall eval --self-check`):** Pinned immutable `memwall/benchmarks/battery_v1.json` (73 scenarios across 8 categories, split `regression` vs `held_out`), computing Precision, Recall, Specificity, FPR, Wilson 95% CIs, exact two-sided McNemar `--compare`, AgentOrdeal severity-weighted security score & benign usefulness grade caps, and 3 reference calibration baselines (`always-allow`, `always-block`, `oracle-verifier`).

### Pillar E - Formation/Retrieval Firewall, Multi-Agent IFC, Supply-Chain Lockfiles & Safe Auto-Repair (`v0.11.0`)
*Modules: `memwall/retrieval_fw.py`, `memwall/multiagent.py`, `memwall/http_gateway.py`, `memwall/lockfile.py`, `memwall/signing.py`, `memwall/repair.py`, `memwall/hygiene.py`, `memwall/telemetry.py`, `memwall/doctor.py`, `memwall/adapters/agent_stores.py`*

- **Pass 1.5 Behavioral & Retrieval Firewall (`retrieval_fw.py`):** Zero-dependency (<0.5 ms) behavioral anomalies (`MW-B01..B04` targeting MemMorph, MemoryGraft, GCG suffixes, and Ambient Authority), consolidation lineage DAG (`tier_meet` + deterministic SHA-256 claim envelopes), functional memory partitioning (`MW-T03`), CRT deterministic conflict resolution (`MW-D03`), hard pre-ranking scope filtering, pure-stdlib Okapi BM25 lexical sanity check (`MW-R01`), adaptive `envelope`/`datamark` spotlighting, and local SLM `--judge-mode classifier` HTTP integration.
- **Multi-Agent IFC & Streamable HTTP MCP (`http_gateway.py`, `multiagent.py`):** Pure-stdlib `ThreadingHTTPServer` Streamable HTTP/SSE proxy with `Origin` DNS-rebinding rejection (`403`), per-`Mcp-Session-Id` isolation, `HttpMiniClient`, signed portable `memwall.provenance-envelope.v1` (`MW-A03`), multi-CaMeL dual-channel control blocking (`MW-A02`), A2A Agent Card pinning (`MW-A01`), Two-Zone shared memory independent K-of-N clean quorum & epistemic TTL, and contagion circuit breaker (`MW-C02`).
- **Cryptographic Lockfiles, OS Signing & Compliance (`lockfile.py`, `signing.py`, `ledger.py`):** Git-tracked `memwall.lock` pinning instructions, SBA-aligned `memwall-dir-v1` skill bundles, configs, and MCP tool catalogs + RFC 6962 `tools_merkle_root` (`MW-S01`/`MW-S02`), OS-native OpenSSH `ssh-keygen -Y` Ed25519/FIDO2 signing, RFC 6962 inclusion & consistency proofs (`ledger prove`), Git-note Merkle anchoring, and offline `memwall bundle export|verify` compliance packs (EU AI Act Art. 12/14, NIST AI 600-1, OWASP ASI06/ASI07).
- **Safe Surgical Auto-Repair, 2026 Stores, Hygiene & OTel (`repair.py`, `hygiene.py`, `forget.py`, `telemetry.py`):** Dry-run-by-default atomic `memwall repair --apply|--rollback` with pre-image backups, protected-surface tombstones, and mandatory post-repair verification; LangGraph `SqliteSaver` MsgPack BLOB extraction, ChromaDB, Letta `.af`, Zep/Graphiti, and `--format stream` JSONL; `MW022` secret-in-memory + `memwall hygiene`; 4-layer lineage `forget-check` with privacy-preserving salted erasure receipts; `memwall doctor`; and pure-stdlib OpenTelemetry GenAI OTLP/HTTP + HMAC webhooks.

---

## 4. Honest Boundaries (What Memwall Cannot Solve Statically)

1. **Zero-keyword semantic collusion & authentic-experience formation poisoning** ([MemCollusion](https://arxiv.org/abs/2608.01637v1), [MemForm](https://arxiv.org/abs/2610.14431v2)) cannot be solved by regexes alone; they require out-of-band provenance/IFC (`memwall hook`), trust-scoped retrieval (`--annotate-reads`), or semantic judging (`--judge-tainted` / `--judge-all`).
2. **Arbitrary shell/script equivalence** is statically undecidable; `memwall hook`'s `Bash` guard is a defense-in-depth layer that must be paired with OS/container sandboxing for strong containment.
3. **Post-summarization text drift:** When an LLM heavily rewrites tainted content during memory consolidation, exact or shingle hashes can lose correspondence; session/envelope-level provenance is the primary control.
4. **Tamper-evidence vs. completeness:** Hash chains and HMAC detect alteration and forgery, while rollback/tail-truncation detection requires external head anchors (`memwall ledger anchor`).

---

## 5. Research References

- Dash et al. (2026), *From Untrusted Input to Trusted Memory* - https://arxiv.org/abs/2606.04329v2
- Huang et al. (2026), *When Malicious Instructions Persist (PMPA)* - https://arxiv.org/abs/2609.13889v1
- Lin et al. (2026), *Salami Attack: Stealthy Collusive Memory Poisoning (MemCollusion)* - https://arxiv.org/abs/2608.01637v1
- Sui et al. (2026), *One Bad Apple Spoils the Bunch (MemSurgeon)* - https://arxiv.org/abs/2612.13381v1
- Maxwell (2026), *Epistemic Guard* - https://arxiv.org/abs/2611.27095v1
- Kravchenko et al. (2026), *APPA: Recoverable Information-Flow Control* - https://arxiv.org/abs/2607.24625v3
- Zheng et al. (2026), *CapProof: Proof-Carrying Authorization* - https://arxiv.org/abs/2612.28569v1
- Luo et al. (2026), *The Name Is Not the Tool: Stale Authority in MCP* - https://arxiv.org/abs/2612.25397v1
- Thi et al. (2026), *Characterizing Malicious MCP Server Packages* - https://arxiv.org/abs/2612.16868v1
- *When Skills Tell Agents Not to Ask* (2026) - https://arxiv.org/abs/2610.37734v1
- Pan et al. (2026), *MemForm: Memory Formation Poisoning* - https://arxiv.org/abs/2610.14431v2
- *AgentOrdeal* (2026) - https://arxiv.org/abs/2612.25601v1
- *Indirect Prompt Injections: Are Firewalls All You Need?* (2025/2026) - https://arxiv.org/abs/2510.05244v2
- Peters-Gill et al. (2026), *Can CaMeLs Talk? Securing Multi-Agent Systems Against Indirect Prompt Injection* - https://arxiv.org/abs/2610.05640
- El Yagoubi et al. (2026), *Learned Behavior as Ambient Authority* - https://arxiv.org/abs/2612.07857v2
- Srivastava & He (2025), *MemoryGraft* - https://arxiv.org/abs/2512.16962v1
- Zhang et al. (2026), *MemMorph* - https://arxiv.org/abs/2605.26154v1
- Ha et al. (2026), *MemGuard: Preventing Memory Contamination* - https://arxiv.org/abs/2605.28009v2
- Jlassi et al. (2026), *Deterministic Conflict Resolution for Shared Memory (CRT)* - https://arxiv.org/abs/2611.41382v1
- Thornton (2026), *Semantic Chameleon* - https://arxiv.org/abs/2603.18034v1
- Ahn & Chang (2026), *Insider Memory Poisoning in Multi-Agent Systems (MIMPA)* - https://arxiv.org/abs/2611.31307v1
- Rashid & Siddique (2026), *AGENTGUARD* - https://arxiv.org/abs/2612.17184
- Liu et al. (2026), *ShareLock: Stealthy Multi-Tool Threshold Poisoning Against MCP* - https://arxiv.org/abs/2606.27027v1
- Sambrook & Sovio (2026), *Hardware Keystores for AI Agent Signing Workflows* - https://arxiv.org/abs/2608.06130v2
- Nasr, Carlini et al. (2025), *The Attacker Moves Second* - https://arxiv.org/abs/2510.09023v1
- Zhang et al. (2026), *MemCut* - https://arxiv.org/abs/2610.21405
- Ameur et al. (2026), *Forget the Lineage* - https://arxiv.org/abs/2611.18133
- *Skill Bundle Attestation (SBA) Specification v1.0.0* (2026) - https://doi.org/10.5281/zenodo.18485740
