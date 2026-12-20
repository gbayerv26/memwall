# Security policy

memwall is a security tool, so reports about its own weaknesses are
especially welcome - including heuristic bypasses.

## Reporting a vulnerability

Please use [GitHub's private vulnerability reporting](https://github.com/gbayerv26/memwall/security/advisories/new)
on this repository (Security tab -> Report a vulnerability). Do not open a public
issue for anything exploitable. Target first response: 72 hours.

## In scope

- Ways to smuggle a poisoned memory past the rule engine or the gateway
  (novel bypass patterns are valid reports - they become new rules)
- Ways to make the gateway corrupt, drop, or leak protocol traffic
- Ways to tamper with the audit trail or quarantine store

## Known, documented trade-offs (not vulnerabilities)

- Without `--profile`, the gateway **fails open** on internal scan errors.
  Select `--profile reference-memory` or a trusted local profile to refuse
  uninspectable requests and inspection/state failures before forwarding.
- Profile enforcement trusts the operator's tool-role declarations, backend,
  and filesystem. Custom `read`/`maintenance` declarations must never describe
  tools that insert memory. Unknown tools are refused; backend upgrades may
  require profile updates. Server annotations cannot grant an exemption.
- Claimed origins cannot relax the operator's threshold in profile mode.
  Origin metadata is an unauthenticated caller claim, not cryptographic
  provenance. In profile mode, `--judge` is advisory on heuristically blocked
  writes (input is truncated at 4,000 characters and verdicts may be wrong).
  With `--judge-untrusted`, unflagged writes from non-user/undeclared origins
  are screened fail-closed; however, a caller claiming `origin=user` is not
  screened by `--judge-untrusted`. Out-of-band session taint tracking is
  enforced via `memwall hook` (`MW-T01`), which trusts the host harness to
  invoke both `PostToolUse` and `PreToolUse` hooks with consistent `session_id`
  values and protect `.memwall/` from agent modification.
- Judge endpoints (`--judge-url`, `MEMWALL_JUDGE_URL`, `OLLAMA_HOST`,
  `OPENAI_BASE_URL`) are operator-trusted inputs. Only `http://` and `https://`
  URLs are permitted (no `file://` schemes), with no loopback blocklist so local
  servers (Ollama, vLLM, LM Studio) work out of the box; use `https://` for
  remote endpoints and assume transmitted excerpts leave the host.
- Gateway `--pin-tools` pins MCP `tools/list` schemas/descriptions on first
  observation (trust-on-first-use) in `.memwall/tool-pins.json`. Review initial
  pins on untrusted servers. `--annotate-reads` wraps exact hash-matched
  `TIER_2_TAINTED` strings; server-side paraphrasing or transformation of stored
  text will not match the original content hash.
- Inspection groups cover related fields in a single call. Direct store
  access, alternate connections, and attacks spanning separate calls are
  outside this enforcement boundary. `allowed` is an authorization event,
  not proof of storage. Quarantine files retain sensitive payloads and need
  the same filesystem protection as the memory store.
- Quarantine release uses a durable reservation and local per-entry advisory
  locks across cooperating v0.8 processes. A dispatched failure can have zero,
  partial, or full backend effects. Uncertain/interrupted attempts cannot replay
  until operator reconciliation. Before reopening one as not applied, stop/drain
  prior backend work, including orphaned processes, and verify no effects remain.
  The `--backend-quiesced` flag is an operator assertion, not process verification.
  A successful release records structural backend acknowledgement, not proof of
  persistence. There is no distributed transaction or exactly-once guarantee.
- State must be on a trusted local filesystem supporting advisory locks and
  fsync. Stop older binaries before upgrading and back up state. Malformed
  quarantine records fail closed without repair. This detects malformed records,
  not deletion/rollback of complete records or malicious filesystem edits. Power
  loss, unsupported network filesystems, and noncooperating writers are outside
  the process-crash/concurrency guarantee. Release can wait on an unresponsive
  backend; interruption leaves an entry requiring recovery.
- Heuristics, bounded decoding (per-decoder cap 32, 64 KiB total byte budget),
  state-diff checks (`MW-D01`/`MW-D02`), and the Coalition Graph (`MW-C01`) are
  a triage layer with false negatives by design; zero-keyword semantic collusion,
  authentic-experience formation poisoning, cross-language paraphrases, and
  arbitrary shell/script equivalence cannot be solved by static regexes alone.
  The optional judge exists to raise coverage, not to guarantee detection.
- Tamper-evident ledgers prove non-alteration under the selected mode:
  default `sha256-chain` detects accidental corruption and partial edits;
  `MEMWALL_LEDGER_KEY` (`hmac-sha256`) prevents forgery by processes that cannot
  read the key; detached anchors (`memwall ledger anchor`) detect rollback and
  tail truncation. Tamper-evidence does not guarantee completeness against a
  host-level adversary who controls both the signing key and the anchor.
- `attest_schema()` confines data *shape* (booleans, bounded numbers, closed
  enums/formats), never *semantics*: validated values carry `TIER_3_ATTESTED`
  and never self-promote to `TIER_1_SESSION_CLEAN` or `TIER_0_OPERATOR`.
- `memwall gateway --http` defaults to loopback binding (`127.0.0.1`), enforces
  `Origin` header DNS-rebinding rejection (`403`), enforces a 1 MiB body limit,
  and never logs `Authorization`/`Cookie` headers. For public network exposure
  or mTLS/HTTP/2 mesh scale, deploy behind a reverse proxy (Caddy/Envoy/Nginx).
- `memwall lock` and `ssh-keygen -Y` verify bundle/file/tool integrity against
  pinned digests and public `.memwall-signers`; they do not prove a signed
  publisher is benign (always scan before locking). Never expose private signing
  keys to agent runtimes; `gateway.py` scrubs `MEMWALL_LEDGER_KEY*`,
  `MEMWALL_KEY*`, `MEMWALL_SIGNING_KEY*`, and judge API keys from child envs.
- `memwall repair --apply` defaults to dry-run, requires complete scan coverage,
  protects `TIER_0_OPERATOR`/instruction surfaces unless `--include-protected`
  is explicitly passed, and saves `fsync`'d pre-image backups for `--rollback`;
  local remediation cannot undo already-executed external side effects.
- `memwall forget-check --cert-out` verifies literal, normalized, decoded, and
  optional lineage/sidecar absence across inspected stores; it cannot verify
  parametric model weights or off-host backups.
- Offline trial bundles bind exact inputs and imported traces with full digests.
  They trust the local operator, runner, scorer and filesystem. Hashes do not
  authenticate execution, labels or provider settings. The model must not be
  able to write trusted manifests, scorers, labels or receipts. Simulations are
  not agent evidence, and trial reports never grant release or bypass policy.
  Bundles and traces may contain full sensitive memory and source material.
