---
name: memwall
description: >-
  Audit AI agent memory stores, coding-agent instructions, skills, MCP configs,
  and agent settings for memory/context poisoning (OWASP ASI06), hidden Unicode
  or encoded payloads, collusive Salami coalitions, semantic state-drift, and
  MCP tool schema widening. Use when scanning a repo before trusting it, gating
  a PR/commit diff, inspecting CLAUDE.md/AGENTS.md/SKILL.md/MEMORY.md/.mcp.json/
  .claude/settings.json, tracing poison clusters for cleanup, or wiring runtime
  hooks and Python SDK guards.
---

# Memwall - AI Agent Memory & Context Security

Use the `memwall` CLI (zero-dependency Python 3.9+ stdlib) to inspect, trace,
and guard persistent AI agent context before trusting, committing, or executing
it.

## Quick Commands

```bash
# 1. Audit a repository, cloned project, or memory directory (Pass 1 + Pass 1.5 behavioral + supply-chain)
memwall scan . --behavioral --check-supply-chain --fail-on high

# 2. Gate only changed files in a commit or PR (catches endpoint swaps MW-D01 & downgrades MW-D02)
memwall scan . --diff HEAD --fail-on high
memwall scan . --diff --cached --fail-on high
memwall scan . --diff main..HEAD --fail-on high

# 3. Trace connected poison fragments ("Salami" coalitions) & safely preview/apply surgical repair
memwall trace . --plan
memwall repair .                   # dry-run diff preview
memwall repair . --apply           # atomic backed-up remediation (rollback with --rollback <id>)

# 4. Pin & verify instructions, skill bundles, configs & MCP tool catalogs
memwall lock init
memwall lock verify --check-unpinned

# 5. Audit memory hygiene (leaked MW022 secrets, staleness, echo bloat, PII) & GDPR lineage erasure
memwall hygiene . --max-age 90
memwall forget-check ./agent-memory --subject "alice@corp.com" --trace-lineage --cert-out erasure.json

# 6. Verify ledgers, export compliance bundle, run doctor & adaptive mutation eval
memwall ledger verify --state-dir .memwall
memwall bundle export --state-dir .memwall --out evidence.tar.gz
memwall doctor
memwall eval --self-check --mutate
```

## One-Command Setup for Any AI Workflow

```bash
memwall init detect      # Auto-detect installed harnesses (.claude/.cursor/.gemini/.codex/.windsurf/.github)
memwall init claude      # Wire PreToolUse + PostToolUse taint hooks into .claude/settings.json
memwall init cursor      # Wire Cursor hooks into .cursor/hooks.json
memwall init gemini      # Wire Gemini CLI hooks into .gemini/settings.json
memwall init codex       # Wire Codex CLI hooks into .codex/hooks.json
memwall init copilot     # Wire GitHub Copilot hooks into .github/hooks/memwall.json
memwall init windsurf    # Wire Windsurf hooks into .windsurf/hooks.json
memwall init skill       # Install this portable SKILL.md into .agents/skills/memwall/SKILL.md
memwall init gha         # Add GitHub Actions SARIF workflow
memwall init gitlab-ci   # Add GitLab Code Quality workflow
memwall init pre-commit  # Add staged git diff pre-commit hook
memwall init ignore      # Create starter .memwallignore
```

## Exit Code Contract

- `0`: Complete inspection; no findings at or above `--fail-on`.
- `1`: Findings met or exceeded `--fail-on` - review every flagged record before continuing.
- `2`: Incomplete coverage, unreadable source, tampered state/ledger, or invalid command - treat as a blocker, never as clean.
