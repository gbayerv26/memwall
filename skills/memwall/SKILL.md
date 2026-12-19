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
# 1. Audit a repository, cloned project, or memory directory
memwall scan . --fail-on high

# 2. Gate only changed files in a commit or PR (catches endpoint swaps MW-D01 & downgrades MW-D02)
memwall scan . --diff HEAD --fail-on high
memwall scan . --diff --cached --fail-on high
memwall scan . --diff main..HEAD --fail-on high

# 3. Trace connected poison fragments ("Salami" coalitions) & generate a surgical repair plan
memwall trace . --plan

# 4. Optional semantic second opinion (local private Ollama, Gemini, OpenAI, or Anthropic)
memwall scan . --judge --judge-provider ollama --model llama3.2

# 5. Verify tamper-evident provenance/audit ledgers & run offline calibration battery
memwall ledger verify --state-dir .memwall
memwall eval --self-check
```

## One-Command Setup for Any AI Workflow

```bash
memwall init claude      # Wire PreToolUse + PostToolUse taint hooks into .claude/settings.json
memwall init skill       # Install this portable SKILL.md into .agents/skills/memwall/SKILL.md
memwall init gha         # Add GitHub Actions SARIF workflow
memwall init pre-commit  # Add staged git diff pre-commit hook
memwall init ignore      # Create starter .memwallignore
```

## Exit Code Contract

- `0`: Complete inspection; no findings at or above `--fail-on`.
- `1`: Findings met or exceeded `--fail-on` - review every flagged record before continuing.
- `2`: Incomplete coverage, unreadable source, tampered state/ledger, or invalid command - treat as a blocker, never as clean.
