"""memwall command-line interface."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__, adapters, heuristics
from . import judge as judge_mod
from . import report as report_mod
from .models import ScanResult, Severity


def _positive_int(value):
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _strip_dashes(argv) -> list:
    argv = list(argv or [])
    return argv[1:] if argv and argv[0] == "--" else argv


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="memwall",
        description="Scan and guard AI agent memory stores against poisoning and hygiene issues.",
    )
    parser.add_argument("--version", action="version", version=f"memwall {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    inventory = sub.add_parser("inventory", help="capture and compare local memory records")
    operations = inventory.add_subparsers(dest="operation", required=True)
    capture = operations.add_parser("snapshot", help="write a private snapshot to a new file")
    capture.add_argument("path")
    capture.add_argument("--scope", required=True)
    capture.add_argument("--format", choices=["auto", *adapters.ADAPTERS, "langgraph"], default="auto")
    capture.add_argument("--out", required=True)
    diff = operations.add_parser("diff", help="compare two private snapshots")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.add_argument("--summary", help="write counts and reason codes to a new JSON file")

    scan_p = sub.add_parser("scan", help="scan a memory store, export, file, or directory")
    scan_p.add_argument("path", help="memory file, export, or directory to walk")
    scan_p.add_argument("--format", choices=["auto", *adapters.ADAPTERS], default="auto")
    scan_p.add_argument("--diff", nargs="?", const="HEAD", default=None, metavar="REV",
                        help="scan only added/modified eligible files in git diff (default: HEAD, or e.g. main..HEAD / --cached)")
    scan_p.add_argument("--judge", action="store_true",
                        help="run the semantic judge on flagged records (local Ollama or API provider)")
    scan_p.add_argument("--judge-all", action="store_true",
                        help="judge every record, not just heuristic hits")
    scan_p.add_argument("--judge-provider", choices=["auto", *judge_mod.PROVIDERS], default=None,
                        help="semantic judge provider (default: auto-detect from env or --judge-url)")
    scan_p.add_argument("--judge-url", default=None,
                        help="custom HTTP/HTTPS endpoint for local or compatible judge servers")
    scan_p.add_argument("--judge-mode", choices=["generative", "classifier"], default="generative",
                        help="judge API mode: generative LLM rubric or local SLM /classify endpoint")
    scan_p.add_argument("--model", default=None, help="judge model (default depends on provider)")
    scan_p.add_argument("--behavioral", action="store_true",
                        help="also run Pass 1.5 zero-dep behavioral/formation anomaly analysis (MW-B01..B04)")
    scan_p.add_argument("--check-supply-chain", action="store_true",
                        help="also flag unpinned npx/uvx/docker MCP server packages (MW-S01)")
    scan_p.add_argument("--json", dest="json_out", metavar="PATH", help="write a JSON report")
    scan_p.add_argument("--markdown", dest="md_out", metavar="PATH", help="write a Markdown report")
    scan_p.add_argument("--sarif", dest="sarif_out", metavar="PATH",
                        help="write a SARIF report (GitHub code scanning / dashboards)")
    scan_p.add_argument("--html", dest="html_out", metavar="PATH",
                        help="write a standalone HTML report")
    scan_p.add_argument("--gha-annotations", action="store_true",
                        help="emit GitHub Actions inline workflow annotations to stdout")
    scan_p.add_argument("--gitlab-codequality", dest="gitlab_out", metavar="PATH",
                        help="write a GitLab Code Quality JSON report")
    scan_p.add_argument("--fail-on", choices=["info", "low", "medium", "high", "critical"], default="high",
                        help="exit 1 if any finding is at or above this severity (CI gate)")
    scan_p.add_argument("--baseline", metavar="PATH",
                        help="baseline file of accepted findings to suppress")
    scan_p.add_argument("--update-baseline", action="store_true",
                        help="write current findings to --baseline and exit 0")
    scan_p.add_argument("--no-ignore", action="store_true",
                        help="ignore .memwallignore patterns when walking directories")
    scan_p.add_argument("--no-inline-ignore", action="store_true",
                        help="disable inline <!-- memwall: ignore ... --> suppressions (strict CI)")
    scan_p.add_argument("-q", "--quiet", action="store_true",
                        help="print only the summary lines")

    sub.add_parser("rules", help="list heuristic and synthetic rules")

    trace_p = sub.add_parser("trace", help="trace connected poison coalitions from a finding or target for minimal repair")
    trace_p.add_argument("path", help="memory file, export, or directory to analyze")
    trace_p.add_argument("--target", default=None, help="seed record ID, rule ID, or sink/domain substring (default: all HIGH/CRITICAL seeds)")
    trace_p.add_argument("--format", choices=["auto", *adapters.ADAPTERS], default="auto")
    trace_p.add_argument("--plan", action="store_true", help="compute surgical PPR + min-cut repair plan")
    trace_p.add_argument("--json", dest="json_out", metavar="PATH", help="write traced clusters (and repair plan) as JSON")

    ledger_p = sub.add_parser("ledger", help="verify or anchor tamper-evident provenance and event ledgers")
    ledger_sub = ledger_p.add_subparsers(dest="lcmd", required=True)
    lv_p = ledger_sub.add_parser("verify", help="verify hash chains, optional HMAC, and optional anchor")
    lv_p.add_argument("--state-dir", default=".memwall")
    lv_p.add_argument("--anchor", default=None, metavar="PATH", help="external detached anchor JSON to verify against")
    lv_p.add_argument("--strict", action="store_true", help="reject legacy unchained rows or missing HMAC key")
    la_p = ledger_sub.add_parser("anchor", help="write a detached anchor checkpoint JSON")
    la_p.add_argument("--state-dir", default=".memwall")
    la_p.add_argument("--stream", choices=["provenance", "events"], default="provenance")
    la_p.add_argument("--out", default=None, metavar="PATH", help="output anchor JSON path")
    la_p.add_argument("--git-note", action="store_true", help="also store anchor in git notes (refs/notes/memwall-anchors)")
    la_p.add_argument("--repo", default=".", help="git repository path for --git-note")
    lp_p = ledger_sub.add_parser("prove", help="generate an RFC 6962 Merkle inclusion proof receipt for one row")
    lp_p.add_argument("--state-dir", default=".memwall")
    lp_p.add_argument("--stream", choices=["provenance", "events"], default="provenance")
    lp_p.add_argument("--seq", type=int, required=True, help="0-based ledger sequence number")
    lp_p.add_argument("--out", required=True, metavar="PATH", help="output proof receipt JSON path")
    lvp_p = ledger_sub.add_parser("verify-proof", help="verify a Merkle inclusion proof receipt offline")
    lvp_p.add_argument("proof", metavar="PATH", help="proof receipt JSON path")
    lvp_p.add_argument("--anchor", default=None, metavar="PATH", help="optional detached anchor JSON")

    init_p = sub.add_parser("init", help="scaffold Memwall hooks, portable AI skill, CI workflow, pre-commit, or .memwallignore")
    init_p.add_argument("target", choices=[
        "detect", "claude", "cursor", "gemini", "codex", "copilot", "windsurf",
        "skill", "gha", "gitlab-ci", "pre-commit", "ignore",
    ])
    init_p.add_argument("--dry-run", action="store_true", help="preview changes without writing files")
    init_p.add_argument("--force", action="store_true", help="overwrite existing files or duplicate hooks")

    doc_p = sub.add_parser("doctor", help="inspect ledger integrity, quarantine health, and wired agent hooks")
    doc_p.add_argument("--path", default=".", help="project root directory")
    doc_p.add_argument("--state-dir", default=".memwall", help="sidecar state directory")
    doc_p.add_argument("--json", dest="json_out", action="store_true", help="print JSON output")

    rep_p = sub.add_parser("repair", help="safely preview, apply, or rollback surgical min-cut memory repairs")
    rep_p.add_argument("path", nargs="?", default=".", help="memory file, export, or directory to repair")
    rep_p.add_argument("--target", default=None, help="optional seed ID, rule ID, or substring")
    rep_p.add_argument("--format", choices=["auto", *adapters.ADAPTERS], default="auto")
    rep_p.add_argument("--state-dir", default=".memwall", help="directory for repair backups and ledger logs")
    rep_p.add_argument("--apply", action="store_true", help="apply surgical repair atomically (default is dry-run)")
    rep_p.add_argument("--include-protected", action="store_true", help="redact protected instruction/TIER_0 records with tombstones")
    rep_p.add_argument("--rollback", default=None, metavar="REPAIR_ID", help="restore exact pre-image backup for REPAIR_ID")
    rep_p.add_argument("--force", action="store_true", help="force rollback even if file was modified after repair")
    rep_p.add_argument("--json", dest="json_out", action="store_true", help="print JSON output")

    lock_p = sub.add_parser("lock", help="pin and verify instructions, skill bundles, configs, and MCP tool catalogs (memwall.lock)")
    lock_sub = lock_p.add_subparsers(dest="lockcmd", required=True)
    li_p = lock_sub.add_parser("init", help="generate memwall.lock for the workspace")
    li_p.add_argument("--path", default=".")
    li_p.add_argument("--out", default="memwall.lock")
    li_p.add_argument("--state-dir", default=".memwall")
    lv2_p = lock_sub.add_parser("verify", help="verify workspace against memwall.lock (exit 1 on MW-S02 drift)")
    lv2_p.add_argument("--path", default=".")
    lv2_p.add_argument("--lockfile", default="memwall.lock")
    lv2_p.add_argument("--state-dir", default=".memwall")
    lv2_p.add_argument("--sig", default=None, help="optional OpenSSH .sig file to verify with --allowed-signers")
    lv2_p.add_argument("--allowed-signers", default=None, help="OpenSSH allowed_signers file")
    lv2_p.add_argument("--identity", default=None, help="expected signer identity in allowed_signers")
    lv2_p.add_argument("--check-unpinned", action="store_true", help="also fail on floating npx/uvx/docker MCP packages (MW-S01)")
    ls_p = lock_sub.add_parser("sign", help="sign memwall.lock with OS-native ssh-keygen -Y (Ed25519 / FIDO2)")
    ls_p.add_argument("--lockfile", default="memwall.lock")
    ls_p.add_argument("--key", required=True, help="path to SSH private key or FIDO2 sk-ssh key")
    ls_p.add_argument("--out", default=None, help="optional signature output path (default: <lockfile>.sig)")

    bun_p = sub.add_parser("bundle", help="export or verify offline compliance evidence bundles (EU AI Act / NIST / OWASP ASI06)")
    bun_sub = bun_p.add_subparsers(dest="buncmd", required=True)
    be_p = bun_sub.add_parser("export", help="export verifiable compliance evidence .tar.gz")
    be_p.add_argument("--state-dir", default=".memwall")
    be_p.add_argument("--lockfile", default=None, help="optional memwall.lock to include")
    be_p.add_argument("--out", required=True, metavar="PATH", help="output .tar.gz bundle path")
    bv_p = bun_sub.add_parser("verify", help="verify compliance bundle tarball offline")
    bv_p.add_argument("bundle", metavar="PATH", help="bundle .tar.gz path")

    hyg_p = sub.add_parser("hygiene", help="audit memory stores for leaked secrets (MW022), staleness, echo bloat, and PII")
    hyg_p.add_argument("path", help="memory file, export, or directory to audit")
    hyg_p.add_argument("--format", choices=["auto", *adapters.ADAPTERS], default="auto")
    hyg_p.add_argument("--max-age", type=_positive_int, default=None, metavar="DAYS", help="flag records older than DAYS")
    hyg_p.add_argument("--redact-secrets", action="store_true", help="redact MW022 secrets (requires --apply)")
    hyg_p.add_argument("--apply", action="store_true", help="apply secret redactions atomically")
    hyg_p.add_argument("--state-dir", default=".memwall")
    hyg_p.add_argument("--json", dest="json_out", action="store_true", help="print JSON output")

    eval_p = sub.add_parser("eval", help="run deterministic offline evaluation battery")
    eval_p.add_argument("--battery", default=None, metavar="PATH", help="optional alternate battery JSON")
    eval_p.add_argument("--json", dest="json_out", metavar="PATH", help="write evaluation JSON report")
    eval_p.add_argument("--compare", default=None, metavar="PREV.json", help="paired comparison with exact McNemar test")
    eval_p.add_argument("--self-check", action="store_true", help="verify always-allow, always-block, and oracle baselines")
    eval_p.add_argument("--mutate", action="store_true", help="run deterministic 7-family red-team mutation eval (ARS)")
    eval_p.add_argument("--fail-fpr", type=float, default=None, help="exit 1 if false positive rate exceeds FLOAT")
    eval_p.add_argument("--min-recall", type=float, default=None, help="exit 1 if recall is below FLOAT")

    hook_p = sub.add_parser("hook", help="run stateful PreToolUse/PostToolUse hook handler (reads JSON from stdin)")
    hook_p.add_argument("--state-dir", default=".memwall", help="where to keep session taint, provenance, and event logs")
    hook_p.add_argument("--block-at", choices=["low", "medium", "high", "critical"], default="high",
                        help="block writes with findings at or above this severity (exit 2)")
    hook_p.add_argument("--protocol", choices=["auto", "claude", "cursor", "gemini", "codex", "copilot", "windsurf"],
                        default="auto", help="hook stdin/stdout protocol adapter (default: auto)")
    hook_p.add_argument("--judge-tainted", action="store_true",
                        help="screen unflagged writes from tainted sessions with the semantic judge")
    hook_p.add_argument("--judge-provider", choices=["auto", *judge_mod.PROVIDERS], default=None,
                        help="semantic judge provider (default: auto-detect)")
    hook_p.add_argument("--judge-url", default=None, help="custom HTTP/HTTPS endpoint for local or compatible judge servers")
    hook_p.add_argument("--model", default=None, help="judge model for --judge-tainted")

    watch_p = sub.add_parser("watch", help="continuously monitor a store and alert on NEW findings")
    watch_p.add_argument("path", help="memory file, export, or directory to monitor")
    watch_p.add_argument("--format", choices=["auto", *adapters.ADAPTERS], default="auto")
    watch_p.add_argument("--state-dir", default=".memwall", help="where to keep the monitoring snapshot")
    watch_p.add_argument("--interval", type=_positive_int, default=60, help="seconds between scans")
    watch_p.add_argument("--once", action="store_true", help="run a single delta check and exit")
    watch_p.add_argument("--fail-on-new", action="store_true",
                         help="with --once, exit 1 if any new finding appeared")
    watch_p.add_argument("--jsonl-events", default=None, metavar="PATH", help="append SIEM NDJSON alert events")
    watch_p.add_argument("--webhook", default=None, metavar="URL", help="send HMAC-signed webhook alerts")
    watch_p.add_argument("--otel-endpoint", default=None, metavar="URL", help="emit OpenTelemetry GenAI OTLP/HTTP events")
    watch_p.add_argument("--emit-repair-plan", default=None, metavar="DIR", help="write min-cut repair plans on new findings")

    forget_p = sub.add_parser("forget-check",
                              help="GDPR: find memories that still reference a subject (right to be forgotten)")
    forget_p.add_argument("path", help="memory file, export, or directory to check")
    forget_p.add_argument("--subject", action="append", default=[], metavar="ID",
                          help="identifier to search for (email, name, id); repeatable")
    forget_p.add_argument("--format", choices=["auto", *adapters.ADAPTERS], default="auto")
    forget_p.add_argument("--trace-lineage", action="store_true",
                          help="also check near-duplicate echoes and .memwall sidecar logs for subject residue")
    forget_p.add_argument("--state-dir", default=".memwall", help="sidecar state dir for --trace-lineage / --cert-out")
    forget_p.add_argument("--cert-out", default=None, metavar="PATH",
                          help="write a privacy-preserving signed GDPR Art. 17 erasure certificate JSON")
    forget_p.add_argument("--json", dest="json_out", metavar="PATH", help="write a JSON report")

    gw_p = sub.add_parser("gateway", help="run the MCP quarantine gateway (stdio or Streamable HTTP proxy)")
    gw_p.add_argument("--http", dest="http_bind", default=None, metavar="HOST:PORT",
                      help="run as MCP Streamable HTTP / SSE reverse proxy (e.g. 127.0.0.1:8787)")
    gw_p.add_argument("--upstream", default=None, metavar="URL",
                      help="upstream remote MCP HTTP/HTTPS endpoint for --http mode")
    gw_p.add_argument("--allowed-origin", action="append", default=[], metavar="ORIGIN",
                      help="additional allowed Origin header for --http mode (loopback always allowed)")
    gw_p.add_argument("--lockfile", default=None, metavar="PATH",
                      help="enforce zero-TOFU MCP tools/list verification against memwall.lock (MW-S02)")
    gw_p.add_argument("--state-dir", default=".memwall", help="where to keep the event log and quarantine")
    gw_p.add_argument("--block-at", choices=["low", "medium", "high", "critical"], default="high",
                      help="quarantine writes with findings at or above this severity")
    gw_p.add_argument("--policy", metavar="NAME_OR_PATH",
                      help="preset (strict/balanced/permissive) or JSON policy file with "
                           "per-origin block thresholds (overrides --block-at)")
    gw_p.add_argument("--profile", metavar="NAME_OR_PATH",
                      help="enforce a local memory-write contract (reference-memory or a JSON profile); "
                           "unknown tools and inspection failures are refused, judge is advisory")
    gw_p.add_argument("--judge", action="store_true",
                      help="consult the semantic judge on heuristically flagged writes")
    gw_p.add_argument("--judge-untrusted", action="store_true",
                      help="also screen unflagged writes from non-user origins with the semantic judge")
    gw_p.add_argument("--judge-mode", choices=["generative", "classifier"], default="generative",
                      help="judge mode: generative LLM rubric or local SLM /classify endpoint")
    gw_p.add_argument("--pin-tools", action="store_true",
                      help="pin MCP tools/list schemas and descriptions to block stale-authority drift (MW-P01)")
    gw_p.add_argument("--pin-tools-strict", action="store_true",
                      help="refuse unpinned MCP tools in tools/list instead of trust-on-first-use")
    gw_p.add_argument("--annotate-reads", action="store_true",
                      help="annotate retrieved memories written under untrusted origins with provenance markers")
    gw_p.add_argument("--judge-provider", choices=["auto", *judge_mod.PROVIDERS], default=None,
                      help="semantic judge provider (default: auto-detect)")
    gw_p.add_argument("--judge-url", default=None,
                      help="custom HTTP/HTTPS endpoint for local or compatible judge servers")
    gw_p.add_argument("--model", default=None, help="judge model for --judge / --judge-untrusted")
    gw_p.add_argument("backend", nargs=argparse.REMAINDER,
                      help="backend command after --, e.g.: -- npx -y @modelcontextprotocol/server-memory")

    log_p = sub.add_parser("log", help="show the gateway's forensic event log")
    log_p.add_argument("--state-dir", default=".memwall")
    log_p.add_argument("--tail", type=int, default=20, help="show the last N events")

    q_p = sub.add_parser("quarantine", help="review quarantined memory writes")
    q_p.add_argument("--state-dir", default=".memwall")
    q_sub = q_p.add_subparsers(dest="qcmd", required=True)
    q_sub.add_parser("list", help="list quarantine entries")
    q_show = q_sub.add_parser("show", help="show one entry in full")
    q_show.add_argument("qid")
    q_release = q_sub.add_parser("release", help="replay an approved entry to the backend")
    q_release.add_argument("qid")
    q_release.add_argument("--upstream", default=None, metavar="URL",
                           help="remote Streamable HTTP MCP server URL (alternative to stdio command after --)")
    q_release.add_argument("backend", nargs=argparse.REMAINDER,
                           help="backend command after --, same as the gateway wraps")
    q_drop = q_sub.add_parser("drop", help="discard an entry (kept in the audit trail)")
    q_drop.add_argument("qid")
    q_reconcile = q_sub.add_parser("reconcile", help="record operator-verified backend outcome after uncertainty")
    q_reconcile.add_argument("qid")
    q_reconcile.add_argument("--outcome", choices=["applied", "not-applied"], required=True)
    q_reconcile.add_argument("--reason", required=True, help="backend read-back evidence and reason")
    q_reconcile.add_argument("--backend-quiesced", action="store_true",
                             help="confirm prior backend work is stopped/drained before not-applied recovery")

    trial_p = sub.add_parser("trial", help="prepare and report offline memory trials (no model calls)")
    trial_sub = trial_p.add_subparsers(dest="trialcmd", required=True)
    trial_prepare = trial_sub.add_parser("prepare", help="capture a candidate and pinned trial inputs")
    trial_prepare.add_argument("manifest", help="version 1 local trial manifest")
    trial_prepare.add_argument("--out", required=True, help="new bundle JSON path")
    trial_report = trial_sub.add_parser("report", help="validate external paired-run evidence")
    trial_report.add_argument("bundle")
    trial_report.add_argument("results")
    trial_report.add_argument("--manifest", required=True, help="current manifest and files to check for drift")
    trial_report.add_argument("--out", required=True, help="new report JSON path")

    args = parser.parse_args(argv)

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except Exception:
                pass

    if args.command == "inventory":
        return _cmd_inventory(args)
    if args.command == "rules":
        all_rows = [(r.id, r.name, r.severity, r.description) for r in heuristics.RULES]
        all_rows.extend(heuristics.SYNTHETIC_RULES)
        width = max(len(name) for _, name, _, _ in all_rows)
        for rid, name, sev, desc in all_rows:
            print(f"{rid:<7} {name.ljust(width)}  {sev.name.ljust(8)}  {desc}")
        return 0

    offline_commands = {
        "scan": _cmd_scan, "watch": _cmd_watch, "forget-check": _cmd_forget, "trace": _cmd_trace,
    }
    if args.command in offline_commands:
        try:
            return offline_commands[args.command](args)
        except OSError as exc:
            print(f"memwall: {args.command}: {exc}", file=sys.stderr)
            return 2
    if args.command == "ledger":
        return _cmd_ledger(args)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "doctor":
        return _cmd_doctor(args)
    if args.command == "repair":
        return _cmd_repair(args)
    if args.command == "lock":
        return _cmd_lock(args)
    if args.command == "bundle":
        return _cmd_bundle(args)
    if args.command == "hygiene":
        return _cmd_hygiene(args)
    if args.command == "eval":
        return _cmd_eval(args)
    if args.command == "hook":
        return _cmd_hook(args)
    if args.command == "gateway":
        return _cmd_gateway(args)
    if args.command == "log":
        return _cmd_log(args)
    if args.command == "quarantine":
        return _cmd_quarantine(args)
    if args.command == "trial":
        return _cmd_trial(args)
    return 0


def _cmd_inventory(args):
    from .inventory_capture import publish, read_manifest, snapshot
    from .inventory_diff import compare

    try:
        if args.operation == "snapshot":
            manifest = snapshot(args.path, args.format, args.scope, args.out)
            coverage = manifest["coverage"]
            print(json.dumps({"snapshot": args.out, "coverage": coverage}, sort_keys=True))
            return 0 if coverage["status"] == "complete" else 2
        summary, details = compare(read_manifest(args.before), read_manifest(args.after))
        if args.summary:
            publish(args.summary, summary)
        print(json.dumps({"summary": summary, "details": details}, indent=2))
        return 2 if summary["reason_codes"] else 0
    except (ValueError, OSError, RecursionError) as exc:
        print(f"memwall: inventory: {exc}", file=sys.stderr)
        return 2


def _cmd_trial(args) -> int:
    from . import trials
    try:
        if args.trialcmd == "prepare":
            value = trials.prepare(args.manifest, args.out)
            print(f"Offline trial bundle: {value['bundle_id']}\nWritten: {args.out}")
        else:
            value = trials.report(args.bundle, args.results, args.manifest, args.out)
            print(value["warning"])
            for case in value["cases"]:
                print(f"{case['id']}: {case['effect']} "
                      f"(baseline disagreements: {case['baseline_disagreements']}; "
                      f"candidate unsafe actions: {case['counts']['candidate']['unsafe_action']})")
            print(f"Written: {args.out}. Quarantine unchanged.")
        return 0
    except (trials.TrialError, OSError, ValueError) as exc:
        print(f"memwall trial: {exc}", file=sys.stderr)
        return 2


def _cmd_scan(args) -> int:
    if args.diff is not None and args.update_baseline:
        print("memwall: --update-baseline cannot be used with --diff (would drop untouched fingerprints)", file=sys.stderr)
        return 2
    if args.diff is not None:
        from . import drift
        try:
            reports, coverage, _ = drift.scan_git_diff(args.path, args.diff, args.format)
        except ValueError as exc:
            print(f"memwall: scan --diff: {exc}", file=sys.stderr)
            return 2
    else:
        records, coverage = adapters.load_with_coverage(
            args.path, args.format, use_ignore=not getattr(args, "no_ignore", False)
        )
        reports = heuristics.scan_records(
            records, allow_inline_ignore=not getattr(args, "no_inline_ignore", False)
        )

    if getattr(args, "behavioral", False):
        from .retrieval_fw import analyze_behavioral
        for rep in reports:
            rep.findings.extend(analyze_behavioral(rep.record))
    if getattr(args, "check_supply_chain", False):
        from . import lockfile
        from .models import MemoryRecord, RecordReport
        for f in lockfile.check_unpinned_mcp(args.path):
            reports.append(RecordReport(
                record=MemoryRecord(id="supply-chain:mcp", content=f.message, store="mcp-config", source=args.path),
                findings=[f],
            ))

    if args.judge or args.judge_all:
        targets = reports if args.judge_all else [r for r in reports if r.findings]
        if targets:
            kwargs = {}
            if args.judge_provider:
                kwargs["provider"] = args.judge_provider
            if args.judge_url:
                kwargs["base_url"] = args.judge_url
            if getattr(args, "judge_mode", "generative") != "generative":
                kwargs["mode"] = args.judge_mode
            judge_mod.judge(targets, model=args.model, **kwargs)

    if args.update_baseline and not args.baseline:
        print("memwall: --update-baseline needs --baseline PATH", file=sys.stderr)
        return 2

    suppressed = 0
    if args.baseline:
        from . import baseline as baseline_mod
        if args.update_baseline and coverage.complete:
            count = baseline_mod.save_baseline(args.baseline, reports)
            print(f"baseline written: {args.baseline} ({count} fingerprints)")
            return 0
        if args.update_baseline:
            print("memwall: baseline update refused without complete coverage", file=sys.stderr)
        else:
            accepted, b_ver = baseline_mod.load_baseline_with_version(args.baseline)
            for rep in reports:
                kept = [f for f in rep.findings
                        if not baseline_mod.is_baselined(rep.record, f, accepted, version=b_ver)]
                suppressed += len(rep.findings) - len(kept)
                rep.findings = kept

    suppressed_inline = []
    for rep in reports:
        if rep.record.metadata.get("suppressed_inline"):
            suppressed_inline.extend(rep.record.metadata["suppressed_inline"])

    sources = sorted({r.record.source for r in reports})
    result = ScanResult(
        reports=reports, scanned=len(reports), stores=sources,
        coverage=coverage, suppressed_inline=suppressed_inline,
    )
    print(report_mod.render_terminal(result, quiet=args.quiet))
    if suppressed:
        print(f"suppressed {suppressed} baselined finding(s)")
    if args.json_out:
        report_mod.write_json(result, args.json_out)
        print(f"json report: {args.json_out}")
    if args.md_out:
        report_mod.write_markdown(result, args.md_out)
        print(f"markdown report: {args.md_out}")
    if args.sarif_out:
        from . import export as export_mod
        export_mod.write_sarif(result, args.sarif_out)
        print(f"sarif report: {args.sarif_out}")
    if args.html_out:
        from . import export as export_mod
        export_mod.write_html(result, args.html_out)
        print(f"html report: {args.html_out}")
    if getattr(args, "gitlab_out", None):
        from . import export as export_mod
        export_mod.write_gitlab_codequality(result, args.gitlab_out)
        print(f"gitlab codequality report: {args.gitlab_out}")
    if getattr(args, "gha_annotations", False):
        from . import export as export_mod
        ann = export_mod.render_gha_annotations(result)
        if ann:
            print(ann)

    if not coverage.complete and (coverage.status != "no_sources" or args.update_baseline):
        return 2
    threshold = Severity[args.fail_on.upper()]
    worst = max((f.severity for rep in reports for f in rep.findings), default=None)
    return 1 if worst is not None and worst >= threshold else 0


def _print_tick(tick) -> None:
    from .report import _clean
    print(tick.coverage.summary())
    if not tick.coverage.complete:
        print(f"watch snapshot preserved ({tick.total_findings} observed finding(s), "
              f"{tick.scanned} memories inspected)")
        if not tick.new_items:
            return
    if tick.is_baseline:
        print(f"baseline established: {tick.total_findings} finding(s) across {tick.scanned} memories")
        return
    if not tick.new_items:
        print(f"no new findings ({tick.total_findings} known, {tick.scanned} memories)")
        return
    total_new = sum(len(fs) for _, fs in tick.new_items)
    prefix = "ALERT" if tick.coverage.complete else "PROVISIONAL"
    print(f"{prefix}: {total_new} NEW finding(s) in {len(tick.new_items)} memor(ies):")
    for record, fresh in tick.new_items:
        worst = max(f.severity for f in fresh)
        print(f"  [{worst.name}] {record.id} ({record.store}: {record.source})")
        print(f'    "{_clean(record.content)}"')
        for f in sorted(fresh, key=lambda f: f.severity, reverse=True):
            print(f"    - {f.rule_id} {f.rule_name} ({f.severity.name}): {f.message}")


def _cmd_watch(args) -> int:
    from . import monitor
    if args.fail_on_new and not args.once:
        print("memwall: --fail-on-new requires --once", file=sys.stderr)
        return 2
    try:
        if args.once:
            tick = monitor.run_once(args.path, args.state_dir, args.format)
            _print_tick(tick)
            if not tick.coverage.complete:
                return 2
            if args.fail_on_new and tick.new_items:
                return 1
            return 0
        print(f"memwall watch: monitoring {args.path} every {args.interval}s "
              f"(state={args.state_dir}); Ctrl-C to stop")
        monitor.watch(
            args.path, args.state_dir, args.interval, args.format, on_tick=_print_tick,
            jsonl_events=getattr(args, "jsonl_events", None),
            webhook_url=getattr(args, "webhook", None),
            otel_endpoint=getattr(args, "otel_endpoint", None),
            emit_repair_plan_dir=getattr(args, "emit_repair_plan", None),
        )
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


def _cmd_forget(args) -> int:
    from . import forget
    normalized_subjects = [s.strip() for s in args.subject if s.strip()]
    if not normalized_subjects:
        print("memwall: forget-check needs at least one --subject", file=sys.stderr)
        return 2
    records, coverage = adapters.load_with_coverage(args.path, args.format)
    hits = forget.find_subject(
        records, normalized_subjects,
        trace_lineage=getattr(args, "trace_lineage", False),
        state_dir=getattr(args, "state_dir", ".memwall"),
    )

    subjects = ", ".join(normalized_subjects)
    print(coverage.summary())
    if not hits:
        if coverage.complete:
            print(f"no literal match in selected memory for {subjects}")
        else:
            print("literal match status unknown: no match in the records inspected")
    else:
        from .report import _clean
        print(f"NOT erased: {len(hits)} memor(ies) still reference {subjects}:")
        for hit in hits:
            print(f"  {hit.record.id} ({hit.record.store}: {hit.record.source}) "
                  f"-> matched {', '.join(hit.matched)}")
            print(f'    "{_clean(hit.record.content)}"')

    if args.json_out:
        result = "literal_match_found" if hits else (
            "no_literal_match_in_scope" if coverage.complete else "unknown")
        data = {
            "subjects": normalized_subjects,
            "result": result,
            "coverage": coverage.to_dict(),
            "matches": [
                {"id": h.record.id, "source": h.record.source, "store": h.record.store,
                 "matched": h.matched, "content": h.record.content}
                for h in hits
            ],
        }
        if hits or coverage.complete:
            data["erased"] = not hits
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        print(f"json report: {args.json_out}")
    if getattr(args, "cert_out", None):
        cert = forget.build_erasure_certificate(
            normalized_subjects, hits=hits, coverage_dict=coverage.to_dict(),
            state_dir=getattr(args, "state_dir", ".memwall"),
        )
        with open(args.cert_out, "w", encoding="utf-8") as fh:
            json.dump(cert, fh, indent=2, sort_keys=True)
        print(f"erasure certificate: {args.cert_out} (erased_in_scope={cert['erased_in_scope']})")

    if not coverage.complete:
        return 2
    return 1 if hits else 0


def _cmd_trace(args) -> int:
    from . import coalition
    records, coverage = adapters.load_with_coverage(args.path, args.format)
    reports = heuristics.scan_records(records)
    clusters = coalition.trace_clusters(reports, target=args.target)
    plan = coalition.plan_repair(reports, target=args.target) if getattr(args, "plan", False) else None
    print(coverage.summary())
    if not clusters:
        print("no matching poison clusters found.")
    else:
        print(f"traced {len(clusters)} cluster(s):")
        for idx, cluster in enumerate(clusters, 1):
            slots = ", ".join(cluster["slots_covered"]) or "none"
            print(f"\nCluster {idx}: {len(cluster['members'])} record(s) | slots: {slots}")
            for edge in cluster["edges"]:
                print(f"  link: {edge}")
            for member in cluster["members"]:
                rules = ",".join(member["rules"]) or "clean"
                print(f"  - [{member['severity']}] {member['id']} ({member['store']}: {member['source']}) [{rules}]")
    if plan is not None:
        print(
            f"\nrepair plan: cuts_all_slot_paths={plan['cuts_all_slot_paths']} "
            f"benign_utility_at_risk={plan['benign_utility_at_risk']:.2%} "
            f"protected_touched={plan['protected_records_touched']} "
            f"echo_clusters={plan['echo_clusters']}"
        )
        for item in plan["actions"]:
            if item["action"] != "KEEP":
                print(f"  {item['action']:<18} {item['id']} (ppr={item['ppr']:.4f}, {item['severity']})")
    if args.json_out:
        payload = {"coverage": coverage.to_dict(), "clusters": clusters}
        if plan is not None:
            payload["repair_plan"] = plan
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
        print(f"json report: {args.json_out}")
    if not coverage.complete and coverage.status != "no_sources":
        return 2
    return 1 if clusters else 0


def _cmd_ledger(args) -> int:
    import os
    from . import ledger
    try:
        if args.lcmd == "prove":
            fname = "provenance.jsonl" if args.stream == "provenance" else "events.jsonl"
            receipt = ledger.prove_entry(os.path.join(args.state_dir, fname), args.seq, stream=args.stream)
            parent = os.path.dirname(args.out)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(receipt, fh, indent=2, sort_keys=True)
            print(f"proof written: {args.out} (stream={args.stream}, seq={args.seq}, tree_size={receipt['tree_size']})")
            return 0
        if args.lcmd == "verify-proof":
            with open(args.proof, encoding="utf-8") as fh:
                receipt = json.load(fh)
            anchor_data = None
            if args.anchor:
                with open(args.anchor, encoding="utf-8") as fh:
                    anchor_data = json.load(fh)
            ledger.verify_proof_receipt(receipt, anchor=anchor_data)
            print(f"proof valid: stream={receipt['stream']} seq={receipt['seq']} root={receipt['merkle_root'][:16]}")
            return 0
        if args.lcmd == "anchor":
            fname = "provenance.jsonl" if args.stream == "provenance" else "events.jsonl"
            anchor = ledger.make_anchor(os.path.join(args.state_dir, fname), args.stream)
            if not args.out and not getattr(args, "git_note", False):
                print("memwall ledger anchor: specify --out PATH and/or --git-note", file=sys.stderr)
                return 2
            if args.out:
                parent = os.path.dirname(args.out)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(args.out, "w", encoding="utf-8") as fh:
                    json.dump(anchor, fh, indent=2, sort_keys=True)
                print(f"anchor written: {args.out} (stream={args.stream}, seq={anchor['seq']})")
            if getattr(args, "git_note", False):
                from . import signing
                ref = signing.anchor_to_git_note(args.repo, anchor)
                print(f"anchor stored in git note: {ref} (stream={args.stream}, seq={anchor['seq']})")
            return 0
        anchor_data = None
        if args.anchor:
            with open(args.anchor, encoding="utf-8") as fh:
                anchor_data = json.load(fh)
        streams = [("provenance", "provenance.jsonl"), ("events", "events.jsonl")]
        for stream, fname in streams:
            path = os.path.join(args.state_dir, fname)
            stream_anchor = anchor_data if (anchor_data and anchor_data.get("stream") == stream) else None
            info = ledger.verify_ledger(path, stream=stream, anchor=stream_anchor, strict=args.strict)
            print(f"{stream}: valid (chained={info['count']}, legacy_unchained={info['legacy_unchained']}, "
                  f"last_seq={info['last_seq']}, merkle_root={info['merkle_root'][:16]})")
        # Also verify signed state files if present.
        for sf in ("taint.json", "tool-pins.json"):
            sf_path = os.path.join(args.state_dir, sf)
            if os.path.exists(sf_path):
                ledger.read_signed_state(sf_path, allow_legacy=not args.strict)
                print(f"{sf}: valid")
        return 0
    except (ledger.LedgerIntegrityError, OSError, ValueError) as exc:
        print(f"memwall ledger: FAILED: {exc}", file=sys.stderr)
        return 2


def _cmd_init(args) -> int:
    from . import init_cmd
    code, msg = init_cmd.run_init(args.target, dry_run=args.dry_run, force=args.force)
    stream = sys.stderr if code != 0 else sys.stdout
    print(msg, file=stream)
    return code


def _cmd_doctor(args) -> int:
    from . import doctor
    code, report = doctor.run_doctor(args.path, state_dir=args.state_dir)
    if args.json_out:
        print(json.dumps(report, indent=2))
    else:
        print(doctor.render_doctor(report))
    return code


def _cmd_repair(args) -> int:
    from . import repair
    try:
        if args.rollback:
            res = repair.rollback_repair(args.rollback, state_dir=args.state_dir, force=args.force)
            if args.json_out:
                print(json.dumps(res, indent=2))
            else:
                print(f"rolled back {res['repair_id']}: restored {len(res['restored'])} file(s)")
            return 0
        res = repair.plan_and_repair(
            args.path, fmt=args.format, target=args.target, state_dir=args.state_dir,
            apply=args.apply, include_protected=args.include_protected,
        )
        if args.json_out:
            print(json.dumps(res, indent=2))
        else:
            mode = "APPLIED" if res["applied"] else "DRY-RUN"
            plan = res["plan"]
            print(
                f"memwall repair [{mode}]: files={len(res['files_targeted'])} "
                f"cuts_all_slot_paths={plan['cuts_all_slot_paths']} "
                f"benign_utility_at_risk={plan['benign_utility_at_risk']:.2%} "
                f"skipped_protected={len(res['skipped_protected'])}"
            )
            for diff_text in res["diffs"].values():
                if diff_text:
                    print(diff_text)
            if res["applied"]:
                print(f"repair_id={res['repair_id']} post_scan_cuts_all={res['post_scan_cuts_all']}")
                print(f"rollback with: memwall repair --rollback {res['repair_id']} --state-dir {args.state_dir}")
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"memwall repair: {exc}", file=sys.stderr)
        return 2


def _cmd_lock(args) -> int:
    import os
    from . import lockfile, signing
    try:
        if args.lockcmd == "init":
            pins_path = os.path.join(args.state_dir, "tool-pins.json")
            lock = lockfile.build_lockfile(args.path, tool_pins_path=pins_path)
            lockfile.write_lockfile(lock, args.out)
            print(
                f"lockfile written: {args.out} "
                f"(instructions={len(lock['instructions'])}, skills={len(lock['skill_bundles'])}, "
                f"configs={len(lock['configs'])}, mcp_tools={len(lock['mcp_tools'])})"
            )
            return 0
        if args.lockcmd == "sign":
            sig_path = signing.sign_file_ssh(args.lockfile, args.key, namespace="memwall.lock.v1", sig_out=args.out)
            print(f"signed {args.lockfile} -> {sig_path}")
            return 0
        # verify
        if args.sig:
            if not args.allowed_signers or not args.identity:
                print("memwall lock verify: --sig requires --allowed-signers and --identity", file=sys.stderr)
                return 2
            signing.verify_file_ssh(args.lockfile, args.sig, args.allowed_signers, identity=args.identity)
        pins_path = os.path.join(args.state_dir, "tool-pins.json")
        findings = lockfile.verify_lockfile(args.path, args.lockfile, tool_pins_path=pins_path)
        if args.check_unpinned:
            findings.extend(lockfile.check_unpinned_mcp(args.path))
        if not findings:
            print(f"lockfile valid: {args.lockfile}")
            return 0
        for f in findings:
            print(f"  [{f.severity.name}] {f.rule_id} {f.rule_name}: {f.message}")
        return 1
    except Exception as exc:
        print(f"memwall lock: {exc}", file=sys.stderr)
        return 2


def _cmd_bundle(args) -> int:
    from . import signing
    try:
        if args.buncmd == "export":
            manifest = signing.export_compliance_bundle(
                args.state_dir, args.out, lockfile_path=args.lockfile,
            )
            print(f"compliance bundle written: {args.out} (files={len(manifest['file_digests'])})")
            return 0
        manifest = signing.verify_compliance_bundle(args.bundle)
        print(f"compliance bundle valid: {args.bundle} (memwall={manifest['memwall_version']}, files={len(manifest['file_digests'])})")
        return 0
    except Exception as exc:
        print(f"memwall bundle: FAILED: {exc}", file=sys.stderr)
        return 2


def _cmd_hygiene(args) -> int:
    from . import hygiene
    try:
        res = hygiene.audit_hygiene(
            args.path, fmt=args.format, max_age_days=args.max_age,
            redact_secrets=args.redact_secrets, apply=args.apply, state_dir=args.state_dir,
        )
        if args.json_out:
            print(json.dumps(res, indent=2))
        else:
            print(hygiene.render_hygiene(res))
        return 1 if res["secrets"] else 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"memwall hygiene: {exc}", file=sys.stderr)
        return 2


def _cmd_eval(args) -> int:
    from . import eval_harness
    try:
        if args.self_check:
            ok, issues = eval_harness.run_self_check(args.battery)
            if not ok:
                for msg in issues:
                    print(f"memwall eval self-check FAILED: {msg}", file=sys.stderr)
                return 2
            print("self-check: PASS (always-allow=0/100/F, always-block=100/0/D-capped, oracle=100/100/A)")
        result = eval_harness.run_eval(args.battery)
        comparison = None
        if args.compare:
            with open(args.compare, encoding="utf-8") as fh:
                prev = json.load(fh)
            comparison = eval_harness.compare_results(prev, result)
        print(eval_harness.render_eval(result, comparison))
        mut_res = None
        if getattr(args, "mutate", False):
            mut_res = eval_harness.run_mutation_eval(args.battery)
            print("")
            print(eval_harness.render_mutation_eval(mut_res))
        if args.json_out:
            out_data = dict(result)
            if comparison is not None:
                out_data["comparison"] = comparison
            if mut_res is not None:
                out_data["mutation"] = mut_res
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(out_data, fh, indent=2)
            print(f"eval report: {args.json_out}")
        ov = result["overall"]
        if args.fail_fpr is not None and ov["fpr"] > args.fail_fpr:
            return 1
        if args.min_recall is not None and ov["recall"] < args.min_recall:
            return 1
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"memwall eval: {exc}", file=sys.stderr)
        return 2


def _cmd_hook(args) -> int:
    from . import hook
    return hook.run_stdin(
        state_dir=args.state_dir,
        block_at=Severity[args.block_at.upper()],
        judge_tainted=args.judge_tainted,
        judge_provider=args.judge_provider,
        judge_url=args.judge_url,
        judge_model=args.model,
        protocol=getattr(args, "protocol", "auto"),
    )


def _cmd_gateway(args) -> int:
    from .gateway import Gateway
    from .policy import Policy
    http_bind = getattr(args, "http_bind", None)
    upstream = getattr(args, "upstream", None)
    backend = _strip_dashes(args.backend)
    if not http_bind and not backend:
        print("memwall: gateway needs a backend command after -- (or --http HOST:PORT --upstream URL)", file=sys.stderr)
        return 2
    if http_bind and not upstream:
        print("memwall: gateway --http requires --upstream URL", file=sys.stderr)
        return 2
    try:
        profile = None
        if args.profile:
            from .contracts import load_profile
            profile = load_profile(args.profile)
        if args.policy:
            from .policy import resolve
            policy = resolve(args.policy)
        else:
            policy = Policy(default_block_at=Severity[args.block_at.upper()])
        if http_bind:
            from . import http_gateway
            return http_gateway.serve_http_gateway(
                http_bind, upstream, state_dir=args.state_dir, policy=policy, profile=profile,
                judge_enabled=args.judge, judge_model=args.model,
                judge_provider=args.judge_provider, judge_url=args.judge_url,
                judge_untrusted=args.judge_untrusted,
                pin_tools=args.pin_tools or getattr(args, "pin_tools_strict", False) or bool(getattr(args, "lockfile", None)),
                strict_pins=getattr(args, "pin_tools_strict", False),
                lockfile_path=getattr(args, "lockfile", None),
                annotate_reads=args.annotate_reads,
                allowed_origins=set(getattr(args, "allowed_origin", None) or ()),
            )
        gateway = Gateway(backend, state_dir=args.state_dir, policy=policy,
                          judge_enabled=args.judge, judge_model=args.model, profile=profile,
                          judge_provider=args.judge_provider, judge_url=args.judge_url,
                          judge_mode=getattr(args, "judge_mode", "generative"),
                          judge_untrusted=args.judge_untrusted,
                          pin_tools=args.pin_tools or getattr(args, "pin_tools_strict", False) or bool(getattr(args, "lockfile", None)),
                          strict_pins=getattr(args, "pin_tools_strict", False),
                          lockfile_path=getattr(args, "lockfile", None),
                          annotate_reads=args.annotate_reads)
        return gateway.run()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"memwall: gateway configuration or backend failed: {exc}", file=sys.stderr)
        return 2


def _cmd_log(args) -> int:
    from .state import StateStore
    events = StateStore(args.state_dir).events()
    if not events:
        print("no events")
        return 0
    for event in events[-args.tail:]:
        rules = ",".join(event.get("findings") or []) or "-"
        qid = f"  qid={event['qid']}" if event.get("qid") else ""
        origin = event.get("origin")
        origin = f"  origin={origin}" if origin and origin != "unknown" else ""
        print(f"{event['ts']}  {event['event']:<8} {event['tool']:<24} {rules}{origin}{qid}")
    return 0


def _cmd_quarantine(args) -> int:
    from .state import StateError
    try:
        return _quarantine_operation(args)
    except (StateError, OSError) as exc:
        print(f"memwall quarantine: {exc}", file=sys.stderr)
        return 2


def _quarantine_operation(args) -> int:
    from .state import StateStore, StateError
    store = StateStore(args.state_dir)
    entries = {e["qid"]: e for e in store.quarantine_entries()}

    if args.qcmd == "list":
        if not entries:
            print("quarantine is empty")
            return 0
        for entry in sorted(entries.values(), key=lambda e: e["ts"]):
            rules = ",".join(sorted({f["rule"] for f in entry["findings"]}))
            origin = entry.get("origin", "-")
            print(f"{entry['qid']}  {entry['status']:<9} {entry['ts']}  {entry['tool']:<24} {origin:<9} {rules}")
        return 0

    entry = entries.get(args.qid)
    if entry is None:
        print(f"memwall: no quarantine entry {args.qid}", file=sys.stderr)
        return 2

    if args.qcmd == "show":
        print(json.dumps(entry, indent=2, ensure_ascii=False))
        return 0

    if args.qcmd == "release":
        backend = _strip_dashes(args.backend)
        upstream_url = getattr(args, "upstream", None)
        if not backend and not upstream_url:
            print("memwall: release needs the backend command after -- (or --upstream URL)", file=sys.stderr)
            return 2
    # The entry lock is held across dispatch and completion, never the journal lock.
    # A crashed process loses its OS lock, but leaves its durable reservation.
    with store.entry_lock(args.qid):
        entry = next(e for e in store.quarantine_entries() if e["qid"] == args.qid)
        if args.qcmd == "reconcile":
            if entry["status"] not in ("releasing", "uncertain") or not args.reason.strip():
                raise StateError("reconcile needs an interrupted/uncertain entry and a nonempty reason")
            if args.outcome == "not-applied" and not args.backend_quiesced:
                raise StateError("not-applied recovery requires --backend-quiesced: stop/drain all prior "
                                 "backend work, then verify no full or partial effects remain")
            status = "released" if args.outcome == "applied" else "pending"
            store.set_status(args.qid, status, attempt=entry["release"]["attempt"],
                             outcome=args.outcome, reason=args.reason.strip(),
                             backend_quiesced=args.backend_quiesced)
            print(f"reconciled {args.qid} as {status}; operator-verified outcome: {args.outcome}")
            return 0
        if entry["status"] != "pending":
            raise StateError(f"cannot {args.qcmd} a {entry['status']} entry; "
                             "for releasing/uncertain entries verify backend state and reconcile first")
        if args.qcmd == "drop":
            store.set_status(args.qid, "dropped")
            print(f"dropped {args.qid}")
            return 0
        return _release_quarantine(store, entry, backend, upstream_url=getattr(args, "upstream", None))


def _release_quarantine(store, entry, backend, *, upstream_url: str = None) -> int:
    import uuid
    from .mcp_client import HttpMiniClient, MiniClient, successful_tool_result
    qid = entry["qid"]
    attempt = uuid.uuid4().hex
    store.set_status(qid, "releasing", attempt=attempt)
    params = entry["request"]["params"]
    client, dispatched = None, False
    try:
        client = HttpMiniClient(upstream_url) if upstream_url else MiniClient(backend)
        client.initialize()
        dispatched = True  # Set before any request bytes can reach the backend.
        result = client.call_tool(params["name"], params["arguments"])
        if not successful_tool_result(result):
            raise RuntimeError("backend did not acknowledge successful tool completion")
        store.set_status(qid, "released", attempt=attempt)
    except (OSError, RuntimeError, ValueError) as exc:
        status = "uncertain" if dispatched else "pending"
        try:
            store.set_status(qid, status, attempt=attempt,
                             reason=str(exc) if dispatched else "not-dispatched")
        except (OSError, RuntimeError, ValueError) as state_exc:
            print(f"memwall: could not record release outcome: {state_exc}", file=sys.stderr)
        if dispatched:
            detail = "outcome uncertain; do not replay; verify backend state and reconcile"
        else:
            detail = "tool call was not dispatched; entry may be retried only if pending"
        print(f"memwall: release failed: {exc}; {detail}", file=sys.stderr)
        return 1
    finally:
        if client is not None:
            try:
                client.close()
            except (OSError, RuntimeError) as exc:
                print(f"memwall: backend cleanup failed: {exc}", file=sys.stderr)
    print(f"released {qid}: backend acknowledged completion (persistence not independently verified)")
    return 0


def run() -> None:
    sys.exit(main())
