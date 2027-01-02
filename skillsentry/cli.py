"""SkillSentry CLI.

  skillsentry scan <path> [--format text|json]
  skillsentry remediate <path> [--out DIR] [--evidence FILE] [--pin] [--format ...]
  skillsentry pin <path> [--store DIR]
  skillsentry guard <skills-dir> [--evidence FILE] [--report-only] [--format ...]
  skillsentry watch <skills-dir> [--interval N] [--evidence FILE]   (agent loop)
  skillsentry watch <path> --lock FILE [--store DIR]                (single-skill re-verify)
  skillsentry badge <lock-file> [--store DIR]
  skillsentry revoke <attestation-id> --by NAME --reason TEXT [--store DIR]
  skillsentry verify-badge <attestation-file> [--skill PATH] [--store DIR]
  skillsentry mcp                               (MCP server on stdio; also: skillsentry-mcp)
  skillsentry team check <skills-dir> --policy FILE [--ci] [--audit-log FILE]
  skillsentry team snapshot <skills-dir> --out FILE [--policy FILE] [--audit-log FILE] [--html FILE]
  skillsentry team diff <skills-dir> --against FILE [--policy FILE] [--audit-log FILE] [--format text|json|html]

Exit codes follow the engine: 0 PASS, 1 CAUTION, 2 BLOCK, 3 usage /
engine error. The original tree is never edited; remediation writes
a patched copy. Offline and deterministic; no network in the core
path; no LLM anywhere in v0.1.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .agent import guard_exit_code, render_guard_text, run_guard_cycle, watch_loop
from .badge import issue_badge, revoke_badge, verify_badge
from .engine import EngineError, locate_engine
from .lockfile import build_lock, default_store
from .pipeline import remediate_skill, scan_skill
from .remediate import Evidence
from .report import render_json, render_text
from .team import (build_verdict_record, diff_verdicts, load_policy,
                   load_verdict_record, render_diff_html, render_diff_text,
                   render_snapshot_html, render_team_ci,
                   render_team_text, run_team_check)
from .watch import watch as run_watch

_VERDICT_EXIT = {"PASS": 0, "CAUTION": 1, "BLOCK": 2}


class _Parser(argparse.ArgumentParser):
    """Argparse with the house exit-code convention: a usage
    error exits 3, never argparse's default 2. In the team gate
    2 means BLOCK, so a CI job must not read a mistyped command
    line as a blocked skill. Subparsers inherit this class."""

    def error(self, message):  # noqa: D102 - argparse hook
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(3)


def _emit(report: dict, fmt: str) -> None:
    print(render_json(report) if fmt == "json" else render_text(report))


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        prog="skillsentry",
        description="Verified remediation for AI-agent skills and MCP configs, "
                    "on top of the unchanged SkillScan engine.")
    parser.add_argument("--version", action="version", version=f"skillsentry {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan and classify; patch nothing")
    p_scan.add_argument("path")
    p_scan.add_argument("--format", choices=("text", "json"), default="text")

    p_rem = sub.add_parser("remediate", help="patch a copy, re-prove every patch")
    p_rem.add_argument("path")
    p_rem.add_argument("--out", help="where to write the patched copy "
                                     "(default: <name>-patched next to the original)")
    p_rem.add_argument("--evidence", help="skillsentry-evidence/1 JSON with "
                                          "publisher/registry facts for pinning classes")
    p_rem.add_argument("--pin", action="store_true", help="pin the patched copy afterwards")
    p_rem.add_argument("--store", help="pin store directory")
    p_rem.add_argument("--format", choices=("text", "json"), default="text")

    p_pin = sub.add_parser("pin", help="pin a vetted skill tree into the pin store")
    p_pin.add_argument("path")
    p_pin.add_argument("--store")

    p_guard = sub.add_parser(
        "guard", help="one agent cycle over a directory of installed skills: "
                      "inventory, scan, remediate (proven only), pin, report")
    p_guard.add_argument("path", help="directory whose subdirectories are installed skills")
    p_guard.add_argument("--evidence", help="skillsentry-evidence/1 JSON with "
                                            "publisher/registry facts for pinning classes")
    p_guard.add_argument("--report-only", action="store_true",
                         help="scan and report what the agent would do; change nothing")
    p_guard.add_argument("--store")
    p_guard.add_argument("--state", help="guard state file (default: <store>/guard-state.json)")
    p_guard.add_argument("--out", help="report output directory (default: <store>/guard-reports)")
    p_guard.add_argument("--format", choices=("text", "json"), default="text")

    p_watch = sub.add_parser(
        "watch", help="with --lock: re-verify one skill against its lock; "
                      "without: poll a skills directory and re-run the guard "
                      "cycle when a skill changes or a pin comes due")
    p_watch.add_argument("path")
    p_watch.add_argument("--lock", help="lock file for single-skill re-verification")
    p_watch.add_argument("--interval", type=float, default=30.0,
                         help="poll interval in seconds for the agent loop (default 30)")
    p_watch.add_argument("--evidence", help="skillsentry-evidence/1 JSON (agent loop)")
    p_watch.add_argument("--store")
    p_watch.add_argument("--state", help="guard state file (agent loop)")
    p_watch.add_argument("--out", help="report output directory (agent loop)")

    p_badge = sub.add_parser("badge", help="issue a signed attestation from a lock (prototype)")
    p_badge.add_argument("lock")
    p_badge.add_argument("--store")

    p_revoke = sub.add_parser("revoke", help="revoke an attestation (named human + reason)")
    p_revoke.add_argument("attestation_id")
    p_revoke.add_argument("--by", required=True)
    p_revoke.add_argument("--reason", required=True)
    p_revoke.add_argument("--store")

    sub.add_parser("mcp", help="run the MCP server on stdio (front door for "
                               "MCP clients; same tools as skillsentry-mcp)")

    p_verify = sub.add_parser("verify-badge", help="verify an attestation file")
    p_verify.add_argument("attestation")
    p_verify.add_argument("--skill")
    p_verify.add_argument("--store")

    p_team = sub.add_parser(
        "team", help="team layer (opt-in, local): policy check / CI gate, "
                     "audit log, pinned verdict history over a skills directory")
    team_sub = p_team.add_subparsers(dest="team_command", required=True)

    p_tcheck = team_sub.add_parser(
        "check", help="scan a skills directory against an org allow/block "
                      "policy; --ci prints the compact gate form")
    p_tcheck.add_argument("path", help="directory whose subdirectories are installed skills")
    p_tcheck.add_argument("--policy", required=True, help="skillsentry-policy/1 JSON file")
    p_tcheck.add_argument("--ci", action="store_true",
                          help="compact one-line-per-skill output for CI logs")
    p_tcheck.add_argument("--audit-log", help="append a skillsentry-audit/1 record to this file")
    p_tcheck.add_argument("--format", choices=("text", "json"), default="text")

    p_tsnap = team_sub.add_parser(
        "snapshot", help="record the skill set's verdicts to a file "
                         "(skillsentry-verdicts/1) for later diffing")
    p_tsnap.add_argument("path", help="directory whose subdirectories are installed skills")
    p_tsnap.add_argument("--out", required=True, help="verdict record file to write")
    p_tsnap.add_argument("--html", help="also write a self-contained HTML view of the snapshot to this file")
    p_tsnap.add_argument("--policy", help="skillsentry-policy/1 JSON file (optional)")
    p_tsnap.add_argument("--audit-log", help="append a skillsentry-audit/1 record to this file")

    p_tdiff = team_sub.add_parser(
        "diff", help="re-scan and diff verdicts against a recorded snapshot")
    p_tdiff.add_argument("path", help="directory whose subdirectories are installed skills")
    p_tdiff.add_argument("--against", required=True, help="snapshot file from `team snapshot`")
    p_tdiff.add_argument("--policy", help="skillsentry-policy/1 JSON file (optional)")
    p_tdiff.add_argument("--audit-log", help="append a skillsentry-audit/1 record to this file")
    p_tdiff.add_argument("--format", choices=("text", "json", "html"), default="text")

    args = parser.parse_args(argv)
    store = Path(args.store) if getattr(args, "store", None) else default_store()

    try:
        if args.command == "mcp":
            # The MCP server locates the engine per tool call (and one
            # tool, guard_status, needs no engine), so it must not go
            # through the CLI's up-front engine location.
            from .mcp_server import main as mcp_main
            return mcp_main()
        if args.command == "revoke":
            entry = revoke_badge(store, args.attestation_id, args.reason, args.by)
            print(f"Revoked {args.attestation_id} (ledger entry {entry['entry_hash'][:12]}).")
            return 0
        if args.command == "badge":
            att = issue_badge(store, Path(args.lock))
            print(json.dumps(att, indent=2))
            return 0
        if args.command == "verify-badge":
            result = verify_badge(store, Path(args.attestation),
                                  Path(args.skill) if args.skill else None)
            print(json.dumps(result, indent=2))
            return 0 if result["valid"] else 2

        engine = locate_engine()
        if args.command == "team":
            if (args.team_command == "check" and args.ci
                    and args.format == "json"):
                # --ci IS the compact text form; silently letting
                # JSON win would hide the gate's summary line from
                # the CI log the operator asked for.
                print("error: --ci and --format json cannot be combined "
                      "(--ci is the compact text form); drop one of them",
                      file=sys.stderr)
                return 3
            policy = load_policy(Path(args.policy)) if getattr(args, "policy", None) else None
            policy_path = Path(args.policy) if getattr(args, "policy", None) else None
            audit_log = Path(args.audit_log) if getattr(args, "audit_log", None) else None
            if args.team_command == "check":
                report = run_team_check(engine, Path(args.path), policy=policy,
                                        policy_path=policy_path, audit_log=audit_log)
                if args.format == "json":
                    print(render_json(report))
                elif args.ci:
                    print(render_team_ci(report))
                else:
                    print(render_team_text(report))
                if report.get("audit_error"):
                    print(f"error: {report['audit_error']}", file=sys.stderr)
                    return 3
                return report["exit_code"]
            if args.team_command == "snapshot":
                record = build_verdict_record(engine, Path(args.path), policy=policy,
                                              policy_path=policy_path, audit_log=audit_log)
                audit_error = record.pop("audit_error", None)
                out = Path(args.out)
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
                print(f"Recorded {len(record['skills'])} verdict(s) to {out}")
                if getattr(args, "html", None):
                    html_out = Path(args.html)
                    html_out.parent.mkdir(parents=True, exist_ok=True)
                    html_out.write_text(render_snapshot_html(record),
                                        encoding="utf-8")
                    print(f"Wrote HTML snapshot view to {html_out}")
                if audit_error:
                    print(f"error: {audit_error}", file=sys.stderr)
                    return 3
                return 0
            if args.team_command == "diff":
                baseline = load_verdict_record(Path(args.against))
                report = diff_verdicts(engine, Path(args.path), baseline, policy=policy,
                                       policy_path=policy_path, audit_log=audit_log)
                print(render_json(report) if args.format == "json"
                      else render_diff_html(report) if args.format == "html"
                      else render_diff_text(report))
                if report.get("audit_error"):
                    print(f"error: {report['audit_error']}", file=sys.stderr)
                    return 3
                return report["exit_code"]
        if args.command == "scan":
            report = scan_skill(engine, Path(args.path))
            _emit(report, args.format)
            return _VERDICT_EXIT.get(report["verdict_before"], 3)
        if args.command == "remediate":
            evidence = Evidence.load(Path(args.evidence) if args.evidence else None)
            out = Path(args.out) if args.out else Path(args.path).resolve().with_name(
                Path(args.path).name + "-patched")
            report = remediate_skill(engine, Path(args.path), out, evidence,
                                     store=store, pin=args.pin)
            _emit(report, args.format)
            return _VERDICT_EXIT.get(report["verdict_after"], 3)
        if args.command == "pin":
            outcome = build_lock(engine, Path(args.path), store)
            if outcome.ok:
                print(f"Pinned: {outcome.lock_path}")
                print(f"  {outcome.lock['claim_scope']['asserts']}")
                return _VERDICT_EXIT.get(outcome.lock["verdict"], 3)
            print("Pin refused:")
            for r in outcome.refusals:
                print(f"  - {r}")
            return 2
        if args.command == "guard":
            evidence = Evidence.load(Path(args.evidence) if args.evidence else None)
            report = run_guard_cycle(
                engine, Path(args.path), store, evidence=evidence,
                state_path=Path(args.state) if args.state else None,
                out_dir=Path(args.out) if args.out else None,
                report_only=args.report_only)
            print(render_json(report) if args.format == "json"
                  else render_guard_text(report))
            print(f"Reports: {report['report_files']['json']}")
            return guard_exit_code(report)
        if args.command == "watch" and not args.lock:
            evidence = Evidence.load(Path(args.evidence) if args.evidence else None)

            def _show(report: dict) -> None:
                print(render_guard_text(report))
                print(f"Reports: {report['report_files']['json']}\n", flush=True)

            print(f"Watching {args.path} every {args.interval:g}s — Ctrl-C to stop.")
            try:
                cycles = watch_loop(
                    engine, Path(args.path), store, interval=args.interval,
                    evidence=evidence,
                    state_path=Path(args.state) if args.state else None,
                    out_dir=Path(args.out) if args.out else None,
                    on_cycle=_show)
            except KeyboardInterrupt:
                print("\nWatch stopped.")
                return 0
            return 0 if cycles else 3
        if args.command == "watch":
            result = run_watch(engine, Path(args.path), Path(args.lock), store)
            print(json.dumps(result, indent=2))
            return {"ok": 0, "changed": 1, "block": 2, "quarantine": 2,
                    "void": 2, "error": 3}.get(result["status"], 3)
    except EngineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except (ValueError, OSError) as exc:
        # ValueError: a malformed policy / snapshot or a refused
        # cross-policy diff. OSError (incl. FileNotFoundError): an
        # unreadable input or unwritable output — a directory where
        # a file was expected, a file where a directory was
        # expected. Both are run failures: clean message, exit 3,
        # never a traceback (whose default exit 1 a CI gate would
        # misread as a CAUTION-level result).
        print(f"error: {exc}", file=sys.stderr)
        return 3
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
