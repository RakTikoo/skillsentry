"""SkillSentry CLI.

  skillsentry scan <path> [--format text|json]
  skillsentry remediate <path> [--out DIR] [--evidence FILE] [--pin] [--format ...]
  skillsentry pin <path> [--store DIR]
  skillsentry watch <path> --lock FILE [--store DIR]
  skillsentry badge <lock-file> [--store DIR]
  skillsentry revoke <attestation-id> --by NAME --reason TEXT [--store DIR]
  skillsentry verify-badge <attestation-file> [--skill PATH] [--store DIR]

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
from .badge import issue_badge, revoke_badge, verify_badge
from .engine import EngineError, locate_engine
from .lockfile import build_lock, default_store
from .pipeline import remediate_skill, scan_skill
from .remediate import Evidence
from .report import render_json, render_text
from .watch import watch as run_watch

_VERDICT_EXIT = {"PASS": 0, "CAUTION": 1, "BLOCK": 2}


def _emit(report: dict, fmt: str) -> None:
    print(render_json(report) if fmt == "json" else render_text(report))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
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

    p_watch = sub.add_parser("watch", help="re-verify a skill against its lock")
    p_watch.add_argument("path")
    p_watch.add_argument("--lock", required=True)
    p_watch.add_argument("--store")

    p_badge = sub.add_parser("badge", help="issue a signed attestation from a lock (prototype)")
    p_badge.add_argument("lock")
    p_badge.add_argument("--store")

    p_revoke = sub.add_parser("revoke", help="revoke an attestation (named human + reason)")
    p_revoke.add_argument("attestation_id")
    p_revoke.add_argument("--by", required=True)
    p_revoke.add_argument("--reason", required=True)
    p_revoke.add_argument("--store")

    p_verify = sub.add_parser("verify-badge", help="verify an attestation file")
    p_verify.add_argument("attestation")
    p_verify.add_argument("--skill")
    p_verify.add_argument("--store")

    args = parser.parse_args(argv)
    store = Path(args.store) if getattr(args, "store", None) else default_store()

    try:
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
        if args.command == "watch":
            result = run_watch(engine, Path(args.path), Path(args.lock), store)
            print(json.dumps(result, indent=2))
            return {"ok": 0, "changed": 1, "block": 2, "quarantine": 2,
                    "void": 2, "error": 3}.get(result["status"], 3)
    except EngineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
