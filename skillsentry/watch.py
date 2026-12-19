"""Watch: re-verify a skill against its lock.

Whole-artifact + behaviour diff (research Part A4 #1 — the
postmark-mcp lesson: the rug pull changed one line of code and no
description, so description-diffing alone would have missed it):
  - artifact: the engine's pinwatch check (every entry, symlink
    targets' content, permission bits) classifies unchanged /
    files-changed / scan-changed;
  - behaviour surface: network endpoints, permission surface
    (manifest commands, tools, annotations, allowed-tools), and
    bundled binaries are diffed category by category;
  - a fresh scan is classified: any new BLOCK, quarantine rule, or
    injection finding recommends QUARANTINE of the new version;
  - a provenance-identity change versus the lock is a BLOCK trigger
    (research Part A3);
  - an exceptions file appearing voids the lock (red-team A7);
  - a lock past its re-verify-by date is STALE, loudly (RT-V8:
    a watch that cannot run, or has not run, must never look like a
    watch that found nothing).

The watch never auto-accepts, auto-patches, or auto-installs an
update. Every update re-enters the full pipeline with a human.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

from .classify import Classification, find_exceptions_files
from .engine import Engine
from .lockfile import archive_inventory, description_hash, annotation_hash, load_lock
from .provenance import evaluate_gate
from .surface import behaviour_surface, surface_diff


def watch(engine: Engine, root: Path, lock_path: Path, store: Path,
          today: date | None = None) -> dict:
    today = today or date.today()
    lock = load_lock(lock_path)
    root = root.resolve()
    report: dict = {"skill": lock["skill"]["name"], "alerts": [], "status": "ok"}

    pin_file = store / lock["pin_file"]
    if not pin_file.is_file():
        report["status"] = "error"
        report["alerts"].append(f"pin file {lock['pin_file']} is missing from the pin "
                                "store; the watch cannot verify anything (loud failure, "
                                "red-team RT-V8)")
        return report
    proc = engine.check_pin(root, pin_file)
    pin_class = {0: "unchanged", 1: "files-changed", 2: "scan-changed"}.get(
        proc.returncode, "error")
    report["pin_check"] = pin_class
    report["pin_check_detail"] = proc.stdout.strip()
    if pin_class == "error":
        report["status"] = "error"
        report["alerts"].append(f"engine check-pin failed (exit {proc.returncode}); "
                                "treat as unverified, not as clean")

    exceptions = find_exceptions_files(root)
    if exceptions:
        report["status"] = "void"
        report["alerts"].append(f"exceptions file present ({', '.join(exceptions)}): "
                                "this lock and any badge are VOID (red-team A7)")

    if today.isoformat() > lock["re_verify_by"]:
        report["alerts"].append(f"lock is STALE: re-verify-by date {lock['re_verify_by']} "
                                "has passed; the proof has rotted, re-run the pipeline")

    if description_hash(root) != lock["description_hash"]:
        report["alerts"].append("description surface changed since the pin "
                                "(SKILL.md frontmatter or tool descriptions)")
    if annotation_hash(root) != lock["annotation_hash"]:
        report["alerts"].append("annotation surface changed since the pin "
                                "(allowed-tools or MCP annotations)")

    archives_now, unreadable = archive_inventory(root)
    if unreadable:
        report["alerts"].append(f"archive(s) now unreadable: {', '.join(unreadable)}")
    elif archives_now != lock.get("archives", []):
        report["alerts"].append("archive contents changed since the pin")

    gate = evaluate_gate(root, engine)
    if gate["block"]:
        report["status"] = "block"
        report["alerts"].append(gate["block"])
    locked_identity = (lock.get("provenance") or {}).get("identity")
    if locked_identity and gate["identity"] and gate["identity"] != locked_identity:
        report["status"] = "block"
        report["alerts"].append(
            f"provenance identity changed: lock records {locked_identity!r}, the tree now "
            f"presents {gate['identity']!r} — BLOCK trigger (research Part A3)")

    surface_now = behaviour_surface(root)
    report["behaviour_surface_now"] = surface_now
    locked_surface = lock.get("behaviour_surface")
    if locked_surface:
        diff = surface_diff(locked_surface, surface_now)
        report["behaviour_diff"] = diff
        for category in diff:
            report["alerts"].append(
                f"behaviour surface changed since the pin: {category} "
                "(endpoints/permissions/binaries are the rug-pull surface — "
                "review before trusting this update)")

    scan = engine.scan(root)
    classification = Classification(scan)
    report["verdict_now"] = scan.verdict
    if classification.quarantined:
        report["status"] = "quarantine"
        report["alerts"].append("the current tree trips quarantine rules — quarantine "
                                "this version; do not patch or install it")
    elif classification.injection_blocked:
        report["status"] = "block"
        report["alerts"].append("visible-prose injection findings in the current tree — "
                                "BLOCK routing; never auto-fixed")
    elif scan.verdict == "BLOCK":
        report["status"] = "block"
        report["alerts"].append("the current tree's verdict is BLOCK")
    if report["status"] == "ok" and pin_class != "unchanged":
        report["status"] = "changed"
        report["alerts"].append("content changed since the pin; the update must re-enter "
                                "the full scan → patch → pin pipeline with human approval — "
                                "it is never auto-accepted")
    return report
