"""Badge / attestation — LOCAL PROTOTYPE.

Research Part A4 #6 + red-team A6/RT-T1: the badge must be an
attestation, not an image, and it must assert exactly the scoped
claim and nothing more, because fake "verified" badges already exist
in the wild. This module implements the local shape of that design:

  - an attestation JSON binding skill name + tree hash + scanner
    version + patch/date record, whose claim text is the A6 sentence
    verbatim ("static patterns checked by SkillScan@<version> on
    <date>, pin <hash>") with the full claim scope embedded;
  - a signature: HMAC-SHA256 with a locally generated key held in the
    pin store (0600). This is a PROTOTYPE key story — production
    would use Sigstore-style keyless signing; nothing here pretends
    otherwise;
  - a transparency ledger: an append-only JSONL log in the pin store
    where every entry (issue / revoke) hash-chains to the previous
    entry, so a quiet edit of the record is detectable;
  - revocation: a first-class ledger entry with a named human and a
    reason (red-team A7 constitution; RT-T1 revocation semantics).
    A revoked, void (exceptions present), or stale attestation fails
    verification loudly.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import date
from pathlib import Path

from . import ENGINE_NAME, ENGINE_VERSION
from .claims import claim_scope
from .classify import find_exceptions_files
from .lockfile import load_lock

ATTESTATION_FORMAT = "skillsentry-attestation/1"


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _key(store: Path) -> bytes:
    key_path = store / "badge-key"
    if not key_path.is_file():
        store.mkdir(parents=True, exist_ok=True)
        key_path.write_bytes(secrets.token_bytes(32).hex().encode())
        os.chmod(key_path, 0o600)
    return key_path.read_bytes().strip()


def _ledger_path(store: Path) -> Path:
    return store / "ledger.jsonl"


def _ledger_entries(store: Path) -> list[dict]:
    path = _ledger_path(store)
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _append_ledger(store: Path, entry: dict) -> dict:
    entries = _ledger_entries(store)
    prev = entries[-1]["entry_hash"] if entries else "GENESIS"
    entry = dict(entry)
    entry["prev"] = prev
    entry["entry_hash"] = hashlib.sha256(_canonical(entry)).hexdigest()
    with _ledger_path(store).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def issue_badge(store: Path, lock_path: Path, today: date | None = None) -> dict:
    today = today or date.today()
    lock = load_lock(lock_path)
    if lock.get("revoked"):
        raise ValueError("this lock has been revoked; no badge can be issued from it")
    issued = today.isoformat()
    attestation = {
        "format": ATTESTATION_FORMAT,
        "skill": lock["skill"]["name"],
        "tree_hash": lock["tree_hash"],
        "lock_sha256": hashlib.sha256(lock_path.read_bytes()).hexdigest(),
        "claim": (f"static patterns checked by {ENGINE_NAME}@{ENGINE_VERSION} "
                  f"on {issued}, pin {lock['tree_hash'][:16]}"),
        "claim_scope": claim_scope(issued),
        "verdict_at_issue": lock["verdict"],
        "issued": issued,
        "re_verify_by": lock["re_verify_by"],
        "prototype_notice": ("Local prototype: HMAC signature with a locally held key "
                             "and a local hash-chained ledger. Production requires "
                             "Sigstore-style keyless signing and a public transparency "
                             "log; do not present this as that."),
    }
    attestation["id"] = hashlib.sha256(_canonical(attestation)).hexdigest()[:16]
    attestation["signature"] = hmac.new(
        _key(store), _canonical({k: v for k, v in attestation.items() if k != "signature"}),
        hashlib.sha256).hexdigest()
    _append_ledger(store, {"type": "issue", "attestation_id": attestation["id"],
                           "skill": attestation["skill"], "date": issued})
    out = store / f"{attestation['skill']}.attestation.json"
    out.write_text(json.dumps(attestation, indent=2) + "\n", encoding="utf-8")
    return attestation


def revoke_badge(store: Path, attestation_id: str, reason: str, by: str,
                 today: date | None = None) -> dict:
    """A7 constitution: a named human, a recorded reason, in the
    append-only log. (Expiry applies to quarantine releases; a
    revocation is permanent, so it records reason + human instead.)"""
    if not by or not reason:
        raise ValueError("revocation requires a named human and a recorded reason (red-team A7)")
    return _append_ledger(store, {
        "type": "revoke", "attestation_id": attestation_id, "reason": reason,
        "by": by, "date": (today or date.today()).isoformat()})


def verify_badge(store: Path, attestation_path: Path, skill_root: Path | None = None,
                 today: date | None = None) -> dict:
    today = today or date.today()
    att = json.loads(Path(attestation_path).read_text(encoding="utf-8"))
    problems: list[str] = []
    expected = hmac.new(
        _key(store), _canonical({k: v for k, v in att.items() if k != "signature"}),
        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, att.get("signature", "")):
        problems.append("signature does not verify")
    entries = _ledger_entries(store)
    prev = "GENESIS"
    chain_ok = True
    for entry in entries:
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        if entry.get("prev") != prev or hashlib.sha256(_canonical(body)).hexdigest() != entry["entry_hash"]:
            chain_ok = False
            break
        prev = entry["entry_hash"]
    if not chain_ok:
        problems.append("transparency ledger hash chain is broken — the record was edited")
    if not any(e.get("type") == "issue" and e.get("attestation_id") == att["id"] for e in entries):
        problems.append("attestation is not recorded in the transparency ledger")
    revoked = [e for e in entries
               if e.get("type") == "revoke" and e.get("attestation_id") == att["id"]]
    if revoked:
        problems.append(f"REVOKED on {revoked[-1]['date']} by {revoked[-1]['by']}: "
                        f"{revoked[-1]['reason']}")
    if today.isoformat() > att["re_verify_by"]:
        problems.append(f"STALE: re-verify-by date {att['re_verify_by']} has passed")
    if skill_root is not None and find_exceptions_files(Path(skill_root)):
        problems.append("VOID: an exceptions file is present in the skill tree (red-team A7)")
    return {"valid": not problems, "problems": problems, "attestation": att}
