"""skill.lock — the SkillSentry lock record (skillsentry-lock/1).

Design decision (red-team §5.1 / A2): the content fingerprint itself
is the ENGINE's pinwatch — SkillScan 0.10.8 ships `--pin` /
`--check-pin` with the schema-validated `skillscan-pin/1` format,
per-file hashes over every entry (symlink targets' content included),
and rule-set-version reporting. SkillSentry CONSUMES it; it does not
build a second pin format. skill.lock is the SkillSentry-level record
that wraps the pinwatch pin and adds what pinwatch does not carry:
description/annotation hashes, source commit, publisher identity,
provenance, claim scope, re-verify-by date, and revocation state.

Red-team A2 applied on top: a pin is refused on SCAN_INCOMPLETE, on
a BLOCK verdict, on any quarantine/injection finding, when an
exceptions file is present in the tree (A7: presence voids pin and
badge), and when an archive in the tree cannot be inventoried.
Pins live in a pin store OUTSIDE the skill tree (Handoff
Reconciler's freeze/reconcile model: a baseline stored next to the
thing it describes can be rewritten by the same hand).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from . import ENGINE_NAME, ENGINE_VERSION
from .claims import claim_scope
from .classify import Classification, find_exceptions_files
from .engine import Engine
from .provenance import evaluate_gate, git_source, skill_identity
from .remediate import read_text
from .surface import behaviour_surface

LOCK_FORMAT = "skillsentry-lock/1"
RE_VERIFY_DAYS = 30


def default_store() -> Path:
    env = os.environ.get("SKILLSENTRY_PIN_STORE")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".skillsentry" / "store"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def description_hash(root: Path) -> str:
    """Hash of the skill's self-description surface: SKILL.md
    frontmatter (name/description) + every tool name/description in
    MCP manifests. This is the surface a rug pull edits quietly."""
    parts: dict = {}
    skill_md = root / "SKILL.md"
    if skill_md.is_file():
        text = read_text(skill_md) or ""
        m = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
        parts["frontmatter"] = m.group(1) if m else ""
    tools = []
    for path in sorted(root.rglob("*.json")):
        text = read_text(path)
        if text is None:
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and isinstance(data.get("tools"), list):
            for tool in data["tools"]:
                if isinstance(tool, dict):
                    tools.append({"name": tool.get("name"),
                                  "description": tool.get("description")})
    parts["tools"] = tools
    return _sha(_canonical(parts))


def annotation_hash(root: Path) -> str:
    """Hash of the permission-annotation surface: frontmatter
    allowed-tools + MCP tool annotations."""
    parts: dict = {}
    skill_md = root / "SKILL.md"
    if skill_md.is_file():
        text = read_text(skill_md) or ""
        m = re.search(r"^allowed-tools:\s*(.+)$", text, re.MULTILINE)
        parts["allowed_tools"] = m.group(1).strip() if m else None
    annotations = []
    for path in sorted(root.rglob("*.json")):
        text = read_text(path)
        if text is None:
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and isinstance(data.get("tools"), list):
            for tool in data["tools"]:
                if isinstance(tool, dict) and "annotations" in tool:
                    annotations.append({"name": tool.get("name"),
                                        "annotations": tool["annotations"]})
    parts["annotations"] = annotations
    return _sha(_canonical(parts))


def archive_inventory(root: Path) -> tuple[list[dict], list[str]]:
    """Inventory archives by member content hash (read, never
    extracted to disk). Unreadable/password archives are reported —
    a tree carrying one is unpinnable (A2b)."""
    inventory: list[dict] = []
    unreadable: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = str(path.relative_to(root))
        lower = path.name.lower()
        members: dict[str, str] = {}
        try:
            if lower.endswith(".zip"):
                with zipfile.ZipFile(path) as zf:
                    for info in zf.infolist():
                        if not info.is_dir():
                            members[info.filename] = _sha(zf.read(info.filename))
            elif lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
                with tarfile.open(path) as tf:
                    for member in tf.getmembers():
                        if member.isfile():
                            fh = tf.extractfile(member)
                            members[member.name] = _sha(fh.read()) if fh else ""
            else:
                continue
        except Exception:
            unreadable.append(rel)
            continue
        inventory.append({"file": rel, "members": members})
    return inventory, unreadable


@dataclass
class LockOutcome:
    ok: bool
    lock_path: Path | None = None
    lock: dict | None = None
    refusals: list = field(default_factory=list)


def build_lock(engine: Engine, root: Path, store: Path | None = None,
               today: date | None = None) -> LockOutcome:
    today = today or date.today()
    store = store or default_store()
    root = root.resolve()
    refusals: list[str] = []

    if store.resolve() == root or root in store.resolve().parents:
        refusals.append("the pin store must live OUTSIDE the skill tree (red-team A2c)")
        return LockOutcome(False, refusals=refusals)

    scan = engine.scan(root)
    classification = Classification(scan)
    if scan.scan_incomplete:
        refusals.append("SCAN_INCOMPLETE: the scan did not cover the whole tree; "
                        "refusing to pin (red-team A2a)")
    if scan.verdict == "BLOCK":
        refusals.append(f"verdict is BLOCK; a blocked skill is not pinned as vetted")
    if classification.quarantined:
        refusals.append("quarantine-rule findings present; a quarantined skill is never pinned")
    if classification.injection_blocked:
        refusals.append("visible-prose injection findings present; not pinned in v0.1")
    exceptions = find_exceptions_files(root)
    if exceptions:
        refusals.append(f"exceptions file present in tree ({', '.join(exceptions)}): "
                        "voids pin and badge (red-team A7)")
    archives, unreadable = archive_inventory(root)
    if unreadable:
        refusals.append(f"archive(s) cannot be inventoried: {', '.join(unreadable)}; "
                        "tree is unpinnable until they are removed or opened (red-team A2b)")
    gate = evaluate_gate(root, engine)
    if gate["block"]:
        refusals.append(gate["block"])
    if refusals:
        return LockOutcome(False, refusals=refusals)

    store.mkdir(parents=True, exist_ok=True)
    identity = skill_identity(root)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "-", identity["name"])
    pin_path = store / f"{safe_name}.pin.json"
    proc = engine.pin(root, pin_path)
    if proc.returncode == 3 or not pin_path.is_file():
        return LockOutcome(False, refusals=[
            f"engine pinwatch failed (exit {proc.returncode}): {proc.stderr.strip()[:300]}"])
    pin_data = json.loads(pin_path.read_text(encoding="utf-8"))
    tree_hash = _sha(_canonical(pin_data.get("files", {})))

    source = git_source(root)
    if source.get("type") == "git":
        import subprocess
        try:
            d = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%cs"],
                               capture_output=True, text=True, timeout=30)
            if d.returncode == 0:
                source["commit_date"] = d.stdout.strip()
        except Exception:
            pass

    issued = today.isoformat()
    lock = {
        "format": LOCK_FORMAT,
        "skill": {"name": identity["name"], "dir": root.name},
        "tree_hash": tree_hash,
        "pin_file": pin_path.name,
        "pin_sha256": _sha(pin_path.read_bytes()),
        "description_hash": description_hash(root),
        "annotation_hash": annotation_hash(root),
        "source": source,
        "publisher": gate["publisher"],
        "provenance": {"attestations": gate["attestations"], "identity": gate["identity"]},
        "verdict": scan.verdict,
        "findings_summary": {
            sev: sum(1 for f in scan.findings if f.severity == sev)
            for sev in ("block", "caution", "note")},
        "engine": {"name": ENGINE_NAME, "version": ENGINE_VERSION,
                   "rules": pin_data.get("tool", {}).get("rules")},
        "archives": archives,
        "behaviour_surface": behaviour_surface(root),
        "exceptions_present": False,
        "claim_scope": claim_scope(issued),
        "issued": issued,
        "re_verify_by": (today + timedelta(days=RE_VERIFY_DAYS)).isoformat(),
        "cooldown_days": int(os.environ.get("SKILLSENTRY_COOLDOWN_DAYS", "7")),
        "revoked": None,
    }
    lock_path = store / f"{safe_name}.lock.json"
    lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    return LockOutcome(True, lock_path=lock_path, lock=lock)


def load_lock(lock_path: Path) -> dict:
    data = json.loads(Path(lock_path).read_text(encoding="utf-8"))
    if data.get("format") != LOCK_FORMAT:
        raise ValueError(f"{lock_path}: not a {LOCK_FORMAT} file")
    return data
