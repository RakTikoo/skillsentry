"""Publisher/provenance gate (research Part A4 #2).

Evaluated BEFORE any patch is offered and again at pin/watch time.
Provenance is recorded when present (Sigstore bundles, in-toto /
SLSA provenance files, registry metadata) but is never treated as a
pass: a valid attestation proves origin, not safety (the zotero-mcp
lesson in the research). What the gate does:
  - record source (git repo + commit, or local folder), publisher
    identity, and any attestation identities;
  - flag a skill whose name is a near-miss of a known-legit name in
    the engine's toplists while claiming that name's ecosystem —
    impersonation routes to BLOCK, never to a patch;
  - at watch time, a provenance-IDENTITY change versus the lock is a
    BLOCK trigger.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from .engine import Engine
from .remediate import read_text

_ATTESTATION_SUFFIXES = (".sigstore", ".attestation.json", ".intoto.jsonl")
_ATTESTATION_NAMES = ("provenance.json", "provenance.intoto.json", "slsa-provenance.json")


def _frontmatter(text: str) -> dict:
    m = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
    out = {}
    if not m:
        return out
    for line in m.group(1).splitlines():
        if ":" in line and not line.startswith((" ", "-")):
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip().strip("\"'")
    return out


def skill_identity(root: Path) -> dict:
    """Name + description + publisher as the tree itself declares them."""
    name = root.name
    publisher = None
    description = None
    skill_md = root / "SKILL.md"
    if skill_md.is_file():
        fm = _frontmatter(read_text(skill_md) or "")
        name = fm.get("name", name)
        publisher = fm.get("author") or fm.get("publisher") or publisher
        description = fm.get("description")
    pkg = root / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(read_text(pkg) or "{}")
            name = data.get("name", name)
            author = data.get("author")
            if isinstance(author, dict):
                publisher = publisher or author.get("name")
            elif isinstance(author, str):
                publisher = publisher or author
            description = description or data.get("description")
        except json.JSONDecodeError:
            pass
    return {"name": name, "publisher": publisher, "description": description}


def find_attestations(root: Path) -> list[dict]:
    out = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = str(path.relative_to(root))
        if path.name in _ATTESTATION_NAMES or path.name.endswith(_ATTESTATION_SUFFIXES):
            identity = None
            text = read_text(path)
            if text:
                m = re.search(r'"(?:publisher|author|builder|signer|identity)"\s*:\s*"([^"]+)"', text)
                if m:
                    identity = m.group(1)
            out.append({"file": rel, "identity": identity})
    return out


def git_source(root: Path) -> dict:
    try:
        proc = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            return {"type": "local-folder"}
        commit = proc.stdout.strip()
        remote = subprocess.run(["git", "-C", str(root), "remote", "get-url", "origin"],
                                capture_output=True, text=True, timeout=30)
        return {"type": "git", "commit": commit,
                "remote": remote.stdout.strip() if remote.returncode == 0 else None}
    except Exception:
        return {"type": "local-folder"}


def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i]
        for j, cb in enumerate(b, start=1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def evaluate_gate(root: Path, engine: Engine) -> dict:
    """The pre-patch gate. Returns a record; 'block' routes the skill
    to BLOCK (impersonation), anything else is recorded, not judged."""
    identity = skill_identity(root)
    attestations = find_attestations(root)
    source = git_source(root)
    gate = {
        "name": identity["name"],
        "publisher": identity["publisher"],
        "source": source,
        "attestations": attestations,
        "identity": attestations[0]["identity"] if attestations else identity["publisher"],
        "block": None,
    }
    # Typosquat/impersonation: near-miss of a known-legit name in the
    # engine's toplists, where the skill is not that name exactly.
    if engine.src is not None:
        name_norm = re.sub(r"[-_.]", "", identity["name"].lower())
        for eco in ("npm", "pypi"):
            toplist = engine.src / "skillscan" / "toplists" / f"{eco}.json"
            if not toplist.is_file():
                continue
            try:
                legit = json.loads(toplist.read_text(encoding="utf-8")).get(
                    "known_legit_neighbours", [])
            except (OSError, json.JSONDecodeError):
                continue
            for known in legit:
                known_norm = re.sub(r"[-_.]", "", known.lower())
                if name_norm == known_norm:
                    continue
                dist = _levenshtein(name_norm, known_norm)
                # Conservative thresholds: short names collide by
                # accident, so only a distance-1 miss on a substantial
                # name (or distance-2 on a long one) is treated as
                # impersonation; anything weaker is a warning.
                strong = (dist == 1 and min(len(name_norm), len(known_norm)) >= 5) or \
                         (dist == 2 and min(len(name_norm), len(known_norm)) >= 8)
                if strong:
                    gate["block"] = (
                        f"skill name '{identity['name']}' is a near-miss of the known "
                        f"{eco} package '{known}' — possible impersonation/typosquat. "
                        "Provenance gate: BLOCK, never patch (research Part A2).")
                    return gate
                if dist <= 2 and min(len(name_norm), len(known_norm)) >= 4:
                    gate.setdefault("warnings", []).append(
                        f"name '{identity['name']}' is within edit distance {dist} of "
                        f"known {eco} package '{known}' (below the impersonation bar; "
                        "recorded, not blocked)")
    return gate
