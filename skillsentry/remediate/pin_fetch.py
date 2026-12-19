"""REM-1 PIN_FETCH — pin install-time fetches, or move them into a
declared, pinned manifest.

What the pinned engine (SkillScan 0.10.4) actually measures shaped this
class (verified by probing the engine, 2026-12-19):

- In code/scripts, ANY runtime install fires RUNTIME_PACKAGE_INSTALL,
  pinned or not — the rule's demand is "declare dependencies up front".
  So for shell scripts the fix is move-to-manifest: install lines are
  removed and the dependencies are declared, pinned, in
  requirements.txt. The skill stops installing packages itself.
- In instruction files, a named registry install is exempt and a URL
  install fires INSTALL_FROM_URL; replacing the URL source with the
  registry name at a pinned version clears it.
- A download on its own fires no finding, and adding a checksum step
  does not clear PROSE_DOWNLOAD_RUN — narrative download-and-run prose
  is a human rewrite, so the class abstains and offers the rewrite as
  a suggestion only.

Red-team A3 still binds everything: a whole-tree fetch inventory runs
first, and any install-time fetch site without publisher/registry
attested evidence makes the class abstain entirely — a first-fetch
self-computed (TOFU) hash is labelled unverified, never trusted.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..classify import RULE_TO_CLASS
from . import COOLDOWN_DAYS, ClassResult, Evidence, Outcome, Remediator

PIN_FETCH_RULES = {rule for rule, cls in RULE_TO_CLASS.items()
                   if cls == "PIN_FETCH"}

INSTRUCTION_SUFFIXES = {".md", ".rst"}
TEXT_SUFFIXES = INSTRUCTION_SUFFIXES | {".txt", ".sh", ".py"}
PIP_LINE_RE = re.compile(r"\bpip3?\s+install\s+(?P<args>[^\n;|&]+)")
DOWNLOAD_RE = re.compile(r"\b(?:curl|wget)\b[^\n]*?(https?://[^\s\"'`\)\]]+)")
PKG_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
NAMED_ARG_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(==|>=|<=|~=|>|<)?(.*)$")


def _attested(rec: dict | None) -> bool:
    return bool(rec) and str(rec.get("attested_by", "")).lower() not in (
        "", "self", "tofu", "none", "unverified")


def _version_for(evidence: Evidence, name: str) -> tuple[str | None, str | None]:
    """(version, abstain-reason) for a package from registry evidence."""
    rec = evidence.package(name)
    if not rec:
        return None, (f"no registry evidence for package '{name}': "
                      "SkillSentry does not guess versions")
    age = rec.get("version_age_days")
    if age is not None and age < COOLDOWN_DAYS:
        return None, (f"release-age cooldown: '{name}' candidate is {age} "
                      f"day(s) old (< {COOLDOWN_DAYS}); pinning waits "
                      "(anti-rug-pull)")
    return rec.get("min_patched_version") or rec.get("version"), None


def _fetch_inventory(root: Path) -> list[dict]:
    sites = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name != "SKILL.md":
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        for i, line in enumerate(text.splitlines(), 1):
            for m in DOWNLOAD_RE.finditer(line):
                sites.append({"kind": "download", "file": rel, "line": i,
                              "url": m.group(1)})
            for m in PIP_LINE_RE.finditer(line):
                for token in m.group("args").split():
                    if token.startswith(("http://", "https://", "git+")):
                        sites.append({"kind": "url-install", "file": rel,
                                      "line": i, "url": token})
    return sites


class PinFetch(Remediator):
    class_id = "PIN_FETCH"
    rules = PIN_FETCH_RULES

    def run(self, root, findings, evidence, scan=None):
        outcomes: list[Outcome] = []
        # A3 gate: every install-time fetch site needs attested evidence.
        blockers: dict[tuple[str, int], str] = {}
        for site in _fetch_inventory(root):
            rec = evidence.fetch(site["url"])
            if site["kind"] == "download":
                if not _attested(rec):
                    blockers[(site["file"], site["line"])] = (
                        "download has no publisher-attested hash; a "
                        "first-fetch self-computed hash would be unverified "
                        "(red-team A3)")
            elif not _attested(rec):
                blockers[(site["file"], site["line"])] = (
                    "URL install source has no publisher/registry "
                    "attested evidence (red-team A3)")
        gate_reason = None
        if blockers:
            first = sorted(blockers)[0]
            gate_reason = (f"fetch inventory contains install-time fetch "
                           f"site(s) with no publisher-attested pin "
                           f"evidence: {first[0]}:{first[1]} — class "
                           "abstains entirely (red-team A3)")

        by_file: dict[str, list[dict]] = {}
        for f in findings:
            by_file.setdefault(f.file, []).append(f)

        for rel, file_findings in sorted(by_file.items()):
            path = root / rel
            suffix = path.suffix.lower()
            if suffix in INSTRUCTION_SUFFIXES:
                outcomes.extend(self._docs(path, rel, file_findings,
                                           evidence, gate_reason))
            elif suffix == ".sh":
                outcomes.extend(self._script(path, rel, file_findings,
                                             evidence, root, gate_reason))
            else:
                for f in file_findings:
                    outcomes.append(Outcome(
                        rule=f.rule, file=rel, line=f.line,
                        status="abstained",
                        detail=("install is embedded in code, not a script "
                                "or instruction file; declare the dependency "
                                "in a pinned manifest instead — SkillSentry "
                                "does not rewrite program logic in v0.1")))
        return ClassResult(class_id=self.class_id, outcomes=outcomes)

    # -- instruction files: pin the URL source to the registry --------

    def _docs(self, path, rel, findings, evidence, gate_reason):
        outcomes = []
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        changed = False
        for f in findings:
            idx = f.line - 1
            line = lines[idx] if 0 <= idx < len(lines) else ""
            if f.rule in ("PROSE_FETCH_EXECUTE", "PROSE_PIPE_INSTRUCTION",
                          "PROSE_DOWNLOAD_RUN"):
                outcomes.append(Outcome(
                    rule=f.rule, file=rel, line=f.line,
                    status="abstained",
                    detail=("narrative download-and-run instruction: the "
                            "engine flags the instruction itself, and no "
                            "mechanical rewrite clears it (verified against "
                            "SkillScan 0.10.4 — a checksum step does not "
                            "clear it). Human rewrite suggested: fetch a "
                            "version-pinned URL, verify the publisher's "
                            "checksum, then run — or drop the instruction "
                            "and declare the tool as a dependency")))
                continue
            if gate_reason:
                outcomes.append(Outcome(
                    rule=f.rule, file=rel, line=f.line,
                    status="abstained", detail=gate_reason))
                continue
            m = PIP_LINE_RE.search(line)
            url = None
            if m:
                for token in m.group("args").split():
                    if token.startswith(("http://", "https://", "git+")):
                        url = token
                        break
            if not url:
                outcomes.append(Outcome(
                    rule=f.rule, file=rel, line=f.line,
                    status="abstained",
                    detail="no URL install source on the flagged line to pin"))
                continue
            rec = evidence.fetch(url)
            package = (rec or {}).get("package")
            version, reason = None, None
            if package:
                version, reason = _version_for(evidence, package)
            if not package or not version:
                outcomes.append(Outcome(
                    rule=f.rule, file=rel, line=f.line,
                    status="abstained",
                    detail=(reason or
                            "evidence does not name the registry package "
                            "for this URL source; not guessed")))
                continue
            lines[idx] = (line[:m.start()]
                          + f"pip install {package}=={version}"
                          + line[m.end():])
            changed = True
            outcomes.append(Outcome(
                rule=f.rule, file=rel, line=f.line, status="patched",
                detail=(f"provenance-pinned: URL source replaced by the "
                        f"registry package {package}=={version} "
                        f"(publisher-attested evidence). 'Pinned' means "
                        f"the source is fixed, not that the package is "
                        f"vetted.")))
        if changed:
            path.write_text("".join(lines), encoding="utf-8")
        return outcomes

    # -- shell scripts: move installs into a pinned manifest ----------

    def _script(self, path, rel, findings, evidence, root, gate_reason):
        outcomes = []
        if gate_reason:
            for f in findings:
                outcomes.append(Outcome(
                    rule=f.rule, file=rel, line=f.line,
                    status="abstained", detail=gate_reason))
            return outcomes
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines(keepends=True)
        packages: dict[str, str] = {}
        touched_lines: set[int] = set()
        blocker = None
        for i, line in enumerate(lines):
            for m in PIP_LINE_RE.finditer(line):
                raw_args = m.group("args").split()
                if "-r" in raw_args or "--requirement" in raw_args:
                    blocker = ("script installs from a requirements file "
                               "at run time; pin that file's entries with "
                               "PIN_DEPS or by hand — moving it is not "
                               "mechanical")
                    continue
                for token in (t for t in raw_args if not t.startswith("-")):
                    if token.startswith(("http://", "https://", "git+")):
                        rec = evidence.fetch(token)
                        package = (rec or {}).get("package")
                        if not package:
                            blocker = (f"URL install source {token} has no "
                                       "registry package in evidence")
                            continue
                        version, reason = _version_for(evidence, package)
                        if reason:
                            blocker = reason
                            continue
                        packages[package] = version
                    else:
                        nm = NAMED_ARG_RE.match(token)
                        if not nm:
                            blocker = f"unparsable install argument '{token}'"
                            continue
                        version, reason = _version_for(evidence, nm.group(1))
                        if reason:
                            blocker = reason
                            continue
                        packages[nm.group(1)] = version
                touched_lines.add(i)
        if blocker or not packages:
            for f in findings:
                outcomes.append(Outcome(
                    rule=f.rule, file=rel, line=f.line,
                    status="abstained",
                    detail=blocker or "no resolvable install to move"))
            return outcomes
        kept = [line for i, line in enumerate(lines) if i not in touched_lines]
        kept.append("# SkillSentry: runtime installs removed; dependencies "
                    "are declared pinned in requirements.txt\n")
        path.write_text("".join(kept), encoding="utf-8")
        self._declare(root, packages)
        for f in findings:
            outcomes.append(Outcome(
                rule=f.rule, file=rel, line=f.line, status="patched",
                detail=("moved to manifest: the script no longer installs "
                        "packages at run time; declared pinned in "
                        "requirements.txt: "
                        + ", ".join(f"{k}=={v}" for k, v in
                                    sorted(packages.items())))))
        return outcomes

    @staticmethod
    def _declare(root: Path, packages: dict[str, str]) -> None:
        req = root / "requirements.txt"
        existing: list[str] = []
        if req.exists():
            existing = req.read_text(encoding="utf-8").splitlines()

        def name_of(line: str) -> str | None:
            m = PKG_NAME_RE.match(line.strip())
            return m.group(1).lower() if m else None

        out: list[str] = []
        replaced: set[str] = set()
        for line in existing:
            n = name_of(line)
            if n and n in {k.lower() for k in packages}:
                version = next(v for k, v in packages.items()
                               if k.lower() == n)
                out.append(f"{n}=={version}")
                replaced.add(n)
            else:
                out.append(line)
        for name, version in sorted(packages.items()):
            if name.lower() not in replaced:
                out.append(f"{name}=={version}")
        req.write_text("\n".join(out) + "\n", encoding="utf-8")
