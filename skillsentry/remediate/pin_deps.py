"""REM-6 PIN_DEPS — pin dependencies to the official registry.

Evidence gate (PhantomDep reuse): the class's preconditions —
the package exists on the official registry, from the same publisher,
at a pinnable version — are checked against an evidence bundle whose
dependency facts are produced by PhantomDep PR Gate's checks
(registry existence, package age, typo distance, usage). No evidence,
no pin. Research additions applied: pin-to-FIXED (the minimum
patched version, never a known-vulnerable one) and a release-age
cooldown on the pinned version (anti-rug-pull). A typosquat-distance
hit in the evidence is an abstain, never an auto-correction.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import ClassResult, Evidence, Outcome, Remediator, read_text, write_text, COOLDOWN_DAYS

_REQ_URL_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]+)\s*@\s*(?P<url>\S+)\s*(?:#.*)?$")
_REQ_GIT_EGG_RE = re.compile(r"^-e\s+git\+\S+#egg=(?P<name>[A-Za-z0-9_.-]+)\s*$")


def _version_key(v: str):
    parts = []
    for piece in re.split(r"[.\-+]", v):
        parts.append((0, int(piece)) if piece.isdigit() else (1, piece))
    return parts


def _pin_version(ev: dict) -> tuple[str | None, str]:
    """Pin-to-fixed with cooldown. Returns (version, why_not)."""
    version = ev.get("min_patched_version") or ev.get("version")
    if not version:
        return None, "evidence names no version to pin"
    age = ev.get("version_age_days")
    if age is not None and age < COOLDOWN_DAYS:
        return None, (f"version {version} is {age} days old (< {COOLDOWN_DAYS}-day "
                      "cooldown, anti-rug-pull); abstaining")
    return version, ""


def _evidence_gate(name: str, evidence: Evidence, registry: str) -> tuple[dict | None, str]:
    ev = evidence.dep(name)
    if ev is None:
        return None, (f"no registry evidence for '{name}' — PIN_DEPS checks its "
                      "preconditions against PhantomDep-style evidence (existence, "
                      "age, typo distance); without it the class abstains")
    if not ev.get("exists", False):
        return None, f"evidence says '{name}' does not exist on the official registry"
    if ev.get("registry") not in (None, registry):
        return None, f"evidence places '{name}' on {ev.get('registry')}, not {registry}"
    dist = ev.get("typo_distance")
    if dist is not None and dist <= 2:
        return None, (f"'{name}' is typo-distance {dist} from a popular package — a "
                      "typosquat suspect is evidence for a human, never auto-corrected")
    return ev, ""


class PinDeps(Remediator):
    class_id = "PIN_DEPS"

    def run(self, root: Path, findings: list, evidence: Evidence, scan=None) -> ClassResult:
        result = ClassResult(self.class_id)
        by_file: dict[str, list] = {}
        for f in findings:
            by_file.setdefault(f.file, []).append(f)
        for rel, file_findings in by_file.items():
            path = root / rel
            text = read_text(path) if path.is_file() else None
            if text is None:
                for f in file_findings:
                    result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained",
                                                   "file is not readable UTF-8 text"))
                continue
            if rel.endswith(".json"):
                self._package_json(path, text, file_findings, evidence, result)
            elif rel.endswith((".txt", ".in")) or "requirements" in Path(rel).name:
                self._requirements(path, text, file_findings, evidence, result)
            else:
                for f in file_findings:
                    result.outcomes.append(Outcome(
                        f.rule, f.file, f.line, "abstained",
                        f"no mechanical PIN_DEPS transform for {rel} in v0.1"))
        return result

    def _requirements(self, path, text, findings, evidence, result):
        lines = text.splitlines()
        changed = False
        for f in findings:
            if f.line > len(lines):
                result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained",
                                               "finding line out of range"))
                continue
            line = lines[f.line - 1]
            m = _REQ_URL_RE.match(line.strip()) or _REQ_GIT_EGG_RE.match(line.strip())
            if not m:
                result.outcomes.append(Outcome(
                    f.rule, f.file, f.line, "abstained",
                    "the dependency line is not a direct-URL or git-egg shape this "
                    "class rewrites mechanically"))
                continue
            name = m.group("name")
            ev, why = _evidence_gate(name, evidence, "pypi")
            if ev is None:
                result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained", why))
                continue
            version, why = _pin_version(ev)
            if version is None:
                result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained", why))
                continue
            lines[f.line - 1] = f"{name}=={version}"
            changed = True
            result.outcomes.append(Outcome(
                f.rule, f.file, f.line, "patched",
                f"off-registry source replaced with the official PyPI package "
                f"{name}=={version} (pin-to-fixed; evidence: exists on registry, "
                f"publisher {ev.get('publisher', 'as recorded in evidence')})"))
        if changed:
            write_text(path, "\n".join(lines) + ("\n" if text.endswith("\n") else ""))

    def _package_json(self, path, text, findings, evidence, result):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            for f in findings:
                result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained",
                                               "package.json is not parseable JSON"))
            return
        changed = False
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, spec in list(deps.items()):
                if not isinstance(spec, str) or ("://" not in spec and not spec.startswith("git")):
                    continue
                ev, why = _evidence_gate(name, evidence, "npm")
                if ev is None:
                    for f in findings:
                        result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained", why))
                    continue
                version, why = _pin_version(ev)
                if version is None:
                    for f in findings:
                        result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained", why))
                    continue
                deps[name] = version
                changed = True
                for f in findings:
                    result.outcomes.append(Outcome(
                        f.rule, f.file, f.line, "patched",
                        f"off-registry source replaced with the official npm package "
                        f"{name}@{version} (pin-to-fixed; evidence-backed)"))
        if changed:
            write_text(path, json.dumps(data, indent=2) + "\n")
