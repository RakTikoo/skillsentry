"""Remediation classes: one module per class in REMEDIATION_CLASSES.md.

Shared contract: a class receives the (copied) tree, its findings, and
an evidence bundle. It either edits files in the copy and reports the
finding patched, or abstains with a named reason and edits nothing for
that finding. Classes never touch the original tree, never use a
scanner exception/suppression, and never edit the scanner.

Evidence: facts SkillSentry cannot know offline (a publisher's hash
for a download, the current patched version of a package) come from an
evidence file supplied by the operator — produced by an online step
outside the core path (e.g. PhantomDep PR Gate for dependency facts).
No evidence, no patch: the class abstains and says what evidence it
needs. The core path makes no network calls.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

COOLDOWN_DAYS = int(os.environ.get("SKILLSENTRY_COOLDOWN_DAYS", "7"))


@dataclass
class Outcome:
    rule: str
    file: str
    line: int
    status: str            # "patched" | "abstained"
    detail: str = ""


@dataclass
class ClassResult:
    class_id: str
    outcomes: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    @property
    def patched(self):
        return [o for o in self.outcomes if o.status == "patched"]

    @property
    def abstained(self):
        return [o for o in self.outcomes if o.status == "abstained"]


class Evidence:
    """Operator-supplied external facts (skillsentry-evidence/1)."""

    def __init__(self, data: dict | None = None):
        data = data or {}
        self.fetches: dict = data.get("fetches", {})
        self.packages: dict = data.get("packages", {})
        self.deps: dict = data.get("deps", {})

    @classmethod
    def load(cls, path: Path | None) -> "Evidence":
        if path is None:
            return cls()
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("format") != "skillsentry-evidence/1":
            raise ValueError(f"{path}: not a skillsentry-evidence/1 file")
        return cls(data)

    def fetch(self, url: str) -> dict | None:
        return self.fetches.get(url)

    def package(self, name: str) -> dict | None:
        return self.packages.get(name)

    def dep(self, name: str) -> dict | None:
        return self.deps.get(name)


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def write_text(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


class Remediator:
    class_id = "?"

    def run(self, root: Path, findings: list, evidence: Evidence, scan=None) -> ClassResult:
        raise NotImplementedError


def get_remediators() -> dict[str, Remediator]:
    from .deconceal import Deconceal
    from .narrow_paths import NarrowPaths
    from .pin_deps import PinDeps
    from .pin_fetch import PinFetch
    from .scope_mcp import ScopeMcp
    from .secret_to_env import SecretToEnv

    classes = [PinFetch(), SecretToEnv(), ScopeMcp(), NarrowPaths(), Deconceal(), PinDeps()]
    return {c.class_id: c for c in classes}
