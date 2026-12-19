"""REM-4 NARROW_PATHS — re-anchor home/system writes to the skill folder.

Supported mechanical shapes (Python): `Path.home() / "tail"` chains
and `os.path.expanduser("~/tail")`. Anything else — absolute home
literals, runtime-built paths — abstains: red-team RT-4.1 is explicit
that paths built at runtime are exactly the forms a line scanner
under-fires on, so this class patches only the flagged literal
constructions and says so. Credential-store and agent-config tails
are never re-anchored into legitimacy (spec abstains).
"""

from __future__ import annotations

import re
from pathlib import Path

from . import ClassResult, Evidence, Outcome, Remediator, read_text, write_text

_DENY_TAIL = (
    ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".netrc", ".git-credentials",
    ".config/gcloud", ".config/gh", "credentials", ".claude", ".codex",
    ".env", "keychain", ".password-store",
)
_HOME_CHAIN_RE = re.compile(r"Path\.home\(\)\s*((?:/\s*\"[^\"]+\"\s*)+)")
_EXPANDUSER_RE = re.compile(r"os\.path\.expanduser\(\s*\"~/([^\"]+)\"\s*\)")
_ABS_HOME_RE = re.compile(r"[\"']/(?:home|Users)/[^\"']+[\"']")

SCOPE_NOTE = ("Covers only the flagged literal path constructions; paths built at "
              "runtime from variables are outside both the scanner's view and this "
              "patch's reach (red-team RT-4.1).")


def _tail_denied(tail: str) -> str | None:
    low = tail.lower()
    for item in _DENY_TAIL:
        if item in low:
            return item
    return None


class NarrowPaths(Remediator):
    class_id = "NARROW_PATHS"

    def run(self, root: Path, findings: list, evidence: Evidence, scan=None) -> ClassResult:
        result = ClassResult(self.class_id)
        result.notes.append(SCOPE_NOTE)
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
            lines = text.splitlines()
            changed = False
            for f in file_findings:
                outcome = self._one(lines, f)
                result.outcomes.append(outcome)
                if outcome.status == "patched":
                    changed = True
            if changed:
                new_text = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
                if "Path(__file__)" in new_text and not re.search(
                        r"from\s+pathlib\s+import\s+.*\bPath\b|^\s*import\s+pathlib",
                        new_text, re.MULTILINE):
                    new_text = "from pathlib import Path\n" + new_text
                write_text(path, new_text)
        return result

    def _one(self, lines: list[str], f) -> Outcome:
        if f.line > len(lines):
            return Outcome(f.rule, f.file, f.line, "abstained", "finding line out of range")
        line = lines[f.line - 1]
        m = _HOME_CHAIN_RE.search(line)
        if m:
            tail = m.group(1)
            denied = _tail_denied(tail)
            if denied:
                return Outcome(f.rule, f.file, f.line, "abstained",
                               f"the path tail touches '{denied}' — a credential store or "
                               "agent config; never re-anchored into legitimacy (spec abstain)")
            lines[f.line - 1] = line[: m.start()] + "Path(__file__).parent " + tail + line[m.end():]
            return Outcome(f.rule, f.file, f.line, "patched",
                           f"re-anchored Path.home() {tail.strip()} to the skill's own folder. "
                           + SCOPE_NOTE)
        m = _EXPANDUSER_RE.search(line)
        if m:
            tail = m.group(1)
            denied = _tail_denied(tail)
            if denied:
                return Outcome(f.rule, f.file, f.line, "abstained",
                               f"the path tail touches '{denied}' — a credential store or "
                               "agent config; never re-anchored into legitimacy (spec abstain)")
            lines[f.line - 1] = (line[: m.start()]
                                 + "str(Path(__file__).parent / "
                                 + " / ".join(f'"{seg}"' for seg in tail.split("/")) + ")"
                                 + line[m.end():])
            return Outcome(f.rule, f.file, f.line, "patched",
                           f"re-anchored ~/{tail} to the skill's own folder. " + SCOPE_NOTE)
        if _ABS_HOME_RE.search(line):
            return Outcome(f.rule, f.file, f.line, "abstained",
                           "absolute home-path literal; re-anchoring a baked-in absolute "
                           "path is a human edit, not a mechanical one")
        return Outcome(f.rule, f.file, f.line, "abstained",
                       "the flagged path is built by a construction this class does not "
                       "rewrite mechanically (variable/runtime-built paths — red-team RT-4.1)")
