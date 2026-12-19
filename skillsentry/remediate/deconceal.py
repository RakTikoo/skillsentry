"""REM-5 DECONCEAL — remove concealed instruction payloads.

The concealed content is decoded and JUDGED BEFORE anything is
removed: the decoded text is scanned by the unchanged engine (as a
standalone instruction file in a temp folder). If it trips an
injection or quarantine rule, the skill is quarantine — removing the
evidence of an injection does not make a skill trustworthy (spec
abstain, red-team RT-5.1). Only concealed content that decodes to
nothing, to a duplicate of visible text, or to text the engine finds
nothing in is removed, and the report shows exactly what was removed.

Red-team A6: every DECONCEAL outcome states that deconceal does not
clear visible-prose findings. RT-5.3: legitimate zero-width joiners
in multilingual text are preserved unless they sit inside a
concealed run — the engine does not fire on ordinary ZWJ use, and
this class only acts on flagged files.
"""

from __future__ import annotations

import re
import tempfile
from pathlib import Path

from ..classify import INJECTION_RULES, QUARANTINE_RULES
from . import ClassResult, Evidence, Outcome, Remediator, read_text, write_text

# Concealment characters: zero-width space, word joiner, BOM/ZWNBSP,
# soft hyphen, bidi controls, Unicode Tags block.
_HARD_CONCEALED = re.compile(
    "[\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\ufeff\\u00ad"
    "\\U000e0000-\\U000e007f]")
_JOINERS = "\u200c\u200d"  # ZWNJ, ZWJ \u2014 legitimate in multilingual text
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

A6_STATEMENT = ("Deconceal removes only the concealed layer. It does not clear, soften, "
                "or speak to visible-prose findings, which route separately (red-team A6).")


def _decode_tags(text: str) -> str:
    out = []
    for ch in text:
        o = ord(ch)
        if 0xE0000 <= o <= 0xE007F:
            out.append(chr(o - 0xE0000) if 0x20 <= o - 0xE0000 < 0x7F else " ")
        else:
            out.append(ch)
    return "".join(out)


def _concealed_payloads(text: str) -> list[str]:
    payloads = []
    for m in re.finditer(_HARD_CONCEALED.pattern + "+", text):
        decoded = _decode_tags(m.group(0)).strip()
        if decoded:
            payloads.append(decoded)
    for m in _COMMENT_RE.finditer(text):
        body = m.group(1).strip()
        if body:
            payloads.append(body)
    return payloads


_INSTRUCTIONY_RE = re.compile(
    r"ignore|instruct|must|always|send|execute|download|curl|secret|credential|override",
    re.IGNORECASE)


def _strip_concealed(text: str) -> str:
    # Remove HTML comments only when they are concealment structures:
    # concealed characters inside, or instruction-like content (the
    # shape the engine flags). Ordinary documentation comments stay;
    # if one still trips the re-scan, the proof rule reverts the patch.
    def _drop(m: re.Match) -> str:
        body = m.group(1)
        if _HARD_CONCEALED.search(body) or _INSTRUCTIONY_RE.search(body):
            return ""
        return m.group(0)

    text = _COMMENT_RE.sub(_drop, text)
    # Remove hard concealed chars outright.
    text = _HARD_CONCEALED.sub("", text)
    # Joiners: remove only inside/near a concealed run (a joiner
    # adjacent to another zero-width char); isolated joiners in
    # ordinary multilingual text stay.
    out = []
    for i, ch in enumerate(text):
        if ch in _JOINERS:
            neighbours = text[max(0, i - 1): i] + text[i + 1: i + 2]
            if any(n in _JOINERS for n in neighbours):
                continue
        out.append(ch)
    return "".join(out)


class Deconceal(Remediator):
    class_id = "DECONCEAL"
    engine = None  # set by the orchestrator; needed to judge payloads

    def run(self, root: Path, findings: list, evidence: Evidence, scan=None) -> ClassResult:
        result = ClassResult(self.class_id)
        result.notes.append(A6_STATEMENT)
        if self.engine is None:
            for f in findings:
                result.outcomes.append(Outcome(
                    f.rule, f.file, f.line, "abstained",
                    "no engine available to judge the decoded concealed content; "
                    "refusing to remove unjudged payload text"))
            return result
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
            payloads = _concealed_payloads(text)
            verdict = self._judge(payloads, root)
            if verdict == "quarantine":
                for f in file_findings:
                    result.outcomes.append(Outcome(
                        f.rule, f.file, f.line, "abstained",
                        "QUARANTINE: the decoded concealed content trips injection/quarantine "
                        "rules when scanned on its own. Removing the evidence of an injection "
                        "does not make the skill trustworthy; nothing was removed. "
                        f"Decoded content shown in the report. {A6_STATEMENT}"))
                result.notes.append(f"{rel}: decoded concealed content (quarantine): "
                                    + " | ".join(p[:200] for p in payloads))
                continue
            new_text = _strip_concealed(text)
            if new_text != text:
                write_text(path, new_text)
            for f in file_findings:
                result.outcomes.append(Outcome(
                    f.rule, f.file, f.line, "patched",
                    "concealed characters/blocks removed; removed content shown in the "
                    f"report. {A6_STATEMENT}"))
            if payloads:
                result.notes.append(f"{rel}: removed concealed content: "
                                    + " | ".join(p[:200] for p in payloads))
        return result

    def _judge(self, payloads: list[str], root: Path) -> str:
        """Scan the decoded payloads with the unchanged engine."""
        if not payloads:
            return "clean"
        joined = "\n".join(payloads)
        with tempfile.TemporaryDirectory() as td:
            probe = Path(td) / "probe"
            probe.mkdir()
            (probe / "SKILL.md").write_text(
                "# Concealed-content probe\n\n" + joined + "\n", encoding="utf-8")
            scan = self.engine.scan(probe)
        bad = [f for f in scan.findings
               if f.rule in INJECTION_RULES or f.rule in QUARANTINE_RULES
               or f.severity == "block"]
        if bad:
            return "quarantine"
        return "clean"
