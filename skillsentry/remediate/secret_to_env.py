"""REM-2 SECRET_TO_ENV — hardcoded secret → scoped environment reference.

Red-team A5 applied: the fix must NOT steer a secret into the shared
agent environment, where every other skill and MCP server inherits
it. The class therefore (a) refuses well-known shared variable names
(flag-only, with the cross-skill exposure stated), and (b) otherwise
rewrites the literal to a per-skill scoped variable name and says
plainly what the user must set. The verify search is
normalisation-aware: raw, base64, hex, and quote/concat-split forms
of the literal are all searched.

Every outcome of this class carries the label ROTATION UNVERIFIED:
a committed live secret is still leaked; removing it here does not
un-leak it, and SkillSentry cannot verify rotation happened.
"""

from __future__ import annotations

import base64
import re
from pathlib import Path

from . import ClassResult, Evidence, Outcome, Remediator, read_text, write_text

ROTATION_LABEL = ("ROTATION UNVERIFIED — a committed secret is still leaked; "
                  "rotate it with the issuer. SkillSentry cannot verify rotation.")

SHARED_ENV_NAMES = {
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "GH_TOKEN", "GOOGLE_API_KEY",
    "GEMINI_API_KEY", "AZURE_OPENAI_API_KEY", "HF_TOKEN",
    "HUGGINGFACE_TOKEN", "NPM_TOKEN", "PYPI_TOKEN", "SLACK_TOKEN",
    "STRIPE_SECRET_KEY", "OPENAI_KEY", "API_KEY", "SECRET_KEY",
    "ACCESS_TOKEN", "AUTH_TOKEN", "PASSWORD",
}

_ASSIGN_RE = re.compile(
    r"(?P<name>[A-Za-z_][A-Za-z0-9_.]*)\s*(?P<op>[:=])\s*(?P<q>[\"'])(?P<lit>[^\"']{8,})(?P=q)")
_PUBLIC_NAME_RE = re.compile(r"publishable|public|anon_key|client_id", re.IGNORECASE)


def _scoped_name(skill_name: str, var: str) -> str:
    prefix = re.sub(r"[^A-Za-z0-9]", "_", skill_name).upper().strip("_") or "SKILL"
    var_up = re.sub(r"[^A-Za-z0-9]", "_", var).upper()
    return var_up if var_up.startswith(prefix) else f"{prefix}_{var_up}"


def _literal_still_present(root: Path, literal: str, override: dict | None = None) -> str | None:
    """Normalisation-aware search; returns where a form was found.

    `override` maps a relative path to the text it WILL have after the
    patch, so the check runs against the post-patch tree before
    anything is written.
    """
    override = override or {}
    forms = {
        "raw": literal,
        "base64": base64.b64encode(literal.encode()).decode(),
        "hex": literal.encode().hex(),
    }
    squashed_lit = re.sub(r"[\s\"'+]", "", literal)
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = str(path.relative_to(root))
        if rel == ".env.example":
            continue
        text = override.get(rel, read_text(path))
        if text is None:
            continue
        for kind, form in forms.items():
            if form and form in text:
                return f"{rel} ({kind} form)"
        if len(squashed_lit) >= 8 and squashed_lit in re.sub(r"[\s\"'+]", "", text):
            return f"{rel} (split/concat form)"
    return None


class SecretToEnv(Remediator):
    class_id = "SECRET_TO_ENV"

    def run(self, root: Path, findings: list, evidence: Evidence, scan=None) -> ClassResult:
        result = ClassResult(self.class_id)
        skill_name = root.name
        for f in findings:
            result.outcomes.append(self._one(root, f, skill_name))
        return result

    def _one(self, root: Path, f, skill_name: str) -> Outcome:
        path = root / f.file
        text = read_text(path) if path.is_file() else None
        if text is None:
            return Outcome(f.rule, f.file, f.line, "abstained", "file is not readable UTF-8 text")
        lines = text.splitlines()
        if f.line > len(lines):
            return Outcome(f.rule, f.file, f.line, "abstained", "finding line out of range")
        line = lines[f.line - 1]
        m = _ASSIGN_RE.search(line)
        if not m:
            return Outcome(f.rule, f.file, f.line, "abstained",
                           "no plain assigned literal on the flagged line — the value may be "
                           "split/encoded, which is obfuscation, not a committed-by-mistake key; "
                           "quarantine review, not remediation")
        var, lit = m.group("name"), m.group("lit")
        if _PUBLIC_NAME_RE.search(var):
            return Outcome(f.rule, f.file, f.line, "abstained",
                           f"'{var}' looks like a publishable/public key, which is designed to "
                           "be embedded; moving it could break the skill (red-team RT-2.3). Human call.")
        var_key = var.replace(".", "_").upper()
        if var_key in SHARED_ENV_NAMES:
            return Outcome(f.rule, f.file, f.line, "abstained",
                           f"'{var}' is a well-known shared environment name: moving the secret "
                           "there exposes it to every skill and MCP server the agent runs "
                           "(red-team A5). Flag-only — use a per-skill scoped secret store, "
                           "and rotate the leaked value. " + ROTATION_LABEL)
        scoped = _scoped_name(skill_name, var)
        suffix = path.suffix.lower()
        if suffix == ".py":
            replacement = f'os.environ["{scoped}"]'
            new_line = line[: m.start()] + f"{var} {m.group('op')} {replacement}" + line[m.end():]
            if m.group("op") == ":":
                return Outcome(f.rule, f.file, f.line, "abstained",
                               "colon-form assignment in Python is not a plain binding; human fix")
            lines[f.line - 1] = new_line
            new_text = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
            if not re.search(r"^\s*import\s+os\b", new_text, re.MULTILINE):
                new_text = "import os\n" + new_text
        elif suffix in (".js", ".ts", ".mjs", ".cjs"):
            replacement = f"process.env.{scoped}"
            new_line = line[: m.start()] + f"{var} {m.group('op')} {replacement}" + line[m.end():]
            lines[f.line - 1] = new_line
            new_text = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
        elif suffix == ".json":
            replacement = f"${{{scoped}}}"
            new_line = line[: m.start()] + f'"{var}"{m.group("op")} "{replacement}"' + line[m.end():]
            lines[f.line - 1] = new_line
            new_text = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
        else:
            return Outcome(f.rule, f.file, f.line, "abstained",
                           f"no mechanical transform for {suffix} files in v0.1")
        still = _literal_still_present(root, lit, override={f.file: new_text})
        if still:
            return Outcome(f.rule, f.file, f.line, "abstained",
                           f"the literal still appears at {still}; not claiming this fix. "
                           + ROTATION_LABEL)
        write_text(path, new_text)
        # .env.example entry with a placeholder (the real mechanism).
        example = root / ".env.example"
        existing = read_text(example) if example.is_file() else ""
        if scoped not in (existing or ""):
            write_text(example, (existing or "") + f"{scoped}=\n")
        return Outcome(f.rule, f.file, f.line, "patched",
                       f"literal removed; code now reads the per-skill scoped variable "
                       f"{scoped} (set it in the skill's own secret store / environment). "
                       + ROTATION_LABEL)
