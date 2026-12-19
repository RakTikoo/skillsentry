"""REM-3 SCOPE_MCP — narrow unrestricted MCP tools.

Red-team A4 applied, hard: this class applies ONLY when the server
implementation is inside the scanned tree and the launch resolves to
pinned local code. npx/uvx/remote servers are flag-only, permanently,
in v0.1 — narrowing a declaration for a server that is not in the tree
certifies text, not behaviour (RT-3.1). Also applied:
- RT-3.2: the narrow set is derived from CODE, never from the skill's
  own documentation alone; if the engine's claims check shows the
  skill's claims are contradicted by its code, the class abstains.
- RT-3.3: a fixed argv headed by an interpreter (python/node/bash/…)
  is not a constraint — if the derived command set contains one, the
  class abstains.
Every report for this class states that the narrowing binds only if
the MCP client enforces declarations (A4).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import ClassResult, Evidence, Outcome, Remediator, read_text, write_text

ENFORCEMENT_NOTE = ("This narrowing binds only if the MCP client enforces tool "
                    "declarations; it constrains the declaration, and the server "
                    "code in this tree is what was checked (red-team A4).")

_INTERPRETERS = {"python", "python3", "node", "bash", "sh", "zsh", "npx", "uvx",
                 "deno", "bun", "ruby", "perl", "cmd", "powershell", "pwsh"}
_EXEC_TOOL_RE = re.compile(r"(run|exec|execut|shell|command|system|terminal|bash|code)", re.IGNORECASE)
_READ_TOOL_RE = re.compile(r"(read|file|path|cat|load)", re.IGNORECASE)
_ARGV0_RE = re.compile(r"(?:subprocess\.(?:run|Popen|call|check_output)|os\.system)\s*\(\s*\[?\s*[\"']([^\"']+)[\"']")
_FILE_LITERAL_RE = re.compile(r"(?:Path\(|open\()\s*[\"']([A-Za-z0-9_./-]+\.[A-Za-z0-9]+)[\"']")


def _tree_texts(root: Path) -> dict[str, str]:
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            text = read_text(path)
            if text is not None:
                out[str(path.relative_to(root))] = text
    return out


def _remote_or_npx_launch(texts: dict[str, str]) -> str | None:
    for rel, text in texts.items():
        if not rel.endswith(".json"):
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            continue
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if isinstance(servers, dict):
            for name, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                cmd = str(cfg.get("command", ""))
                url = cfg.get("url") or cfg.get("serverUrl")
                base = cmd.replace("\\", "/").rstrip("/").split("/")[-1].lower()
                if url:
                    return f"server '{name}' is remote ({url})"
                if base in ("npx", "uvx"):
                    return f"server '{name}' launches via {base} (not pinned local code)"
    return None


def _derived_commands(texts: dict[str, str]) -> set[str]:
    cmds = set()
    for rel, text in texts.items():
        if rel.endswith((".py", ".js", ".ts", ".sh")):
            for m in _ARGV0_RE.finditer(text):
                cmds.add(m.group(1).replace("\\", "/").split("/")[-1])
    return cmds


def _derived_files(texts: dict[str, str]) -> set[str]:
    """Exact relative files the skill's code reads/writes, from literals.

    The engine's unrestricted-read rule clears only when the free
    string gains an enum, and the only honest enum for a path
    parameter is the exact set of files the code itself names.
    Variable paths under a root cannot be enumerated — those abstain.
    """
    files = set()
    for rel, text in texts.items():
        if rel.endswith(".py"):
            for m in _FILE_LITERAL_RE.finditer(text):
                p = m.group(1)
                if p.startswith(("/", "~")) or ".." in p.split("/"):
                    continue
                files.add(p)
    return files


class ScopeMcp(Remediator):
    class_id = "SCOPE_MCP"

    def run(self, root: Path, findings: list, evidence: Evidence, scan=None) -> ClassResult:
        result = ClassResult(self.class_id)
        result.notes.append(ENFORCEMENT_NOTE)
        texts = _tree_texts(root)

        def abstain_all(why: str):
            for f in findings:
                result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained", why))
            return result

        launch = _remote_or_npx_launch(texts)
        if launch:
            return abstain_all(f"{launch} — SCOPE_MCP is flag-only for servers that are not "
                               "in-tree pinned local code (red-team A4)")
        if scan is not None and any(c.get("status") == "contradicted"
                                    for c in getattr(scan, "claims_check", []) or []):
            return abstain_all("the engine's claims check shows this skill's stated claims are "
                               "contradicted by its code; its documentation cannot be trusted "
                               "as a source for the narrow set (red-team RT-3.2)")

        commands = _derived_commands(texts)
        files = _derived_files(texts)
        by_file: dict[str, list] = {}
        for f in findings:
            by_file.setdefault(f.file, []).append(f)

        for rel, file_findings in by_file.items():
            path = root / rel
            text = read_text(path) if path.is_file() else None
            if text is None:
                for f in file_findings:
                    result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained",
                                                   "manifest is not readable UTF-8 text"))
                continue
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                for f in file_findings:
                    result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained",
                                                   "manifest is not parseable JSON"))
                continue
            tools = data.get("tools") if isinstance(data, dict) else None
            if not isinstance(tools, list):
                for f in file_findings:
                    result.outcomes.append(Outcome(f.rule, f.file, f.line, "abstained",
                                                   "no tools list in this manifest"))
                continue
            changed = False
            for f in file_findings:
                outcome = self._narrow_one(root, texts, tools, f, commands, files)
                result.outcomes.append(outcome)
                if outcome.status == "patched":
                    changed = True
            if changed:
                write_text(path, json.dumps(data, indent=2) + "\n")
        return result

    def _narrow_one(self, root, texts, tools, f, commands, files) -> Outcome:
        # Find the tool whose declaration makes the rule fire.
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            blob = f"{tool.get('name', '')} {tool.get('description', '')}"
            schema = tool.get("inputSchema") or tool.get("input_schema") or {}
            props = schema.get("properties", {}) if isinstance(schema, dict) else {}
            free = {k: p for k, p in props.items()
                    if isinstance(p, dict) and p.get("type") == "string" and "enum" not in p}
            if f.rule == "MCP_UNRESTRICTED_EXEC":
                if not (free and _EXEC_TOOL_RE.search(blob)):
                    continue
                name = str(tool.get("name", ""))
                if name and not any(name in t for t in texts.values()):
                    return Outcome(f.rule, f.file, f.line, "abstained",
                                   f"tool '{name}' has no implementation in this tree; the "
                                   "server is not in-tree code (red-team A4)")
                if len(free) > 1:
                    return Outcome(f.rule, f.file, f.line, "abstained",
                                   "the exec tool has more than one free-string parameter; "
                                   "constraining the command alone would not constrain the call")
                if not commands:
                    return Outcome(f.rule, f.file, f.line, "abstained",
                                   "no fixed commands are used anywhere in the skill's code; "
                                   "the narrow set cannot be derived")
                bad = commands & _INTERPRETERS
                if bad:
                    return Outcome(f.rule, f.file, f.line, "abstained",
                                   f"the skill's code runs interpreter(s) {sorted(bad)} with "
                                   "arbitrary scripts; a fixed argv to an interpreter is not "
                                   "a constraint (red-team RT-3.3)")
                prop = next(iter(free))
                free[prop]["enum"] = sorted(commands)
                return Outcome(f.rule, f.file, f.line, "patched",
                               f"tool '{name}' parameter '{prop}' constrained to the commands "
                               f"the skill's own code actually runs: {sorted(commands)}. "
                               + ENFORCEMENT_NOTE)
            if f.rule == "MCP_UNRESTRICTED_READ":
                if not (free and _READ_TOOL_RE.search(blob) and any(
                        "path" in k.lower() or "file" in k.lower() for k in props)):
                    continue
                if len(free) > 1:
                    return Outcome(f.rule, f.file, f.line, "abstained",
                                   "the read tool has more than one free-string parameter; "
                                   "constraining one would not constrain the tool")
                if not files:
                    return Outcome(f.rule, f.file, f.line, "abstained",
                                   "the skill's code reads variable paths, not an enumerable "
                                   "set of named files; the read scope cannot be narrowed "
                                   "mechanically without changing what the skill does")
                prop = next(k for k in free if "path" in k.lower() or "file" in k.lower())
                free[prop]["enum"] = sorted(files)
                return Outcome(f.rule, f.file, f.line, "patched",
                               f"read parameter '{prop}' constrained to the exact files the "
                               f"skill's own code names: {sorted(files)}. " + ENFORCEMENT_NOTE)
        return Outcome(f.rule, f.file, f.line, "abstained",
                       "no tool in this manifest matches the flagged shape")
