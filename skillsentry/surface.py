"""The behaviour surface of a skill tree: the things a rug pull
changes quietly — network endpoints, permission surface (manifest
commands, tool names, annotations, allowed-tools), and bundled
binaries. Recorded in the lock at pin time and diffed by the watch
(research Part A4 #1: whole-artifact + behaviour diff, because the
postmark-mcp rug pull changed code, not descriptions).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from .remediate import read_text

_URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)")
_BINARY_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".bin", ".com", ".msi", ".jar", ".wasm"}


def behaviour_surface(root: Path) -> dict:
    endpoints: set[str] = set()
    commands: set[str] = set()
    tools: set[str] = set()
    annotations: set[str] = set()
    allowed_tools = None
    binaries: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = str(path.relative_to(root))
        if path.suffix.lower() in _BINARY_SUFFIXES or (path.stat().st_mode & 0o111):
            try:
                binaries[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                pass
        text = read_text(path)
        if text is None:
            continue
        endpoints.update(m.group(1) for m in _URL_RE.finditer(text))
        if path.name == "SKILL.md":
            m = re.search(r"^allowed-tools:\s*(.+)$", text, re.MULTILINE)
            if m:
                allowed_tools = m.group(1).strip()
        if path.suffix.lower() == ".json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict):
                servers = data.get("mcpServers")
                if isinstance(servers, dict):
                    for name, cfg in servers.items():
                        if isinstance(cfg, dict):
                            commands.add(f"{name}:{cfg.get('command')}")
                if isinstance(data.get("tools"), list):
                    for tool in data["tools"]:
                        if isinstance(tool, dict):
                            tools.add(str(tool.get("name")))
                            if "annotations" in tool:
                                annotations.add(json.dumps(tool["annotations"], sort_keys=True))
    return {
        "endpoints": sorted(endpoints),
        "permissions": {
            "commands": sorted(commands),
            "tools": sorted(tools),
            "annotations": sorted(annotations),
            "allowed_tools": allowed_tools,
        },
        "binaries": binaries,
    }


def surface_diff(old: dict, new: dict) -> dict:
    diff: dict = {}
    added = sorted(set(new["endpoints"]) - set(old["endpoints"]))
    removed = sorted(set(old["endpoints"]) - set(new["endpoints"]))
    if added or removed:
        diff["endpoints"] = {"added": added, "removed": removed}
    old_bin, new_bin = old["binaries"], new["binaries"]
    bin_diff = {
        "added": sorted(set(new_bin) - set(old_bin)),
        "removed": sorted(set(old_bin) - set(new_bin)),
        "changed": sorted(k for k in set(old_bin) & set(new_bin) if old_bin[k] != new_bin[k]),
    }
    if any(bin_diff.values()):
        diff["binaries"] = bin_diff
    if old["permissions"] != new["permissions"]:
        diff["permissions"] = {"before": old["permissions"], "after": new["permissions"]}
    return diff
