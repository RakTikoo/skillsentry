"""Shared test helpers: build skill folders in temp dirs."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

os.environ.setdefault(
    "SKILLSENTRY_SKILLSCAN_SRC",
    str(Path.home() / "workspace" / "agentic-spikes" / "skillscan-v08-src"))

from skillsentry.engine import locate_engine  # noqa: E402

ENGINE = None


def engine():
    global ENGINE
    if ENGINE is None:
        ENGINE = locate_engine()
    return ENGINE


def make_skill(files: dict[str, str], name: str = "testskill") -> Path:
    root = Path(tempfile.mkdtemp(prefix="skillsentry-test-")) / name
    root.mkdir(parents=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


def cleanup(*paths: Path) -> None:
    for p in paths:
        shutil.rmtree(p, ignore_errors=True)
        if p.parent.name.startswith("skillsentry-test-"):
            shutil.rmtree(p.parent, ignore_errors=True)
