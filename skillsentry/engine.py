"""Engine bridge: locate SkillScan and run it, unchanged.

Resolution order (no network, no fallback scanner):
  1. $SKILLSENTRY_SKILLSCAN_SRC — path to a SkillScan source tree
     (the directory containing the `skillscan` package).
  2. An installed `skillscan` package importable by this Python.
  3. A `skillscan` executable on PATH.

If none is found, or the engine is not the pinned version
(skillsentry.ENGINE_VERSION), every operation fails with a plain
error (exit 3 semantics) instead of improvising a scanner.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import ENGINE_NAME, ENGINE_VERSION

ENV_SRC = "SKILLSENTRY_SKILLSCAN_SRC"


class EngineError(Exception):
    """The engine is missing, the wrong version, or failed to run."""


@dataclass
class Finding:
    rule: str
    severity: str  # "block" | "caution" | "note"
    file: str
    line: int
    reason: str = ""
    evidence: str = ""
    count: int = 1
    owasp: str = ""

    def key(self):
        return (self.rule, self.file, self.severity)


@dataclass
class ScanResult:
    target: str
    verdict: str  # BLOCK | CAUTION | PASS
    exit_code: int
    scanned_files: int
    skipped_files: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    claims_check: list = field(default_factory=list)
    engine_version: str = ""

    @property
    def scan_incomplete(self) -> bool:
        return any(f.rule == "SCAN_INCOMPLETE" for f in self.findings) or bool(self.skipped_files)

    def findings_for(self, rule=None, file=None):
        return [f for f in self.findings
                if (rule is None or f.rule == rule) and (file is None or f.file == file)]


@dataclass
class Engine:
    """A located, version-verified SkillScan engine."""

    kind: str            # "src" | "installed" | "path"
    src: Path | None     # source tree root when kind == "src"/"installed"
    executable: str | None
    version: str

    def _base_cmd(self) -> list[str]:
        if self.kind in ("src", "installed"):
            return [sys.executable, "-m", "skillscan"]
        return [self.executable]

    def _env(self) -> dict:
        env = dict(os.environ)
        if self.kind == "src":
            env["PYTHONPATH"] = str(self.src) + os.pathsep + env.get("PYTHONPATH", "")
        return env

    def run(self, args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            self._base_cmd() + args,
            capture_output=True, text=True, env=self._env(),
            cwd=str(cwd) if cwd else None, timeout=600,
        )

    def scan(self, folder: Path) -> ScanResult:
        proc = self.run([str(folder), "--format", "json"])
        if proc.returncode == 3 or not proc.stdout.strip():
            raise EngineError(
                f"SkillScan failed to scan {folder} (exit {proc.returncode}): "
                f"{proc.stderr.strip()[:400] or proc.stdout.strip()[:400]}")
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise EngineError(f"SkillScan returned unparseable output: {exc}") from exc
        findings = [Finding(rule=f["rule"], severity=f["severity"], file=f["file"],
                            line=f.get("line", 0), reason=f.get("reason", ""),
                            evidence=f.get("evidence", ""), count=f.get("count", 1),
                            owasp=f.get("owasp", ""))
                    for f in data.get("findings", [])]
        return ScanResult(
            target=data["target"], verdict=data["verdict"],
            exit_code=data["exit_code"], scanned_files=data.get("scanned_files", 0),
            skipped_files=data.get("skipped_files", []), findings=findings,
            claims_check=data.get("claims_check", []), engine_version=self.version,
        )

    def pin(self, folder: Path, pinfile: Path) -> subprocess.CompletedProcess:
        """Engine pinwatch: write a fingerprint pin for a folder."""
        return self.run([str(folder), "--pin", str(pinfile)])

    def check_pin(self, folder: Path, pinfile: Path) -> subprocess.CompletedProcess:
        """Engine pinwatch: 0 unchanged, 1 files-changed, 2 scan-changed, 3 error."""
        return self.run([str(folder), "--check-pin", str(pinfile)])


def _probe_version(cmd_env: tuple[list[str], dict]) -> str | None:
    cmd, env = cmd_env
    try:
        proc = subprocess.run(
            cmd + ["-c", "import skillscan; print(skillscan.__version__)"],
            capture_output=True, text=True, env=env, timeout=60)
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def locate_engine() -> Engine:
    """Find SkillScan and verify it is exactly the pinned version."""
    candidates: list[Engine] = []

    src_env = os.environ.get(ENV_SRC)
    if src_env:
        src = Path(src_env).expanduser()
        if not (src / "skillscan" / "__init__.py").is_file():
            raise EngineError(
                f"{ENV_SRC}={src_env} does not contain a skillscan package; "
                "refusing to fall back to a different scanner.")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(src) + os.pathsep + env.get("PYTHONPATH", "")
        version = _probe_version(([sys.executable], env))
        if version is None:
            raise EngineError(f"could not import skillscan from {src_env}")
        candidates.append(Engine("src", src, None, version))
    else:
        # Installed package?
        version = _probe_version(([sys.executable], dict(os.environ)))
        if version is not None:
            src = None
            try:
                proc = subprocess.run(
                    [sys.executable, "-c",
                     "import skillscan, pathlib; print(pathlib.Path(skillscan.__file__).parent.parent)"],
                    capture_output=True, text=True, timeout=60)
                if proc.returncode == 0 and proc.stdout.strip():
                    src = Path(proc.stdout.strip())
            except Exception:
                src = None
            candidates.append(Engine("installed", src, None, version))
        exe = shutil.which("skillscan")
        if exe:
            try:
                proc = subprocess.run([exe, "--help"], capture_output=True, text=True, timeout=60)
                if proc.returncode == 0:
                    candidates.append(Engine("path", None, exe, "unknown"))
            except Exception:
                pass

    if not candidates:
        raise EngineError(
            "SkillScan engine not found. Set SKILLSENTRY_SKILLSCAN_SRC to a "
            "SkillScan source tree, or install the skillscan package. "
            "SkillSentry never substitutes a home-grown scanner.")

    for cand in candidates:
        if cand.version == ENGINE_VERSION:
            return cand
    found = ", ".join(f"{c.kind}:{c.version}" for c in candidates)
    raise EngineError(
        f"SkillScan version mismatch: this build is pinned to {ENGINE_NAME} "
        f"{ENGINE_VERSION} (proofs and pins are version-bound); found {found}. "
        "Refusing to run against a different engine.")
