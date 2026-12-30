"""Run Betterleaks (passwords and keys) and turn its answer into our records."""

import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path, PurePosixPath

from agentmcp.models import CheckError, Finding, ScanResult
from agentmcp.scanners.common import (
    ScannerFailed,
    Scopes,
    batches,
    clean_path,
    code_between,
    make_result,
    run_program,
)
from agentmcp.snapshot import PYTHON_SUFFIXES, ProjectFiles

ALLOW_MARK = re.compile(r"(?:betterleaks|gitleaks):allow", re.IGNORECASE)


class BetterleaksScanner:
    name = "betterleaks"

    def __init__(self, timeout_seconds: float = 120) -> None:
        self.timeout_seconds = timeout_seconds

    def scan(self, project: ProjectFiles) -> ScanResult:
        private = _private_env_files(project)
        project.skipped.extend(f"{path} (private: ignored by Git)" for path in private)
        paths = [path for path in project.texts if path not in private]
        errors: list[CheckError] = []
        unchecked: set[str] = set()
        secrets: dict[Finding, str] = {}
        for batch in batches(paths):
            try:
                secrets |= _read_report(self._run(project, batch), project)
            except ScannerFailed as error:
                errors.append(CheckError("", str(error)))
                unchecked |= set(batch)
        return make_result(paths, list(secrets), errors, unchecked, secrets)

    def _run(self, project: ProjectFiles, paths: list[str]) -> dict:
        command = [
            _program(),
            "filesystem",
            # Never send a key we find to the company that issued it.
            "--validate=false",
            "--analyze=false",
            # Report keys even where "betterleaks:allow" is written.
            "--no-allow-signatures",
            "--max-archive-depth=0",
            "--no-banner",
            "--silent",
            "--log-level=error",
            # Print the report. It holds the real keys, so it must not be a file.
            "--output=-",
            *[f"./{path}" for path in paths],
        ]
        # Settings can also come from the environment; do not accept any.
        environment = {
            name: value
            for name, value in os.environ.items()
            if not name.upper().startswith("BETTERLEAKS")
        }
        output = run_program(
            "Betterleaks", command, project.root, self.timeout_seconds, environment
        )
        try:
            report = json.loads(output)
            state = report["scan"]["state"]
        except (ValueError, KeyError, TypeError):
            # Do not quote the answer: it may contain keys.
            raise ScannerFailed("Betterleaks' answer could not be read") from None
        # The exit code is the same for "found keys" and "stopped half way".
        if state != "complete":
            raise ScannerFailed("Betterleaks did not finish checking")
        return report


def _program() -> str:
    """Betterleaks is installed beside our own Python."""
    name = "betterleaks.exe" if sys.platform == "win32" else "betterleaks"
    return str(Path(sysconfig.get_path("scripts"), name))


def _private_env_files(project: ProjectFiles) -> set[str]:
    """Find ".env" files that Git ignores.

    Moving a key from the code to such a file is the right repair, so it must
    not be reported as a new problem. If Git does not ignore the file, the key
    would be shared with the code, and we do report it.
    """
    candidates = [
        path for path in project.texts if PurePosixPath(path).name.startswith(".env")
    ]
    git = shutil.which("git")
    if not candidates or not git:
        return set()
    try:
        answer = subprocess.run(
            [git, "-c", "core.fsmonitor=false", "check-ignore", "-z", "--stdin"],
            check=False,  # 1 = none are ignored, 128 = not a Git project
            cwd=project.root,
            input="\0".join(candidates),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return set()
    if answer.returncode != 0:
        return set()
    return set(candidates) & set(answer.stdout.split("\0"))


def _read_report(report: dict, project: ProjectFiles) -> dict[Finding, str]:
    scopes: dict[str, Scopes] = {}
    found = {}
    try:
        for item in report["findings"]:
            place = item["location"]
            path = clean_path(place["path"])
            text = project.texts[path]
            if path not in scopes:
                is_python = PurePosixPath(path).suffix.lower() in PYTHON_SUFFIXES
                scopes[path] = Scopes(text if is_python else "")
            start = place["start_line"]
            end = place["end_line"]
            code = code_between(text, start, end)
            finding = Finding(
                scanner=BetterleaksScanner.name,
                rule_id=item["rule_id"],
                severity="HIGH",  # Betterleaks gives none; any leaked key is serious
                confidence=item.get("confidence", "undefined").upper(),
                message=item["description"],
                path=path,
                line=start,
                start_line=start,
                end_line=end,
                code=code,
                code_id="",  # filled in by privacy.py
                scope=scopes[path].at(start),
                suppressed=bool(ALLOW_MARK.search(code)),
            )
            found[finding] = item["match"]["value"]
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        kind = type(error).__name__
        raise ScannerFailed(
            f"Betterleaks' answer had an unexpected form ({kind})"
        ) from None
    return found
