"""Work that every scanner needs: running a program and reading source code."""

import ast
import posixpath
import subprocess
import sys
import warnings
from collections.abc import Iterator
from pathlib import Path

from agentmcp.models import CheckError, Finding, ScanResult, Status

# Windows refuses command lines longer than 32,767 characters.
MAX_COMMAND_CHARACTERS = 24_000


class ScannerFailed(Exception):
    """A scanner did not give a usable answer."""


def run_program(
    name: str,
    command: list[str],
    folder: Path,
    timeout_seconds: float,
    environment: dict[str, str] | None = None,
    good_codes: tuple[int, ...] = (0, 1),
) -> str:
    """Run a scanner in the project folder and return what it printed."""
    try:
        process = subprocess.run(
            command,
            check=False,  # the exit code is examined below
            cwd=folder,
            env=environment,
            stdin=subprocess.DEVNULL,  # stdin carries the MCP messages
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        raise ScannerFailed(f"{name} took longer than {timeout_seconds} seconds") from None
    except OSError as error:
        raise ScannerFailed(f"{name} could not start: {error}") from error
    # Usually 0 = no warnings and 1 = warnings. Others mean it did not finish.
    if process.returncode not in good_codes:
        detail = process.stderr.strip()[-500:]
        raise ScannerFailed(f"{name} stopped (code {process.returncode}): {detail}")
    return process.stdout


def batches(paths: list[str]) -> Iterator[list[str]]:
    """Split a long list of files into several shorter command lines."""
    batch: list[str] = []
    size = 0
    for path in paths:
        cost = len(path) + 5  # "./", quotes and a space
        if batch and size + cost > MAX_COMMAND_CHARACTERS:
            yield batch
            batch, size = [], 0
        batch.append(path)
        size += cost
    if batch:
        yield batch


def make_result(
    paths: list[str],
    findings: list[Finding],
    errors: list[CheckError],
    unchecked: set[str],
    secrets: dict[Finding, str],
) -> ScanResult:
    status: Status = "ok"
    if unchecked:
        status = "failed" if unchecked >= set(paths) else "partial"
    findings.sort(key=lambda finding: (finding.path, finding.line, finding.rule_id))
    return ScanResult(status, findings, errors, unchecked, secrets)


def clean_path(name: str) -> str:
    if sys.platform == "win32":
        name = name.replace("\\", "/")
    return posixpath.normpath(name)


def code_between(text: str, start: int, end: int) -> str:
    return "\n".join(text.split("\n")[start - 1 : end])


class Scopes:
    """Tells which class or function a line belongs to."""

    def __init__(self, text: str) -> None:
        self._scopes: list[tuple[int, int, str]] = []
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return  # not Python, or broken Python: every scope is ""
        waiting: list[tuple[ast.AST, str]] = [(tree, "")]
        while waiting:
            node, outer = waiting.pop()
            for child in ast.iter_child_nodes(node):
                name = outer
                if isinstance(
                    child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
                ):
                    name = f"{outer}.{child.name}" if outer else child.name
                    last = child.end_lineno or child.lineno
                    self._scopes.append((child.lineno, last, name))
                waiting.append((child, name))

    def at(self, line: int) -> str:
        # Outer scopes are listed before inner ones, so the last match is innermost.
        around = [name for first, last, name in self._scopes if first <= line <= last]
        return around[-1] if around else ""
