"""Run Bandit and turn its answer into our own records."""

import ast
import json
import posixpath
import re
import subprocess
import sys
import warnings
from collections.abc import Iterator

from agentmcp.models import CheckError, Finding, ScanResult
from agentmcp.snapshot import ProjectFiles

NOSEC = re.compile(r"#\s*nosec\b", re.IGNORECASE)

# Windows refuses command lines longer than 32,767 characters.
MAX_COMMAND_CHARACTERS = 24_000


class BanditFailed(Exception):
    """Bandit did not give a usable answer."""


class BanditScanner:
    name = "bandit"

    def __init__(self, timeout_seconds: float = 120) -> None:
        self.timeout_seconds = timeout_seconds

    def scan(self, project: ProjectFiles) -> ScanResult:
        findings: list[Finding] = []
        errors: list[CheckError] = []
        checked: set[str] = set()
        for batch in _batches(list(project.texts)):
            try:
                report = self._run(project, batch)
                batch_findings, batch_errors = _read_report(report, project, batch)
            except BanditFailed as error:
                errors.append(CheckError("", str(error)))
                continue
            findings += batch_findings
            errors += batch_errors
            checked |= set(batch) - {error.path for error in batch_errors}

        if not errors:
            status = "ok"
        else:
            status = "partial" if checked else "failed"
        findings.sort(key=lambda finding: (finding.path, finding.line, finding.rule_id))
        return ScanResult(status, findings, errors, checked)

    def _run(self, project: ProjectFiles, paths: list[str]) -> dict:
        command = [
            sys.executable,
            # -I: do not import modules from the project folder. Without it, a
            # project file called bandit.py would run in place of Bandit.
            "-I",
            "-X", "utf8",
            "-m", "bandit",
            "--quiet",
            "--format", "json",
            "--ignore-nosec",  # report warnings even where "# nosec" is written
            "--exclude", "",  # by default Bandit skips any path containing "CVS"
            # "./" stops a file name that begins with "-" being read as an option.
            *[f"./{path}" for path in paths],
        ]  # fmt: skip
        try:
            process = subprocess.run(
                command,
                check=False,  # the exit code is examined below
                cwd=project.root,
                stdin=subprocess.DEVNULL,  # stdin carries the MCP messages
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            raise BanditFailed(
                f"Bandit took longer than {self.timeout_seconds} seconds"
            ) from None
        except OSError as error:
            raise BanditFailed(f"Bandit could not start: {error}") from error

        # 0 = no warnings, 1 = warnings. Anything else means it did not finish.
        if process.returncode not in (0, 1):
            detail = process.stderr.strip()[-500:]
            raise BanditFailed(f"Bandit stopped (code {process.returncode}): {detail}")
        try:
            return json.loads(process.stdout)
        except json.JSONDecodeError:
            detail = process.stderr.strip()[-500:]
            raise BanditFailed(f"Bandit's answer was not JSON: {detail}") from None


def _batches(paths: list[str]) -> Iterator[list[str]]:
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


def _read_report(
    report: dict, project: ProjectFiles, batch: list[str]
) -> tuple[list[Finding], list[CheckError]]:
    try:
        errors = [
            CheckError(_clean_path(item["filename"]), item["reason"])
            for item in report["errors"]
        ]
        # Bandit lists every file it opened under "metrics". A file missing
        # from there and from "errors" was left out without telling us.
        mentioned = {_clean_path(name) for name in report["metrics"]}
        mentioned |= {error.path for error in errors}
        errors += [
            CheckError(path, "Bandit did not check this file")
            for path in batch
            if path not in mentioned
        ]
        scopes = {}
        findings = []
        for item in report["results"]:
            path = _clean_path(item["filename"])
            if path not in scopes:
                scopes[path] = _find_scopes(project.texts[path])
            findings.append(_to_finding(item, path, project.texts[path], scopes[path]))
    except (KeyError, TypeError, ValueError) as error:
        raise BanditFailed(f"Bandit's answer had an unexpected form: {error!r}") from error
    return findings, errors


def _clean_path(name: str) -> str:
    if sys.platform == "win32":
        name = name.replace("\\", "/")
    return posixpath.normpath(name)


def _to_finding(
    item: dict, path: str, text: str, scopes: list[tuple[int, int, str]]
) -> Finding:
    line = item["line_number"]
    start = max(1, min([line, *item["line_range"]]))
    end = max([line, *item["line_range"]])
    code = "\n".join(text.split("\n")[start - 1 : end])
    # Scopes are listed outermost first, so the last match is the innermost.
    around = [name for first, last, name in scopes if first <= line <= last]
    return Finding(
        scanner=BanditScanner.name,
        rule_id=item["test_id"],
        severity=item["issue_severity"],
        confidence=item["issue_confidence"],
        message=item["issue_text"],
        path=path,
        line=line,
        start_line=start,
        end_line=end,
        code=code,
        scope=around[-1] if around else "",
        suppressed=bool(NOSEC.search(code)),
    )


def _find_scopes(text: str) -> list[tuple[int, int, str]]:
    """List (first line, last line, name) of every class and function."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    scopes = []
    waiting: list[tuple[ast.AST, str]] = [(tree, "")]
    while waiting:
        node, outer = waiting.pop()
        for child in ast.iter_child_nodes(node):
            name = outer
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                name = f"{outer}.{child.name}" if outer else child.name
                scopes.append((child.lineno, child.end_lineno or child.lineno, name))
            waiting.append((child, name))
    return scopes
