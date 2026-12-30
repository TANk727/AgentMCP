"""Run Bandit (problems in Python code) and turn its answer into our records."""

import json
import re
import sys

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
from agentmcp.snapshot import ProjectFiles

NOSEC = re.compile(r"#\s*nosec\b", re.IGNORECASE)
# Rules B105, B106 and B107 print the password itself in their message.
PASSWORD_MESSAGE = re.compile(r"Possible hardcoded password: '(.*)'", re.DOTALL)


class BanditScanner:
    name = "bandit"

    def __init__(self, timeout_seconds: float = 120) -> None:
        self.timeout_seconds = timeout_seconds

    def scan(self, project: ProjectFiles) -> ScanResult:
        paths = project.python_paths
        findings: list[Finding] = []
        errors: list[CheckError] = []
        unchecked: set[str] = set()
        for batch in batches(paths):
            try:
                report = self._run(project, batch)
                batch_findings, batch_errors = _read_report(report, project, batch)
            except ScannerFailed as error:
                errors.append(CheckError("", str(error)))
                unchecked |= set(batch)
                continue
            findings += batch_findings
            errors += batch_errors
            unchecked |= {error.path for error in batch_errors}
        secrets = {
            finding: match[1]
            for finding in findings
            if (match := PASSWORD_MESSAGE.fullmatch(finding.message))
        }
        return make_result(paths, findings, errors, unchecked, secrets)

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
        output = run_program("Bandit", command, project.root, self.timeout_seconds)
        try:
            return json.loads(output)
        except json.JSONDecodeError:
            raise ScannerFailed("Bandit's answer was not JSON") from None


def _read_report(
    report: dict, project: ProjectFiles, batch: list[str]
) -> tuple[list[Finding], list[CheckError]]:
    try:
        errors = [
            CheckError(clean_path(item["filename"]), item["reason"])
            for item in report["errors"]
        ]
        # Bandit lists every file it opened under "metrics". A file missing
        # from there and from "errors" was left out without telling us.
        mentioned = {clean_path(name) for name in report["metrics"]}
        mentioned |= {error.path for error in errors}
        errors += [
            CheckError(path, "Bandit did not check this file")
            for path in batch
            if path not in mentioned
        ]
        scopes: dict[str, Scopes] = {}
        findings = []
        for item in report["results"]:
            path = clean_path(item["filename"])
            if path not in scopes:
                scopes[path] = Scopes(project.texts[path])
            findings.append(_to_finding(item, path, project.texts[path], scopes[path]))
    except (KeyError, TypeError, ValueError) as error:
        kind = type(error).__name__
        raise ScannerFailed(f"Bandit's answer had an unexpected form ({kind})") from None
    return findings, errors


def _to_finding(item: dict, path: str, text: str, scopes: Scopes) -> Finding:
    line = item["line_number"]
    start = max(1, min([line, *item["line_range"]]))
    end = max([line, *item["line_range"]])
    code = code_between(text, start, end)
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
        code_id="",  # filled in by privacy.py
        scope=scopes.at(line),
        suppressed=bool(NOSEC.search(code)),
    )
