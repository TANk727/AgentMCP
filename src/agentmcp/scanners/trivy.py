"""Run Trivy: unsafe settings in Dockerfiles.

Trivy gets cleaned copies of the files, not the project itself. This way a
.trivyignore file or an ignore comment cannot switch warnings off.
"""

import json
import os
import re
import tempfile
from pathlib import Path, PurePosixPath

from agentmcp.models import CheckError, Finding, ScanResult
from agentmcp.scanners.common import (
    ScannerFailed,
    clean_path,
    code_between,
    make_result,
    run_program,
)
from agentmcp.snapshot import ProjectFiles
from agentmcp.tools import TRIVY, Toolbox

NAMES = ("dockerfile", "containerfile")
# Files named like a Dockerfile that are something else, such as notes or
# templates that are not valid until they are filled in.
OTHER_ENDINGS = {
    ".md", ".txt", ".py", ".dockerignore", ".j2", ".tmpl", ".template", ".bak", ".orig",
}  # fmt: skip
IGNORE_MARK = re.compile(r"(trivy|tfsec):ignore(?::([\w*-]+))?", re.IGNORECASE)
WHOLE_FILE = "(the whole file)"


class TrivyScanner:
    name = "trivy"

    def __init__(self, tools: Toolbox, timeout_seconds: float = 120) -> None:
        self.tools = tools
        self.timeout_seconds = timeout_seconds

    def scan(self, project: ProjectFiles) -> ScanResult:
        paths = []
        for path in project.texts:
            if _is_dockerfile(path):
                if PurePosixPath(path).suffix.lower() in OTHER_ENDINGS:
                    project.skipped.append(f"{path} (not a finished Dockerfile)")
                else:
                    paths.append(path)
        if not paths:
            return make_result([], [], [], set(), {})
        try:
            findings, unread = self._check(project, paths)
        except ScannerFailed as error:
            return make_result(paths, [], [CheckError("", str(error))], set(paths), {})
        # Trivy says nothing in its answer about a file it cannot understand.
        errors = [CheckError(path, "Trivy could not read this file") for path in unread]
        return make_result(paths, findings, errors, set(unread), {})

    def _check(
        self, project: ProjectFiles, paths: list[str]
    ) -> tuple[list[Finding], list[str]]:
        program = self.tools.program(TRIVY)
        if not program.exists():
            raise ScannerFailed("Dockerfiles were not checked. Run: agentmcp setup")
        with tempfile.TemporaryDirectory(prefix="agentmcp-") as work:
            for number, path in enumerate(paths):
                folder = Path(work, "files", str(number))
                folder.mkdir(parents=True)
                # Spoil the ignore comments, but keep every line where it is.
                text = IGNORE_MARK.sub("ignore comment removed", project.texts[path])
                (folder / "Dockerfile").write_text(text, "utf-8", newline="")
            command = [
                str(program),
                "config",
                "--config=",  # do not look for settings files
                "--ignorefile=",
                "--misconfig-scanners=dockerfile",
                # Use the checks inside the program, so that they never change,
                # and do not contact anyone.
                "--skip-check-update",
                "--skip-version-check",
                "--disable-telemetry",
                f"--cache-dir={Path(work, 'cache')}",
                "--quiet",
                "--format=json",
                "files",
            ]
            environment = {
                name: value
                for name, value in os.environ.items()
                if not name.upper().startswith("TRIVY_")
            }
            output = run_program(
                "Trivy", command, Path(work), self.timeout_seconds, environment
            )
        findings = []
        read = set()
        try:
            for result in json.loads(output).get("Results") or []:
                path = paths[int(clean_path(result["Target"]).split("/")[0])]
                summary = result["MisconfSummary"]
                if summary["Successes"] + summary["Failures"] > 0:
                    read.add(path)
                for item in result.get("Misconfigurations") or []:
                    findings.append(_to_finding(item, path, project.texts[path]))
        except (KeyError, TypeError, ValueError, IndexError, AttributeError) as error:
            kind = type(error).__name__
            raise ScannerFailed(
                f"Trivy's answer had an unexpected form ({kind})"
            ) from None
        return findings, [path for path in paths if path not in read]


def _is_dockerfile(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return any(
        name == kind or name.startswith(f"{kind}.") or name.endswith(f".{kind}")
        for kind in NAMES
    )


def _to_finding(item: dict, path: str, text: str) -> Finding:
    place = item.get("CauseMetadata", {})
    # Something that is missing, such as a USER line, has no line number.
    start = place.get("StartLine") or 1
    end = place.get("EndLine") or start
    code = code_between(text, start, end) if place.get("StartLine") else WHOLE_FILE
    rule = item["ID"]
    marks = {mark[2] or "*" for mark in IGNORE_MARK.finditer(text)}
    return Finding(
        scanner=TrivyScanner.name,
        rule_id=rule,
        severity=item["Severity"],
        confidence="HIGH",
        message=f"{item['Title']}. {item['Message']}",
        path=path,
        line=start,
        start_line=start,
        end_line=end,
        code=code,
        code_id="",  # filled in by privacy.py
        scope="",
        suppressed="*" in marks or rule.lower() in {mark.lower() for mark in marks},
    )
