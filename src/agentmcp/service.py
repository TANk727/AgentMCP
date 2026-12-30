"""The two things AgentMCP does. The command line and the server both use this."""

from pathlib import Path

from agentmcp.matching import MatchResult, match_findings
from agentmcp.models import CheckError, CheckReport, Finding, ScanResult, Status
from agentmcp.scanners.bandit import BanditScanner
from agentmcp.scanners.base import Scanner
from agentmcp.snapshot import Baseline, BaselineStore, ProjectFiles, read_project


class AgentMCPError(Exception):
    """A problem with a message meant for the user."""


class NoBaseline(AgentMCPError):
    def __init__(self, root: Path) -> None:
        super().__init__(
            f"There is no starting copy of {root}. The developer must create it, "
            f'before the agent begins, with: agentmcp baseline "{root}"'
        )


class Service:
    def __init__(
        self,
        root: Path,
        store: BaselineStore | None = None,
        scanner: Scanner | None = None,
    ) -> None:
        self.root = root.resolve()
        self.store = store or BaselineStore()
        self.scanner = scanner or BanditScanner()

    def create_baseline(self, replace: bool = False) -> tuple[Baseline, ScanResult]:
        if not replace and self.store.load(self.root):
            raise AgentMCPError(
                "This project already has a starting copy. Use --replace to make a "
                "new one; every warning present now will then count as old."
            )
        project, scan = self._scan()
        if scan.status == "failed":
            reasons = "; ".join(_describe(error) for error in scan.errors)
            raise AgentMCPError(f"No starting copy was saved: the check failed. {reasons}")
        return self.store.save(project, scan.findings), scan

    def check_project(self) -> CheckReport:
        baseline = self._baseline()
        project, scan = self._scan()
        unchecked = _unchecked_paths(baseline, project, scan)
        match = match_findings(
            baseline.findings, scan.findings, baseline.texts, project.texts, unchecked
        )
        files_checked = len(scan.checked_paths)
        return CheckReport(
            status=scan.status,
            summary=_summarise(scan.status, match, files_checked),
            baseline_created_at=baseline.created_at,
            files_checked=files_checked,
            new=match.new,
            changed=match.changed,
            moved=match.moved,
            resolved=match.resolved,
            not_checked=match.not_checked,
            existing_count=len(match.existing),
            errors=scan.errors,
            skipped_folders=project.skipped_folders,
        )

    def existing_warnings(self) -> list[Finding]:
        """The warnings the project had when the starting copy was made."""
        return self._baseline().findings

    def _baseline(self) -> Baseline:
        baseline = self.store.load(self.root)
        if baseline is None:
            raise NoBaseline(self.root)
        return baseline

    def _scan(self) -> tuple[ProjectFiles, ScanResult]:
        """Read and check the files, joining the errors from both steps."""
        try:
            project = read_project(self.root)
        except OSError as error:
            raise AgentMCPError(str(error)) from error
        scan = self.scanner.scan(project)
        status = scan.status
        if project.errors and status == "ok":
            status = "partial" if project.texts else "failed"
        errors = project.errors + scan.errors
        return project, ScanResult(status, scan.findings, errors, scan.checked_paths)


def _unchecked_paths(
    baseline: Baseline, project: ProjectFiles, scan: ScanResult
) -> set[str]:
    """Files from the starting copy that exist but were not checked now.

    A deleted file is not one of these: its warnings really are gone.
    """
    unreadable = {error.path for error in project.errors}
    return {
        path
        for path in baseline.texts
        if (path in project.texts and path not in scan.checked_paths)
        # An unreadable folder makes every file inside it unchecked.
        or any(path == bad or path.startswith(f"{bad}/") for bad in unreadable)
    }


def _describe(error: CheckError) -> str:
    return f"{error.path}: {error.reason}" if error.path else error.reason


def _summarise(status: Status, match: MatchResult, files_checked: int) -> str:
    if status == "failed":
        return "CHECK FAILED. This says nothing about whether the code is safe."
    counts = [
        f"{len(items)} {label}"
        for items, label in [
            (match.new, "new"),
            (match.changed, "changed"),
            (match.moved, "moved to another file"),
        ]
        if items
    ]
    found = f"Warnings: {', '.join(counts)}." if counts else ""
    if status == "partial":
        return f"INCOMPLETE CHECK: some files were not checked. {found}".strip()
    return found or f"No new warnings in {files_checked} Python file(s)."
