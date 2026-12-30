"""The two things AgentMCP does. The command line and the server both use this."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agentmcp.matching import MatchResult, match_findings
from agentmcp.models import CheckError, CheckReport, Finding, ScanResult, Status
from agentmcp.privacy import line_fingerprints, protect
from agentmcp.scanners.bandit import BanditScanner
from agentmcp.scanners.base import Scanner
from agentmcp.scanners.betterleaks import BetterleaksScanner
from agentmcp.scanners.osv import OsvScanner, package_files
from agentmcp.scanners.trivy import TrivyScanner
from agentmcp.snapshot import Baseline, BaselineStore, ProjectFiles, read_project
from agentmcp.tools import Toolbox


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
        scanners: list[Scanner] | None = None,
    ) -> None:
        self.root = root.resolve()
        self.store = store or BaselineStore()
        self.tools = Toolbox(self.store.folder)
        self.scanners = scanners or [
            BanditScanner(),
            BetterleaksScanner(),
            OsvScanner(self.tools),
            TrivyScanner(self.tools),
        ]

    def create_baseline(self, replace: bool = False) -> tuple[Baseline, Check]:
        if not replace and self.store.load(self.root):
            raise AgentMCPError(
                "This project already has a starting copy. Use --replace to make a "
                "new one; every warning present now will then count as old."
            )
        check = self._run_checks()
        if check.status == "failed":
            reasons = "; ".join(_describe(error) for error in check.errors)
            raise AgentMCPError(f"No starting copy was saved: the check failed. {reasons}")
        lines = check.lines_of({finding.path for finding in check.findings})
        baseline = self.store.save(
            self.root, check.findings, lines, self.tools.lists_id()
        )
        return baseline, check

    def check_project(self) -> CheckReport:
        baseline = self._baseline()
        check = self._run_checks()
        match = match_findings(
            baseline.findings,
            check.findings,
            baseline.lines,
            check.lines_of(set(baseline.lines)),
            {
                (finding.scanner, finding.path)
                for finding in baseline.findings
                if not check.covers(finding.scanner, finding.path)
            },
        )
        return CheckReport(
            status=check.status,
            summary=_summarise(check.status, match, check.files_checked),
            baseline_created_at=baseline.created_at,
            files_checked=check.files_checked,
            new=match.new,
            changed=match.changed,
            moved=match.moved,
            resolved=match.resolved,
            not_checked=match.not_checked,
            existing_count=len(match.existing),
            errors=check.errors,
            skipped=sorted(check.project.skipped),
            notes=self._notes(baseline, check.project),
        )

    def existing_warnings(self) -> list[Finding]:
        """The warnings the project had when the starting copy was made."""
        return self._baseline().findings

    def _notes(self, baseline: Baseline, project: ProjectFiles) -> list[str]:
        if baseline.package_lists == self.tools.lists_id() or not package_files(project):
            return []
        note = (
            "The list of unsafe packages was changed after the starting copy was made. "
            "Warnings about packages that look new may be old."
        )
        return [note]

    def _baseline(self) -> Baseline:
        baseline = self.store.load(self.root)
        if baseline is None:
            raise NoBaseline(self.root)
        return baseline

    def _run_checks(self) -> Check:
        try:
            project = read_project(self.root)
        except OSError as error:
            raise AgentMCPError(str(error)) from error
        # Each scanner is a separate program, so they can run at the same time.
        with ThreadPoolExecutor() as pool:
            scans = pool.map(lambda scanner: scanner.scan(project), self.scanners)
            results = {
                scanner.name: result
                for scanner, result in zip(self.scanners, scans, strict=True)
            }
        return Check(project, results, self.store.hash_key())


class Check:
    """The results of all scanners for one version of the project, joined."""

    def __init__(
        self, project: ProjectFiles, results: dict[str, ScanResult], key: bytes
    ) -> None:
        self.project = project
        self._results = results
        self._key = key
        self.errors = project.errors + [
            error for result in results.values() for error in result.errors
        ]
        # Passwords and keys stop here: nothing after this line can see them.
        self.findings = protect(
            [finding for result in results.values() for finding in result.findings],
            {f: s for result in results.values() for f, s in result.secrets.items()},
            key,
        )

    @property
    def status(self) -> Status:
        statuses = {result.status for result in self._results.values()}
        if statuses == {"failed"} or (self.project.errors and not self.project.texts):
            return "failed"
        if statuses == {"ok"} and not self.project.errors:
            return "ok"
        return "partial"

    @property
    def files_checked(self) -> int:
        """Files for which no scanner had trouble."""
        trouble = {p for result in self._results.values() for p in result.unchecked_paths}
        return len(self.project.texts.keys() - trouble)

    def covers(self, scanner: str, path: str) -> bool:
        """Can we trust that a warning missing from this file is really gone?

        Yes for a deleted file. No if the file, or its folder, was unreadable.
        """
        if path in self._results[scanner].unchecked_paths:
            return False
        return not any(
            path == error.path or path.startswith(f"{error.path}/")
            for error in self.project.errors
        )

    def lines_of(self, paths: set[str]) -> dict[str, list[str]]:
        return {
            path: line_fingerprints(self.project.texts[path], self._key)
            for path in sorted(paths)
            if path in self.project.texts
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
    return found or f"No new warnings in {files_checked} file(s)."
