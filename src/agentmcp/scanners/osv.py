"""Run OSV-Scanner: packages with known security holes.

OSV-Scanner gets cleaned copies of the files, not the project itself. This way
an osv-scanner.toml in the project cannot switch warnings off.
"""

import json
import os
import posixpath
import re
import tempfile
from pathlib import Path, PurePosixPath

from agentmcp.models import CheckError, Finding, ScanResult
from agentmcp.scanners.common import ScannerFailed, make_result, run_program
from agentmcp.snapshot import ProjectFiles
from agentmcp.tools import LISTS, OSV, Toolbox

LOCK_FILES = {
    "uv.lock": "PyPI",
    "poetry.lock": "PyPI",
    "pipfile.lock": "PyPI",
    "pylock.toml": "PyPI",
    "pdm.lock": "PyPI",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
}
# The exact spelling OSV-Scanner expects.
SPELLING = {"pipfile.lock": "Pipfile.lock"}

# A file with a package that is certainly on the list. OSV-Scanner can fail to
# load a list and still report every package as fine. If this package is not
# reported, we do not believe the rest of the answer either.
CANARIES = {
    "PyPI": ("requirements.txt", "jinja2==2.10\n"),
    "npm": (
        "package-lock.json",
        (
            '{"name": "x", "lockfileVersion": 3, "packages": {"": {"name": "x"}, '
            '"node_modules/lodash": {"version": "4.17.15"}}}'
        ),
    ),
}

PINNED = re.compile(
    r"([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([^\s;,*]+)\s*(?:;.*|--.*)?"
)
INCLUDE = re.compile(r"(?:-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)")


class OsvScanner:
    name = "osv"

    def __init__(self, tools: Toolbox, timeout_seconds: float = 120) -> None:
        self.tools = tools
        self.timeout_seconds = timeout_seconds

    def scan(self, project: ProjectFiles) -> ScanResult:
        files = package_files(project)  # path -> language list it needs
        findings: list[Finding] = []
        errors: list[CheckError] = []
        unchecked: set[str] = set()
        for ecosystem in LISTS:
            paths = [path for path, needs in files.items() if needs == ecosystem]
            if not paths:
                continue
            try:
                new_findings, unread = self._check(project, ecosystem, paths)
            except ScannerFailed as error:
                errors.append(CheckError("", str(error)))
                unchecked |= set(paths)
                continue
            findings += new_findings
            errors += [
                CheckError(path, "no packages could be read from this file")
                for path in unread
            ]
            unchecked |= set(unread)
        return make_result(list(files), findings, errors, unchecked, {})

    def _check(
        self, project: ProjectFiles, ecosystem: str, paths: list[str]
    ) -> tuple[list[Finding], list[str]]:
        findings = []
        copies = {}  # path -> cleaned text
        for path in paths:
            text = project.texts[path]
            if not _is_lock(path):
                text, unpinned = _read_requirements(path, text)
                findings += unpinned
            if text:
                copies[path] = text
        if not copies:
            return findings, []  # nothing with an exact version to look up

        program = self.tools.program(OSV)
        if not program.exists():
            raise ScannerFailed("Packages were not checked. Run: agentmcp setup")
        if not self.tools.package_list(ecosystem).exists():
            option = " --npm" if ecosystem == "npm" else ""
            raise ScannerFailed(
                f"{LISTS[ecosystem]} packages were not checked. "
                f"Run: agentmcp setup{option}"
            )
        by_folder = self._run(program, ecosystem, copies)
        if not any(package.get("groups") for package in by_folder.get("canary", [])):
            raise ScannerFailed(
                "OSV-Scanner did not recognise a package that is known to be unsafe, "
                "so its answer cannot be trusted. Try: agentmcp setup --update"
            )
        unread = []
        for number, path in enumerate(copies):
            packages = by_folder.get(str(number), [])
            if not packages:
                unread.append(path)
            try:
                for package in packages:
                    findings += _to_findings(package, path, project.texts[path])
            except (KeyError, TypeError, ValueError, AttributeError) as error:
                kind = type(error).__name__
                raise ScannerFailed(
                    f"OSV-Scanner's answer had an unexpected form ({kind})"
                ) from None
        return findings, unread

    def _run(
        self, program: Path, ecosystem: str, copies: dict[str, str]
    ) -> dict[str, list[dict]]:
        """Return the packages found in each numbered folder."""
        with tempfile.TemporaryDirectory(prefix="agentmcp-") as work:
            folder = Path(work)
            settings = folder / "empty.toml"
            settings.touch()
            canary_name, canary_text = CANARIES[ecosystem]
            files = [("canary", canary_name, canary_text)]
            for number, (path, text) in enumerate(copies.items()):
                name = PurePosixPath(path).name.lower()
                if not _is_lock(path):
                    name = "requirements.txt"
                files.append((str(number), SPELLING.get(name, name), text))
            command = [
                str(program),
                "scan",
                "source",
                "--offline",  # never send package names to anyone
                "--no-resolve",
                "--all-packages",  # also list safe ones, to see what was read
                "--format=json",
                f"--config={settings.name}",
            ]
            for place, name, text in files:
                (folder / place).mkdir()
                (folder / place / name).write_text(text, "utf-8", newline="")
                command.append(f"--lockfile={place}/{name}")
            environment = {
                name: value
                for name, value in os.environ.items()
                if not name.upper().startswith("OSV_")
            }
            environment["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(
                self.tools.list_folder
            )
            output = run_program(
                "OSV-Scanner",
                command,
                folder,
                self.timeout_seconds,
                environment,
                # 127 = one of the files was unreadable. The others are still
                # reported, and we find out below which one is missing.
                good_codes=(0, 1, 127),
            )
        try:
            return {
                re.split(r"[\\/]", result["source"]["path"])[-2]: result["packages"]
                for result in json.loads(output)["results"]
            }
        except (ValueError, KeyError, TypeError, IndexError):
            raise ScannerFailed("OSV-Scanner's answer could not be read") from None


def package_files(project: ProjectFiles) -> dict[str, str]:
    """Find the files that list packages, and which language list each needs."""
    files = {}
    waiting = []
    for path in project.texts:
        place = PurePosixPath(path.lower())
        if place.name in LOCK_FILES:
            files[path] = LOCK_FILES[place.name]
        elif place.suffix == ".txt" and (
            "requirements" in place.name or place.parent.name == "requirements"
        ):
            waiting.append(path)
    # Follow "-r other.txt", whatever the other file is called.
    while waiting:
        path = waiting.pop()
        if path in files:
            continue
        files[path] = "PyPI"
        for _, line in _logical_lines(project.texts[path]):
            if include := INCLUDE.fullmatch(line):
                other = posixpath.normpath(
                    posixpath.join(posixpath.dirname(path), include[1])
                )
                if other in project.texts:
                    waiting.append(other)
    return dict(sorted(files.items()))


def _is_lock(path: str) -> bool:
    return PurePosixPath(path).name.lower() in LOCK_FILES


def _logical_lines(text: str) -> list[tuple[int, str]]:
    r"""Lines without comments; lines that end in "\" are joined to the next."""
    result = []
    joined, first = "", 0
    for number, line in enumerate(text.split("\n"), start=1):
        first = first or number
        joined += re.sub(r"(^|\s)#.*", "", line)
        if joined.endswith("\\"):
            joined = joined[:-1] + " "
            continue
        if joined.strip():
            result.append((first, joined.strip()))
        joined, first = "", 0
    if joined.strip():
        result.append((first, joined.strip()))
    return result


def _read_requirements(path: str, text: str) -> tuple[str, list[Finding]]:
    """Keep the packages with an exact version, and warn about the others.

    OSV-Scanner leaves out "flask" without a word, and treats "flask>=2.0" as
    if it were version 2.0. Neither is an honest answer.
    """
    kept = []
    unpinned = []
    for line, content in _logical_lines(text):
        if match := PINNED.fullmatch(content):
            kept.append(f"{match[1]}=={match[2]}\n")
        elif not content.startswith("-") or re.match(r"(-e|--editable)\b", content):
            # An address may contain a password: https://name:password@host
            shown = re.sub(r"://[^/\s]*@", "://<hidden>@", content)
            unpinned.append(
                _finding(
                    rule_id="UNPINNED",
                    severity="LOW",
                    message="This package has no exact version, so its known security "
                    "holes cannot be looked up. Write one, such as name==1.2.3.",
                    path=path,
                    line=line,
                    code=shown,
                )
            )
    return "".join(kept), unpinned


def _to_findings(package: dict, path: str, text: str) -> list[Finding]:
    name = package["package"]["name"]
    version = package["package"]["version"]
    findings = []
    # A "group" is one security hole, which can be known under several names.
    for group in package.get("groups", []):
        names = sorted({*group["ids"], *(group.get("aliases") or [])})
        cves = [name for name in names if name.startswith("CVE-")]
        details = [v for v in package["vulnerabilities"] if v["id"] in group["ids"]]
        fixed = sorted({f for item in details for f in _fixed_versions(item, name)})
        advice = f" Fixed in: {', '.join(fixed)}." if fixed else " No fix is known."
        findings.append(
            _finding(
                rule_id=(cves or names)[0],
                severity=_severity(group.get("max_severity") or ""),
                message=f"{name} {version}: {_first_sentence(details)}{advice}",
                path=path,
                line=_find_line(text, name, version),
                code=f"{name}=={version}",
            )
        )
    return findings


def _finding(
    rule_id: str, severity: str, message: str, path: str, line: int, code: str
) -> Finding:
    return Finding(
        scanner=OsvScanner.name,
        rule_id=rule_id,
        severity=severity,
        confidence="HIGH",
        message=message,
        path=path,
        line=line,
        start_line=line,
        end_line=line,
        code=code,
        code_id="",  # filled in by privacy.py
        scope="",
        suppressed=False,
    )


def _fixed_versions(vulnerability: dict, name: str) -> list[str]:
    return [
        event["fixed"]
        for affected in vulnerability.get("affected", [])
        if _same_name(affected.get("package", {}).get("name", ""), name)
        for span in affected.get("ranges", [])
        if span.get("type") != "GIT"  # those are commits, not versions
        for event in span.get("events", [])
        if "fixed" in event
    ]


def _same_name(a: str, b: str) -> bool:
    return re.sub(r"[-_.]+", "-", a).lower() == re.sub(r"[-_.]+", "-", b).lower()


def _first_sentence(details: list[dict]) -> str:
    texts = [item.get("summary") for item in details]
    texts += [item.get("details") for item in details]
    text = " ".join(next((t for t in texts if t), "known security hole").split())
    text = re.split(r"(?<=[.!?])\s", text)[0]
    return text[:200].rstrip(".") + "."


def _severity(score: str) -> str:
    try:
        number = float(score)
    except ValueError:
        return "UNKNOWN"
    for lowest, name in ((9, "CRITICAL"), (7, "HIGH"), (4, "MEDIUM")):
        if number >= lowest:
            return name
    return "LOW"


def _find_line(text: str, name: str, version: str) -> int:
    """Find the line for a package: its name, with its version close by."""
    spelling = r"[-_.]+".join(re.escape(part) for part in re.split(r"[-_.]+", name))
    pattern = re.compile(rf"(?<![\w.-]){spelling}(?![\w.-])", re.IGNORECASE)
    lines = text.split("\n")
    places = [number for number, line in enumerate(lines) if pattern.search(line)]
    for number in places:
        if any(version in line for line in lines[number : number + 3]):
            return number + 1
    return places[0] + 1 if places else 1
