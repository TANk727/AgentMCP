"""Read a project's Python files, and save or load its starting copy."""

import io
import json
import os
import sqlite3
import sys
import tokenize
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from agentmcp.models import CheckError, Finding

PYTHON_SUFFIXES = {".py", ".pyw"}

# Never contain the project's own source code.
IGNORED_FOLDERS = {".git", ".hg", ".svn", "__pycache__"}
# Other people's code. Skipped, but listed in the report so nobody can use
# one of these names to hide a file quietly.
SKIPPED_FOLDERS = {".venv", "venv", "node_modules", "site-packages", ".tox", ".nox"}


@dataclass(frozen=True)
class ProjectFiles:
    root: Path
    texts: dict[str, str] = field(default_factory=dict)  # path -> contents
    errors: list[CheckError] = field(default_factory=list)
    skipped_folders: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Baseline:
    """The starting copy: file contents and the warnings they already had."""

    created_at: str
    texts: dict[str, str]
    findings: list[Finding]


def decode_source(data: bytes) -> str:
    """Decode as Python would, with every line ending turned into "\\n"."""
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    except SyntaxError:
        encoding = "utf-8"
    text = data.decode(encoding, errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def read_project(root: Path) -> ProjectFiles:
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Not a folder: {root}")
    project = ProjectFiles(root)

    def relative(path: str | Path) -> str:
        return Path(path).relative_to(root).as_posix()

    def folder_error(error: OSError) -> None:
        # os.walk ignores unreadable folders unless we ask to be told.
        project.errors.append(
            CheckError(relative(error.filename), error.strerror or "cannot be read")
        )

    for folder, subfolders, filenames in os.walk(root, onerror=folder_error):
        keep = []
        for name in sorted(subfolders):
            path = Path(folder, name)
            if name in IGNORED_FOLDERS:
                continue
            if name in SKIPPED_FOLDERS or path.is_symlink():
                project.skipped_folders.append(relative(path))
            else:
                keep.append(name)
        subfolders[:] = keep  # tells os.walk which folders to enter

        for name in sorted(filenames):
            path = Path(folder, name)
            if path.suffix.lower() not in PYTHON_SUFFIXES:
                continue
            if not path.resolve().is_relative_to(root):
                project.errors.append(
                    CheckError(relative(path), "link to a file outside the project")
                )
                continue
            try:
                project.texts[relative(path)] = decode_source(path.read_bytes())
            except OSError as error:
                project.errors.append(
                    CheckError(relative(path), error.strerror or "cannot be read")
                )
    return project


def data_folder() -> Path:
    """Where records are kept: always outside the project being checked."""
    if chosen := os.environ.get("AGENTMCP_DATA_DIR"):
        return Path(chosen)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    else:
        base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "agentmcp"


class BaselineStore:
    """Keeps one starting copy per project in a SQLite file."""

    def __init__(self, folder: Path | None = None) -> None:
        self.folder = folder or data_folder()

    def _connect(self) -> sqlite3.Connection:
        # 0o700: the copy contains source code, so only this user may open it.
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        connection = sqlite3.connect(self.folder / "agentmcp.sqlite3")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS baselines ("
            "project TEXT PRIMARY KEY, created_at TEXT NOT NULL,"
            "texts TEXT NOT NULL, findings TEXT NOT NULL)"
        )
        return connection

    @staticmethod
    def _key(root: Path) -> str:
        # normcase: on Windows, C:\Work and c:\work are the same folder.
        return os.path.normcase(root.resolve())

    def save(self, project: ProjectFiles, findings: list[Finding]) -> Baseline:
        baseline = Baseline(
            created_at=datetime.now(UTC).isoformat(timespec="seconds"),
            texts=project.texts,
            findings=findings,
        )
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT OR REPLACE INTO baselines VALUES (?, ?, ?, ?)",
                (
                    self._key(project.root),
                    baseline.created_at,
                    json.dumps(baseline.texts),
                    json.dumps([asdict(finding) for finding in findings]),
                ),
            )
        return baseline

    def load(self, root: Path) -> Baseline | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT created_at, texts, findings FROM baselines WHERE project = ?",
                (self._key(root),),
            ).fetchone()
        if row is None:
            return None
        created_at, texts, findings = row
        return Baseline(
            created_at,
            json.loads(texts),
            [Finding(**finding) for finding in json.loads(findings)],
        )
