"""Read a project's text files, and save or load its starting copy."""

import io
import json
import os
import secrets
import sqlite3
import sys
import tokenize
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from agentmcp.models import CheckError, Finding

PYTHON_SUFFIXES = {".py", ".pyw"}

# Never contain the project's own source code.
IGNORED_FOLDERS = {".git", ".hg", ".svn", "__pycache__"}
# Other people's code. Skipped, but listed in the report so nobody can use
# one of these names to hide a file quietly.
SKIPPED_FOLDERS = {".venv", "venv", "node_modules", "site-packages", ".tox", ".nox"}

# Larger files are data, not code. Python files are read whatever their size.
MAX_FILE_BYTES = 5_000_000

# Change this when the saved format changes; old starting copies are then removed.
FORMAT_VERSION = 2

REMEMBER_SESSIONS = timedelta(days=30)


@dataclass(frozen=True)
class ProjectFiles:
    root: Path
    texts: dict[str, str] = field(default_factory=dict)  # path -> contents
    errors: list[CheckError] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    @property
    def python_paths(self) -> list[str]:
        return [path for path in self.texts if _is_python(path)]


@dataclass(frozen=True)
class Baseline:
    """The starting copy: the warnings that were already there.

    For each file with a warning it also has a fingerprint of every line, to
    recognise lines that did not change. It holds no source code.
    """

    created_at: str
    findings: list[Finding]
    lines: dict[str, list[str]]
    package_lists: str = ""  # which lists of unsafe packages were installed


def _is_python(path: str) -> bool:
    return Path(path).suffix.lower() in PYTHON_SUFFIXES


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
                project.skipped.append(relative(path))
            else:
                keep.append(name)
        subfolders[:] = keep  # tells os.walk which folders to enter

        for name in sorted(filenames):
            path = Path(folder, name)
            if not path.resolve().is_relative_to(root):
                project.errors.append(
                    CheckError(relative(path), "link to a file outside the project")
                )
                continue
            try:
                _read_file(path, relative(path), project)
            except OSError as error:
                project.errors.append(
                    CheckError(relative(path), error.strerror or "cannot be read")
                )
    return project


def _read_file(path: Path, name: str, project: ProjectFiles) -> None:
    if not _is_python(name):
        if path.stat().st_size > MAX_FILE_BYTES:
            project.skipped.append(f"{name} (large file)")
            return
        with path.open("rb") as file:
            start = file.read(8192)
        if start.startswith((b"\xff\xfe", b"\xfe\xff")):
            # Windows PowerShell writes this format. Betterleaks finds nothing in
            # it and gives no error, so we must give one.
            project.errors.append(
                CheckError(name, "saved as UTF-16; save it as UTF-8 so it can be checked")
            )
            return
        if b"\0" in start:
            return  # an image, a program or another file that is not text
    project.texts[name] = decode_source(path.read_bytes())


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
        # 0o700: only this user may open the folder.
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        connection = sqlite3.connect(self.folder / "agentmcp.sqlite3")
        [version] = connection.execute("PRAGMA user_version").fetchone()
        if version != FORMAT_VERSION:
            # Version 1 kept source code. VACUUM removes it from the disk too.
            connection.execute("DROP TABLE IF EXISTS baselines")
            connection.commit()
            connection.execute("VACUUM")
            connection.execute(f"PRAGMA user_version = {FORMAT_VERSION}")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS baselines ("
            "project TEXT PRIMARY KEY, created_at TEXT NOT NULL,"
            "findings TEXT NOT NULL, lines TEXT NOT NULL)"
        )
        connection.execute("CREATE TABLE IF NOT EXISTS hash_key (value BLOB NOT NULL)")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS package_lists ("
            "project TEXT PRIMARY KEY, lists TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS told ("
            "project TEXT, session TEXT, updated_at TEXT NOT NULL,"
            "warnings TEXT NOT NULL, PRIMARY KEY (project, session))"
        )
        connection.commit()
        return connection

    def told(self, root: Path, session: str) -> set[str]:
        """Names of the warnings the agent already heard about in this session."""
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT warnings FROM told WHERE project = ? AND session = ?",
                (self._key(root), session),
            ).fetchone()
        return set(json.loads(row[0])) if row else set()

    def remember_told(self, root: Path, session: str, warnings: set[str]) -> None:
        now = datetime.now(UTC)
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT OR REPLACE INTO told VALUES (?, ?, ?, ?)",
                (self._key(root), session, now.isoformat(), json.dumps(sorted(warnings))),
            )
            connection.execute(
                "DELETE FROM told WHERE updated_at < ?",
                ((now - REMEMBER_SESSIONS).isoformat(),),
            )

    def hash_key(self) -> bytes:
        """The random key for fingerprints, made once on each computer."""
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT INTO hash_key SELECT ? WHERE NOT EXISTS (SELECT 1 FROM hash_key)",
                (secrets.token_bytes(32),),
            )
            return connection.execute("SELECT value FROM hash_key").fetchone()[0]

    @staticmethod
    def _key(root: Path) -> str:
        # normcase: on Windows, C:\Work and c:\work are the same folder.
        return os.path.normcase(root.resolve())

    def save(
        self,
        root: Path,
        findings: list[Finding],
        lines: dict[str, list[str]],
        package_lists: str = "",
    ) -> Baseline:
        baseline = Baseline(
            created_at=datetime.now(UTC).isoformat(timespec="seconds"),
            findings=findings,
            lines=lines,
            package_lists=package_lists,
        )
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT OR REPLACE INTO baselines VALUES (?, ?, ?, ?)",
                (
                    self._key(root),
                    baseline.created_at,
                    json.dumps([asdict(finding) for finding in findings]),
                    json.dumps(lines),
                ),
            )
            connection.execute(
                "INSERT OR REPLACE INTO package_lists VALUES (?, ?)",
                (self._key(root), package_lists),
            )
        return baseline

    def load(self, root: Path) -> Baseline | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT created_at, findings, lines, COALESCE(lists, '')"
                " FROM baselines LEFT JOIN package_lists USING (project)"
                " WHERE project = ?",
                (self._key(root),),
            ).fetchone()
        if row is None:
            return None
        created_at, findings, lines, package_lists = row
        return Baseline(
            created_at,
            [Finding(**finding) for finding in json.loads(findings)],
            json.loads(lines),
            package_lists,
        )
