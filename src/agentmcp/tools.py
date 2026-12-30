"""Download the two scanners that Python cannot install, and find them again.

A scanner runs on the developer's computer, so an infected copy would be worse
than no scanner. In March 2026 this happened to Trivy 0.69.4. Therefore each
version is fixed here, and a file is refused if its SHA-256 is not the expected
one. To change a version, change its SHA-256 values too.
"""

import hashlib
import io
import json
import os
import platform
import shutil
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

GITHUB = "https://github.com"
LIST_URL = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
LISTS = {"PyPI": "Python", "npm": "JavaScript"}


class SetupFailed(Exception):
    """Something could not be installed. The message is for the user."""


@dataclass(frozen=True)
class Tool:
    name: str
    version: str
    url: str  # "{}" is replaced by the file name
    files: dict[str, tuple[str, str]]  # computer -> (file name, SHA-256)


OSV = Tool(
    "osv-scanner",
    "2.8.1",
    GITHUB + "/google/osv-scanner/releases/download/v2.8.1/{}",
    {
        "win32-x64": (
            "osv-scanner_windows_amd64.exe",
            "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af",
        ),
        "linux-x64": (
            "osv-scanner_linux_amd64",
            "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
        ),
        "darwin-x64": (
            "osv-scanner_darwin_amd64",
            "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45",
        ),
        "darwin-arm64": (
            "osv-scanner_darwin_arm64",
            "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5",
        ),
    },
)
TRIVY = Tool(
    "trivy",
    "0.77.0",
    GITHUB + "/aquasecurity/trivy/releases/download/v0.77.0/{}",
    {
        "win32-x64": (
            "trivy_0.77.0_windows-64bit.zip",
            "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb",
        ),
        "linux-x64": (
            "trivy_0.77.0_Linux-64bit.tar.gz",
            "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
        ),
        "darwin-x64": (
            "trivy_0.77.0_macOS-64bit.tar.gz",
            "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
        ),
        "darwin-arm64": (
            "trivy_0.77.0_macOS-ARM64.tar.gz",
            "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
        ),
    },
)


def this_computer() -> str:
    arm = platform.machine().lower() in ("arm64", "aarch64")
    # Windows on ARM can run programs made for x64.
    return f"{sys.platform}-{'arm64' if arm and sys.platform != 'win32' else 'x64'}"


def download(url: str, target: Path) -> str:
    """Save a file and return its SHA-256."""
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=60) as answer, target.open("wb") as file:
        while block := answer.read(1 << 20):
            digest.update(block)
            file.write(block)
    return digest.hexdigest()


class Toolbox:
    """The programs and lists kept in AgentMCP's data folder."""

    def __init__(
        self, data_folder: Path, fetch: Callable[[str, Path], str] = download
    ) -> None:
        self.folder = data_folder / "tools"
        self.list_folder = self.folder / "lists"
        self._fetch = fetch

    def program(self, tool: Tool) -> Path:
        # The version is in the name, so a new version is a new download.
        ending = ".exe" if sys.platform == "win32" else ""
        return self.folder / f"{tool.name}-{tool.version}{ending}"

    def package_list(self, ecosystem: str) -> Path:
        # OSV-Scanner looks for exactly this place inside the list folder.
        return self.list_folder / "osv-scalibr" / ecosystem / "all.zip"

    def lists_id(self) -> str:
        """Says which package lists are installed, to notice when they change."""
        parts = []
        for ecosystem in LISTS:
            try:
                about = json.loads(self._about(ecosystem).read_text("utf-8"))
                parts.append(f"{ecosystem} {about['downloaded']}")
            except (OSError, ValueError, KeyError):
                continue
        return ", ".join(parts)

    def _about(self, ecosystem: str) -> Path:
        return self.package_list(ecosystem).with_name("about.json")

    def install(self, tool: Tool) -> bool:
        """Return whether anything had to be downloaded."""
        target = self.program(tool)
        if target.exists():
            return False
        try:
            name, expected = tool.files[this_computer()]
        except KeyError:
            raise SetupFailed(
                f"{tool.name} is not available for this computer ({this_computer()})"
            ) from None
        self.folder.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=self.folder) as work:
            file = Path(work, "download")
            actual = self._get(tool.url.format(name), file)
            if actual != expected:
                raise SetupFailed(
                    f"{name} was refused: it is not the file we expect. "
                    f"SHA-256 is {actual}, but should be {expected}."
                )
            program = Path(work, "program")
            if name.endswith((".zip", ".tar.gz")):
                program.write_bytes(_unpack(file, name, tool.name))
            else:
                file.rename(program)
            program.chmod(0o755)
            os.replace(program, target)
        return True

    def install_list(self, ecosystem: str, update: bool = False) -> bool:
        target = self.package_list(ecosystem)
        if target.exists() and not update:
            return False
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=self.folder) as work:
            file = Path(work, "download")
            digest = self._get(LIST_URL.format(ecosystem), file)
            # The list changes every day, so there is no fixed SHA-256 for it.
            if not zipfile.is_zipfile(file):
                raise SetupFailed(f"The {LISTS[ecosystem]} package list is damaged")
            os.replace(file, target)
        about = {
            "downloaded": datetime.now(UTC).isoformat(timespec="seconds"),
            "sha256": digest,
        }
        self._about(ecosystem).write_text(json.dumps(about), "utf-8")
        return True

    def _get(self, url: str, target: Path) -> str:
        try:
            return self._fetch(url, target)
        except OSError as error:  # includes every network error of urllib
            raise SetupFailed(f"Could not download {url}: {error}") from error


def _unpack(file: Path, name: str, program: str) -> bytes:
    """Take only the program out of the archive, whatever else is in it."""
    if name.endswith(".zip"):
        with zipfile.ZipFile(file) as archive:
            return archive.read(f"{program}.exe")
    result = io.BytesIO()
    with tarfile.open(file) as archive:
        shutil.copyfileobj(archive.extractfile(program), result)
    return result.getvalue()
