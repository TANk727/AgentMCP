from collections.abc import Callable
from pathlib import Path

import pytest

from agentmcp.snapshot import data_folder
from agentmcp.tools import OSV, TRIVY, Toolbox

SHELL_CALL = "import subprocess\n\n\ndef run(command):\n    subprocess.run(command, shell=True)\n"

# Worked out now, because some tests change where the data folder is.
INSTALLED = Toolbox(data_folder())


@pytest.fixture
def real_tools() -> Toolbox:
    """The scanners from "agentmcp setup". Without them, the test is skipped."""
    ready = [INSTALLED.program(OSV), INSTALLED.program(TRIVY)]
    ready.append(INSTALLED.package_list("PyPI"))
    if not all(path.exists() for path in ready):
        pytest.skip("run: agentmcp setup")
    return INSTALLED


@pytest.fixture
def root(tmp_path: Path) -> Path:
    folder = tmp_path / "project"
    folder.mkdir()
    return folder


@pytest.fixture
def write(root: Path) -> Callable[[str, str], Path]:
    def write_file(name: str, text: str) -> Path:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="")
        return path

    return write_file
