import shutil

import pytest

from agentmcp.cli import main
from agentmcp.setup import SetupFailed, set_up
from agentmcp.tools import OSV, TRIVY, Toolbox


def no_internet(url, target):
    raise OSError(f"asked for {url}")


@pytest.fixture
def copied_tools(real_tools, tmp_path):
    folder = tmp_path / "data"
    shutil.copytree(real_tools.folder, folder / "tools")
    return Toolbox(folder, no_internet)


def test_setup_downloads_nothing_twice_and_tries_the_tools(copied_tools):
    said = []
    set_up(npm=False, update=False, say=said.append, tools=copied_tools)
    assert said[-1] == "  both work"
    assert not any("JavaScript" in line for line in said)


def test_setup_notices_a_scanner_that_does_not_work(copied_tools):
    copied_tools.program(TRIVY).write_bytes(b"not a program")
    with pytest.raises(SetupFailed, match="trivy does not work here"):
        set_up(npm=False, update=False, say=lambda line: None, tools=copied_tools)


def test_npm_and_update_are_passed_on(copied_tools):
    with pytest.raises(SetupFailed, match="npm/all.zip"):
        set_up(npm=True, update=False, say=lambda line: None, tools=copied_tools)
    with pytest.raises(SetupFailed, match="PyPI/all.zip"):
        set_up(npm=False, update=True, say=lambda line: None, tools=copied_tools)


def test_command_line_shows_the_error(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("AGENTMCP_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(Toolbox, "_get", lambda self, url, target: "0" * 64)
    assert main(["setup"]) == 2
    assert f"{OSV.files['win32-x64'][0][:11]}" in capsys.readouterr().out
