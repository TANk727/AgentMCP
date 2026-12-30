import json

import pytest
from conftest import SHELL_CALL

from agentmcp.cli import main


@pytest.fixture(autouse=True)
def private_data(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTMCP_DATA_DIR", str(tmp_path / "data"))


def test_exit_codes_and_output(root, write, capsys):
    project = str(root)
    write("a.py", "x = 1\n")
    assert main(["check", project]) == 2
    assert "no starting copy" in capsys.readouterr().err

    assert main(["baseline", project]) == 0
    assert "1 Python file(s), 0 existing" in capsys.readouterr().out
    assert main(["check", project]) == 0

    write("a.py", SHELL_CALL)
    capsys.readouterr()
    assert main(["check", project]) == 1
    assert "NEW      a.py:5 B602 HIGH" in capsys.readouterr().out

    write("b.py", "def (\n")
    assert main(["check", "--json", project]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "partial"


def test_missing_folder(root, capsys):
    missing = str(root / "missing")
    assert main(["baseline", missing]) == 2
    assert main(["serve", missing]) == 2
    assert "Not a folder" in capsys.readouterr().err
