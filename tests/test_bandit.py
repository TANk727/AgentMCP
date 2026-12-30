import json
import subprocess

import pytest
from conftest import SHELL_CALL

from agentmcp.scanners import bandit
from agentmcp.scanners.bandit import BanditScanner
from agentmcp.snapshot import read_project


def scan(root):
    return BanditScanner().scan(read_project(root))


def by_rule(result, rule):
    return [finding for finding in result.findings if finding.rule_id == rule]


def test_finds_a_problem_and_fills_in_the_record(root, write):
    write("app/tasks.py", SHELL_CALL)
    result = scan(root)
    [finding] = by_rule(result, "B602")
    assert result.status == "ok"
    assert result.checked_paths == {"app/tasks.py"}
    assert (finding.path, finding.line, finding.scope) == ("app/tasks.py", 5, "run")
    assert finding.code == "    subprocess.run(command, shell=True)"
    assert finding.severity == "HIGH"
    assert not finding.suppressed


def test_scope_is_the_innermost_name(root, write):
    write("a.py", "class A:\n    def b(self):\n        def c(x):\n            eval(x)\n")
    [finding] = by_rule(scan(root), "B307")
    assert finding.scope == "A.b.c"


def test_clean_and_empty_projects_are_ok(root, write):
    assert scan(root).status == "ok"
    write("a.py", "x = 1\n")
    assert scan(root).status == "ok"


def test_syntax_error_is_partial_not_clean(root, write):
    write("good.py", "x = 1\n")
    write("bad.py", "def (\n")
    result = scan(root)
    assert result.status == "partial"
    assert result.checked_paths == {"good.py"}
    assert [error.path for error in result.errors] == ["bad.py"]


def test_only_broken_files_is_failed(root, write):
    write("bad.py", "def (\n")
    assert scan(root).status == "failed"


def test_nosec_does_not_hide_a_warning(root, write):
    write("a.py", SHELL_CALL.replace("shell=True)", "shell=True)  # nosec"))
    [finding] = by_rule(scan(root), "B602")
    assert finding.suppressed


def test_settings_file_in_the_project_is_ignored(root, write):
    write("a.py", SHELL_CALL)
    write(".bandit", "[bandit]\nskips = B602\nexclude = a.py\n")
    assert by_rule(scan(root), "B602")


def test_project_files_cannot_replace_bandit(root, write):
    write("a.py", SHELL_CALL)
    write("bandit.py", "print('{}')\n")
    write("json.py", "raise SystemExit(0)\n")
    result = scan(root)
    assert result.status == "ok"
    assert by_rule(result, "B602")


@pytest.mark.parametrize("name", ["CVS_tools/a.py", "-r.py", "my file.py", "نام.py"])
def test_awkward_names_are_checked(root, write, name):
    write(name, SHELL_CALL)
    result = scan(root)
    assert result.status == "ok"
    assert [finding.path for finding in by_rule(result, "B602")] == [name]


def test_windows_line_endings_and_page_breaks_keep_line_numbers(root, write):
    write("a.py", "x = 1\r\n\f\r\neval(x)\r\n")
    [finding] = by_rule(scan(root), "B307")
    assert (finding.line, finding.code) == (3, "eval(x)")


def test_many_files_are_split_into_batches(root, write, monkeypatch):
    monkeypatch.setattr(bandit, "MAX_COMMAND_CHARACTERS", 30)
    for number in range(6):
        write(f"file{number}.py", "eval(x)\n")
    result = scan(root)
    assert result.status == "ok"
    assert len(result.findings) == 6


def test_timeout_is_failed(root, write):
    write("a.py", SHELL_CALL)
    result = BanditScanner(timeout_seconds=0.001).scan(read_project(root))
    assert result.status == "failed"
    assert "longer than" in result.errors[0].reason


NOTHING = {"errors": [], "metrics": {}, "results": []}
LOOKS_CLEAN = {"errors": [], "metrics": {"./a.py": {}}, "results": []}


@pytest.mark.parametrize(
    ("code", "output"),
    [
        (2, ""),
        (2, json.dumps(LOOKS_CLEAN)),
        (-9, json.dumps(LOOKS_CLEAN)),
        (0, ""),
        (0, "not json"),
        (0, "{}"),
        (0, "[]"),
        (0, json.dumps(NOTHING)),  # says all is well, but never opened the file
    ],
)
def test_unusable_answers_are_failed(root, write, monkeypatch, code, output):
    write("a.py", SHELL_CALL)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess([], code, output, "trouble"),
    )
    result = scan(root)
    assert result.status == "failed"
    assert result.errors
