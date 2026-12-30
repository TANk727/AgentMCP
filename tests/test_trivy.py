import json
import subprocess

import pytest

from agentmcp.scanners.trivy import TrivyScanner
from agentmcp.snapshot import read_project
from agentmcp.tools import TRIVY, Toolbox

BAD = "FROM python:3.12\nRUN apt-get install curl\nUSER root\n"
GOOD = 'FROM python:3.12\nUSER app\nHEALTHCHECK CMD true\nCMD ["python"]\n'


def scan(root, tools):
    return TrivyScanner(tools).scan(read_project(root))


@pytest.fixture
def fake_tools(tmp_path):
    box = Toolbox(tmp_path / "data")
    box.folder.mkdir(parents=True)
    box.program(TRIVY).touch()
    return box


def test_which_files_are_dockerfiles(root, write, tmp_path):
    for name in ("Dockerfile", "a/Dockerfile.dev", "api.dockerfile", "Containerfile"):
        write(name, BAD)
    for name in ("Dockerfile.md", "Dockerfile.j2", "docker.txt", "mydockerfile"):
        write(name, BAD)
    project = read_project(root)
    result = TrivyScanner(Toolbox(tmp_path / "none")).scan(project)
    assert result.unchecked_paths == {
        "Dockerfile",
        "a/Dockerfile.dev",
        "api.dockerfile",
        "Containerfile",
    }
    assert result.status == "failed"
    assert "agentmcp setup" in result.errors[0].reason
    assert sorted(project.skipped) == [
        "Dockerfile.j2 (not a finished Dockerfile)",
        "Dockerfile.md (not a finished Dockerfile)",
    ]


def test_project_without_dockerfiles_needs_no_tools(root, write, tmp_path):
    write("a.py", "x = 1\n")
    assert scan(root, Toolbox(tmp_path / "none")).status == "ok"


def make_answer(target="0/Dockerfile", successes=1):
    summary = {"Successes": successes, "Failures": 0}
    return json.dumps({"Results": [{"Target": target, "MisconfSummary": summary}]})


@pytest.mark.parametrize(
    ("code", "output", "status"),
    [
        (0, make_answer(), "ok"),
        (2, make_answer(), "failed"),
        (0, "", "failed"),
        (0, "[]", "failed"),
        (0, "{}", "failed"),  # Trivy's answer for a file it cannot read
        (0, make_answer(successes=0), "failed"),
        (0, make_answer("9/Dockerfile"), "failed"),
    ],
)
def test_only_a_full_answer_is_ok(
    root, write, fake_tools, monkeypatch, code, output, status
):
    write("Dockerfile", GOOD)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess([], code, output, ""),
    )
    result = scan(root, fake_tools)
    assert result.status == status
    assert bool(result.errors) == (status != "ok")


# --- with the real Trivy


def test_finds_unsafe_settings(root, write, real_tools):
    write("Dockerfile", BAD)
    write("good/Dockerfile", GOOD)
    result = scan(root, real_tools)
    assert result.status == "ok"
    assert {finding.path for finding in result.findings} == {"Dockerfile"}
    found = {finding.rule_id: finding for finding in result.findings}
    assert (found["DS-0002"].line, found["DS-0002"].code) == (3, "USER root")
    assert found["DS-0002"].severity == "HIGH"
    assert found["DS-0026"].code == "(the whole file)"  # HEALTHCHECK is missing


@pytest.mark.parametrize("mark", ["#trivy:ignore:*", "# TRIVY:ignore:DS-0002"])
def test_ignore_comments_and_settings_do_not_hide(
    root, write, real_tools, monkeypatch, mark
):
    write("Dockerfile", f"{mark}\nFROM python:3.12\n{mark}\nUSER root\n")
    write(".trivyignore", "DS-0002\n")
    write("trivy.yaml", "severity: CRITICAL\n")
    monkeypatch.setenv("TRIVY_SEVERITY", "CRITICAL")
    result = scan(root, real_tools)
    [finding] = [f for f in result.findings if f.rule_id == "DS-0002"]
    assert (finding.line, finding.suppressed) == (4, True)


def test_unreadable_dockerfile_is_reported(root, write, real_tools):
    write("Dockerfile", GOOD)
    write("bad/Dockerfile", "FROM\nBLAH")
    result = scan(root, real_tools)
    assert result.status == "partial"
    assert [error.path for error in result.errors] == ["bad/Dockerfile"]
