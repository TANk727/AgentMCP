import json
import random
import shutil
import string
import subprocess
from pathlib import Path

import pytest

from agentmcp.scanners.betterleaks import BetterleaksScanner
from agentmcp.snapshot import read_project


def make_key():
    """A made-up GitHub key. It is never written in this repository."""
    return "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))


def scan(root):
    return BetterleaksScanner().scan(read_project(root))


def places(result):
    return [(finding.path, finding.line) for finding in result.findings]


def test_finds_a_key_and_fills_in_the_record(root, write):
    key = make_key()
    write("app/a.py", f'def connect():\n    token = "{key}"\n    return token\n')
    result = scan(root)
    [finding] = result.findings
    assert result.status == "ok"
    assert (finding.path, finding.line, finding.rule_id) == ("app/a.py", 2, "github-pat")
    assert (finding.scope, finding.confidence) == ("connect", "HIGH")
    assert result.secrets == {finding: key}


def test_checks_files_that_are_not_python(root, write):
    write("config.yaml", f"a: 1\ntoken: {make_key()}\n")
    write(".env.example", f"TOKEN={make_key()}\n")
    assert places(scan(root)) == [(".env.example", 1), ("config.yaml", 2)]


@pytest.mark.parametrize("mark", ["betterleaks:allow", "gitleaks:allow"])
def test_allow_comment_does_not_hide_a_key(root, write, mark):
    write("a.py", f'token = "{make_key()}"  # {mark}\n')
    [finding] = scan(root).findings
    assert finding.suppressed


def test_settings_cannot_switch_it_off(root, write, monkeypatch):
    settings = '[[rules]]\nid = "none"\nregex = "zzzz"\n'
    write("a.py", f'token = "{make_key()}"\n')
    write(".betterleaks.toml", settings)
    write(".gitleaks.toml", settings)
    monkeypatch.setenv("BETTERLEAKS_CONFIG_TOML", settings)
    assert ("a.py", 1) in places(scan(root))


def test_keys_are_never_sent_anywhere(root, write, monkeypatch):
    monkeypatch.setenv("BETTERLEAKS_VALIDATE", "true")
    write("a.py", f'token = "{make_key()}"\n')
    seen = {}
    real_run = subprocess.run

    def run(command, **options):
        seen.update(command=command, env=options["env"])
        return real_run(command, **options)

    monkeypatch.setattr(subprocess, "run", run)
    assert scan(root).status == "ok"
    assert {"--validate=false", "--analyze=false"} <= set(seen["command"])
    assert not [name for name in seen["env"] if name.startswith("BETTERLEAKS")]


@pytest.mark.skipif(not shutil.which("git"), reason="needs Git")
def test_env_file_is_private_only_if_git_ignores_it(root, write):
    write(".env", f"TOKEN={make_key()}\n")
    assert places(scan(root)) == [(".env", 1)]
    subprocess.run(["git", "init", "-q", root], check=True)
    assert places(scan(root)) == [(".env", 1)]
    write(".gitignore", ".env\nconfig.py\n")
    write("config.py", f'TOKEN = "{make_key()}"\n')  # only .env files are excused
    project = read_project(root)
    result = BetterleaksScanner().scan(project)
    assert places(result) == [("config.py", 1)]
    assert project.skipped == [".env (private: ignored by Git)"]


def test_vanished_file_is_failed_not_clean(root, write):
    path = Path(write("a.py", "x = 1\n"))
    project = read_project(root)
    path.unlink()
    assert BetterleaksScanner().scan(project).status == "failed"


COMPLETE = {"state": "complete"}


@pytest.mark.parametrize(
    ("code", "output"),
    [
        (2, json.dumps({"findings": [], "scan": COMPLETE})),
        (0, ""),
        (0, "{}"),
        (0, "[]"),
        (0, json.dumps({"scan": COMPLETE})),
        (1, json.dumps({"findings": [{"rule_id": "x"}], "scan": COMPLETE})),
        (1, json.dumps({"findings": [], "scan": {"state": "incomplete"}})),
    ],
)
def test_unusable_answers_are_failed(root, write, monkeypatch, code, output):
    write("a.py", "x = 1\n")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess([], code, output, ""),
    )
    result = scan(root)
    assert result.status == "failed"
    assert result.errors
