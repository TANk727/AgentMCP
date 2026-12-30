import json
import shutil
import subprocess

import pytest

from agentmcp.scanners.osv import (
    OsvScanner,
    _find_line,
    _fixed_versions,
    _read_requirements,
    _severity,
    package_files,
)
from agentmcp.service import Service
from agentmcp.snapshot import BaselineStore, read_project
from agentmcp.tools import OSV, Toolbox


def scan(root, tools):
    return OsvScanner(tools).scan(read_project(root))


def rules(result):
    return [finding.rule_id for finding in result.findings]


@pytest.fixture
def fake_tools(tmp_path):
    """Looks installed. Tests replace subprocess.run, so it never starts."""
    box = Toolbox(tmp_path / "data")
    for path in (box.program(OSV), box.package_list("PyPI")):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    return box


# --- reading the files


def test_finds_package_files(root, write):
    write("requirements.txt", "-r other/base.txt\n")
    write("other/base.txt", "-c more.txt\n-r missing.txt\n")
    write("other/more.txt", "-r base.txt\n")
    write("requirements/dev.txt", "")
    write("sub/uv.lock", "")
    write("package-lock.json", "")
    write("notes.txt", "flask\n")
    assert package_files(read_project(root)) == {
        "other/base.txt": "PyPI",
        "other/more.txt": "PyPI",
        "package-lock.json": "npm",
        "requirements.txt": "PyPI",
        "requirements/dev.txt": "PyPI",
        "sub/uv.lock": "PyPI",
    }


def test_exact_versions_are_kept():
    text = (
        "# comment\nA==1.0  # why\nb.c[x,y] == 2.0 ; python_version > '3'\n"
        "d===3\ne==4 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def\n"
        "--index-url https://example.test\n-r base.txt\n"
    )
    kept, unpinned = _read_requirements("r.txt", text)
    assert kept == "A==1.0\nb.c==2.0\nd==3\ne==4\n"
    assert unpinned == []


@pytest.mark.parametrize(
    "line",
    ["flask", "flask>=2.0", "flask==2.*", "flask==2,<3", "-e ./here", "x @ git+https://h/x"],
)
def test_inexact_versions_are_warnings(line):
    kept, [finding] = _read_requirements("r.txt", f"a==1\n\n{line}  # note\n")
    assert kept == "a==1\n"
    assert (finding.rule_id, finding.line, finding.code) == ("UNPINNED", 3, line)


def test_password_in_an_address_is_hidden():
    _, [finding] = _read_requirements("r.txt", "x @ https://me:pass@host/x.zip")
    assert finding.code == "x @ https://<hidden>@host/x.zip"


def test_find_line():
    text = '[[package]]\nname = "jinja2-time"\n[[package]]\nname = "Jinja2"\nversion = "2.1"\n'
    assert _find_line(text, "jinja2", "2.1") == 4
    assert _find_line("typing.extensions==4", "typing-extensions", "4") == 1
    assert _find_line("nothing", "jinja2", "2.1") == 1


def test_severity_and_fixed_versions():
    scores = ["9.8", "7.0", "4", "0.1", "", "odd"]
    names = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "UNKNOWN"]
    assert [_severity(score) for score in scores] == names
    item = {
        "affected": [
            {
                "package": {"name": "A_b"},
                "ranges": [
                    {"type": "GIT", "events": [{"fixed": "commit"}]},
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]},
                ],
            },
            {
                "package": {"name": "other"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "9"}]}],
            },
        ]
    }
    assert _fixed_versions(item, "a-b") == ["2"]


# --- never clean by mistake


def test_project_without_packages_needs_no_tools(root, write, tmp_path):
    write("a.py", "x = 1\n")
    assert scan(root, Toolbox(tmp_path / "none")).status == "ok"


@pytest.mark.parametrize(
    ("name", "advice"),
    [("requirements.txt", "agentmcp setup"), ("package-lock.json", "setup --npm")],
)
def test_missing_tool_or_list_is_failed(root, write, fake_tools, name, advice):
    write(name, "jinja2==2.10\n")
    if name == "requirements.txt":
        fake_tools.program(OSV).unlink()
    result = scan(root, fake_tools)
    assert result.status == "failed"
    assert advice in result.errors[0].reason


def answer_with(monkeypatch, code, output):
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess([], code, output, ""),
    )


def make_answer(folders):
    return json.dumps(
        {
            "results": [
                {"source": {"path": f"C:\\tmp\\{folder}\\x.txt"}, "packages": packages}
                for folder, packages in folders.items()
            ]
        }
    )


SAFE = [{"package": {"name": "a", "version": "1"}}]
CANARY = [{"package": {"name": "jinja2", "version": "2.10"}, "groups": [{"ids": ["X"]}]}]


def test_answer_is_believed_only_if_the_canary_is_found(
    root, write, fake_tools, monkeypatch
):
    write("requirements.txt", "a==1\n")
    answer_with(monkeypatch, 1, make_answer({"canary": CANARY, "0": SAFE}))
    assert scan(root, fake_tools).status == "ok"
    answer_with(monkeypatch, 0, make_answer({"canary": SAFE, "0": SAFE}))
    result = scan(root, fake_tools)
    assert result.status == "failed"
    assert "cannot be trusted" in result.errors[0].reason


@pytest.mark.parametrize(
    ("code", "output"),
    [
        (128, make_answer({"canary": CANARY, "0": SAFE})),
        (1, ""),
        (1, "{}"),
        (1, make_answer({"0": SAFE})),
        (1, make_answer({"canary": CANARY})),
        (1, make_answer({"canary": CANARY, "0": []})),
        (1, make_answer({"canary": CANARY, "0": [{"groups": [{}]}]})),
    ],
)
def test_unusable_answers_are_failed(
    root, write, fake_tools, monkeypatch, code, output
):
    write("requirements.txt", "a==1\n")
    answer_with(monkeypatch, code, output)
    result = scan(root, fake_tools)
    assert result.status == "failed"
    assert result.errors


def test_note_when_the_list_changed(root, write, tmp_path, fake_tools):
    service = Service(root, BaselineStore(tmp_path / "data"), [OsvScanner(fake_tools)])
    write("a.py", "x = 1\n")
    service.create_baseline()
    about = fake_tools.package_list("PyPI").with_name("about.json")
    about.write_text('{"downloaded": "today"}')
    assert service.check_project().notes == []  # no packages, so it does not matter
    write("requirements.txt", "flask\n")
    assert "list of unsafe packages was changed" in service.check_project().notes[0]
    service.create_baseline(replace=True)
    assert service.check_project().notes == []


# --- with the real OSV-Scanner


def test_finds_an_unsafe_package(root, write, real_tools):
    write("api/requirements.txt", "six==1.16.0\n\nJinja2==2.10  # old\n")
    # None of these may switch the warning off.
    ignore = '[[IgnoredVulns]]\nid = "CVE-2019-10906"\n'
    write("osv-scanner.toml", ignore)
    write("api/osv-scanner.toml", ignore)
    result = scan(root, real_tools)
    assert result.status == "ok"
    finding = next(f for f in result.findings if f.rule_id == "CVE-2019-10906")
    assert (finding.path, finding.line) == ("api/requirements.txt", 3)
    assert finding.code == "jinja2==2.10"
    assert "Fixed in: 2.10.1" in finding.message
    assert {f.line for f in result.findings} == {3}  # six is fine


def test_reads_lock_files(root, write, real_tools):
    package = '[[package]]\nname = "jinja2"\nversion = "2.10"\n'
    write("uv.lock", f"version = 1\n\n{package}")
    write("broken/uv.lock", "garbage {{{")
    result = scan(root, real_tools)
    assert result.status == "partial"
    assert result.unchecked_paths == {"broken/uv.lock"}
    assert {(f.path, f.line) for f in result.findings} == {("uv.lock", 4)}


def test_damaged_list_is_failed(root, write, real_tools, tmp_path):
    box = Toolbox(tmp_path / "data")
    box.folder.mkdir(parents=True)
    shutil.copy(real_tools.program(OSV), box.program(OSV))
    box.package_list("PyPI").parent.mkdir(parents=True)
    box.package_list("PyPI").write_bytes(b"damaged")
    write("requirements.txt", "jinja2==2.10\n")
    assert scan(root, box).status == "failed"
