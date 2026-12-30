import hashlib
import io
import tarfile
import zipfile

import pytest

from agentmcp import tools
from agentmcp.tools import OSV, TRIVY, SetupFailed, Tool, Toolbox


def serve(content, calls=None):
    """Stands in for the internet."""

    def fetch(url, target):
        if calls is not None:
            calls.append(url)
        target.write_bytes(content)
        return hashlib.sha256(content).hexdigest()

    return fetch


def make_tool(name, content):
    digest = hashlib.sha256(content).hexdigest()
    files = {tools.this_computer(): (name, digest)}
    return Tool("thing", "1.0", "https://example.test/{}", files)


def zipped(name, content):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr(name, content)
        archive.writestr("../../evil", "evil")
    return data.getvalue()


def tarred(name, content):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        for entry, text in ((name, content), ("../../evil", b"evil")):
            info = tarfile.TarInfo(entry)
            info.size = len(text)
            archive.addfile(info, io.BytesIO(text))
    return data.getvalue()


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("thing", b"program"),
        ("thing.zip", zipped("thing.exe", b"program")),
        ("thing.tar.gz", tarred("thing", b"program")),
    ],
)
def test_install_once(tmp_path, name, content):
    calls = []
    box = Toolbox(tmp_path / "data", serve(content, calls))
    tool = make_tool(name, content)
    assert box.install(tool)
    assert not box.install(tool)
    assert calls == [f"https://example.test/{name}"]
    assert box.program(tool).read_bytes() == b"program"
    assert not list(tmp_path.rglob("evil"))
    assert [path.name for path in box.folder.iterdir()] == [box.program(tool).name]


def test_changed_file_is_refused(tmp_path):
    box = Toolbox(tmp_path, serve(b"infected"))
    tool = make_tool("thing", b"program")
    with pytest.raises(SetupFailed, match="refused"):
        box.install(tool)
    assert list(box.folder.iterdir()) == []


def test_no_internet(tmp_path):
    def fetch(url, target):
        target.write_bytes(b"half")
        raise OSError("connection lost")

    box = Toolbox(tmp_path, fetch)
    with pytest.raises(SetupFailed, match="connection lost"):
        box.install(make_tool("thing", b"program"))
    with pytest.raises(SetupFailed, match="connection lost"):
        box.install_list("PyPI")
    assert not box.package_list("PyPI").exists()


def test_unknown_computer(tmp_path):
    with pytest.raises(SetupFailed, match="not available"):
        Toolbox(tmp_path).install(Tool("thing", "1", "", {}))


def test_package_list_is_replaced_only_when_asked(tmp_path):
    box = Toolbox(tmp_path, serve(zipped("a", "old")))
    assert box.lists_id() == ""
    assert box.install_list("PyPI")
    before = box.package_list("PyPI").read_bytes()
    assert box.lists_id().startswith("PyPI 2")
    box = Toolbox(tmp_path, serve(zipped("a", "new")))
    assert not box.install_list("PyPI")
    assert box.package_list("PyPI").read_bytes() == before
    assert box.install_list("PyPI", update=True)
    assert box.package_list("PyPI").read_bytes() != before


def test_damaged_list_does_not_replace_a_good_one(tmp_path):
    good = zipped("a", "good")
    Toolbox(tmp_path, serve(good)).install_list("PyPI")
    with pytest.raises(SetupFailed, match="damaged"):
        Toolbox(tmp_path, serve(b"<html>")).install_list("PyPI", update=True)
    assert Toolbox(tmp_path).package_list("PyPI").read_bytes() == good


@pytest.mark.parametrize("tool", [OSV, TRIVY])
def test_real_tools_have_fixed_versions(tool):
    assert {"win32-x64", "linux-x64"} <= set(tool.files)
    assert tool.version in tool.url
    assert tool.url.startswith("https://github.com/")
    assert all(len(digest) == 64 for _, digest in tool.files.values())
