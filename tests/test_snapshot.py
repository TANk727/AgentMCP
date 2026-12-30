import os

import pytest

from agentmcp.models import Finding
from agentmcp.snapshot import BaselineStore, data_folder, decode_source, read_project


def test_reads_only_python_files_and_lists_skipped_folders(root, write):
    write("a.py", "x = 1\n")
    write("pkg/b.PYW", "x = 2\n")
    write("notes.txt", "hello")
    write(".git/hook.py", "x = 3\n")
    write("venv/lib.py", "x = 4\n")
    project = read_project(root)
    assert set(project.texts) == {"a.py", "pkg/b.PYW"}
    assert project.skipped_folders == ["venv"]
    assert project.errors == []


def test_decoding():
    assert decode_source(b"a\r\nb\rc\n") == "a\nb\nc\n"
    assert decode_source("# coding: latin-1\n# é".encode("latin-1")).endswith("é")
    assert decode_source(b"\xef\xbb\xbfx = 1") == "x = 1"
    assert decode_source(b"# \xff") == "# \ufffd"


def test_missing_folder(root):
    with pytest.raises(NotADirectoryError):
        read_project(root / "missing")


@pytest.mark.skipif(os.name == "nt", reason="links need special rights on Windows")
def test_link_out_of_the_project_is_reported(root, tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n")
    (root / "link.py").symlink_to(outside)
    project = read_project(root)
    assert project.texts == {}
    assert [error.path for error in project.errors] == ["link.py"]


def test_save_load_and_replace(root, write, tmp_path):
    write("a.py", "eval(x)\n")
    store = BaselineStore(tmp_path / "data")
    assert store.load(root) is None
    finding = Finding(
        "bandit", "B307", "MEDIUM", "HIGH", "m", "a.py", 1, 1, 1, "eval(x)", "", False
    )
    saved = store.save(read_project(root), [finding])
    assert store.load(root) == saved
    store.save(read_project(root), [])
    assert store.load(root).findings == []
    assert store.load(tmp_path) is None


def test_data_folder_can_be_chosen(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTMCP_DATA_DIR", str(tmp_path))
    assert data_folder() == tmp_path
