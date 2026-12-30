import os
import sqlite3
from contextlib import closing

import pytest

from agentmcp.models import Finding
from agentmcp.snapshot import (
    MAX_FILE_BYTES,
    BaselineStore,
    data_folder,
    decode_source,
    read_project,
)


def test_reads_text_files_and_lists_skipped_folders(root, write):
    write("a.py", "x = 1\n")
    write("pkg/b.PYW", "x = 2\n")
    write("notes.txt", "hello")
    write(".git/hook.py", "x = 3\n")
    write("venv/lib.py", "x = 4\n")
    project = read_project(root)
    assert set(project.texts) == {"a.py", "pkg/b.PYW", "notes.txt"}
    assert project.python_paths == ["a.py", "pkg/b.PYW"]
    assert project.skipped == ["venv"]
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


def test_files_that_are_not_plain_text(root):
    (root / "picture.png").write_bytes(b"\x89PNG\0\0")
    (root / "data.csv").write_bytes(b"1" * (MAX_FILE_BYTES + 1))
    (root / "notes.txt").write_text("x", encoding="utf-16")
    project = read_project(root)
    assert project.texts == {}
    assert project.skipped == ["data.csv (large file)"]
    assert [error.path for error in project.errors] == ["notes.txt"]


def test_save_load_and_replace(root, tmp_path):
    store = BaselineStore(tmp_path / "data")
    assert store.load(root) is None
    finding = Finding(
        "bandit", "B307", "MEDIUM", "HIGH", "m", "a.py", 1, 1, 1, "eval(x)", "id", "", False
    )
    saved = store.save(root, [finding], {"a.py": ["f1", "f2"]})
    assert store.load(root) == saved
    store.save(root, [], {})
    assert store.load(root).findings == []
    assert store.load(tmp_path) is None


def test_data_folder_can_be_chosen(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTMCP_DATA_DIR", str(tmp_path))
    assert data_folder() == tmp_path


def test_hash_key_stays_the_same_on_one_computer(tmp_path):
    key = BaselineStore(tmp_path / "one").hash_key()
    assert len(key) == 32
    assert BaselineStore(tmp_path / "one").hash_key() == key
    assert BaselineStore(tmp_path / "two").hash_key() != key


def test_old_format_with_source_code_is_removed(root, tmp_path):
    folder = tmp_path / "data"
    folder.mkdir()
    file = folder / "agentmcp.sqlite3"
    with closing(sqlite3.connect(file)) as connection, connection:
        connection.execute(
            "CREATE TABLE baselines (project TEXT PRIMARY KEY, created_at TEXT,"
            "texts TEXT, findings TEXT)"
        )
        connection.execute(
            "INSERT INTO baselines VALUES (?, 'then', 'OLD SOURCE CODE', '[]')",
            (BaselineStore._key(root),),
        )
    assert b"OLD SOURCE CODE" in file.read_bytes()
    assert BaselineStore(folder).load(root) is None
    assert b"OLD SOURCE CODE" not in file.read_bytes()
