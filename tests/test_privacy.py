"""Passwords and keys must not appear in any answer or in the database."""

import base64
import json
import shutil
import subprocess
from dataclasses import asdict

import pytest
from test_betterleaks import make_key

from agentmcp.models import Finding
from agentmcp.privacy import fingerprint, protect
from agentmcp.service import Service
from agentmcp.snapshot import BaselineStore


@pytest.fixture
def service(root, tmp_path):
    return Service(root, BaselineStore(tmp_path / "data"))


def saved_bytes(service):
    return (service.store.folder / "agentmcp.sqlite3").read_bytes()


def test_fingerprint_needs_the_same_key():
    assert fingerprint("a", b"1") == fingerprint("a", b"1")
    assert fingerprint("a", b"1") != fingerprint("b", b"1")
    assert fingerprint("a", b"1") != fingerprint("a", b"2")


@pytest.mark.parametrize(
    "code",
    [
        'token = "{key}"\n',
        "password = '{key}'\n",
        'def f(password="{key}"):\n    pass\n',
        # Bandit shows this line for another reason: shell=True.
        'import subprocess\nsubprocess.run("login {key} " + x, shell=True)\n',
        # A password as people write them, with a character Python escapes.
        'password = "{key}\\\\x"\n',
    ],
)
def test_secret_is_hidden_everywhere(service, write, code):
    key = make_key()
    write("a.py", code.replace("{key}", key))
    service.create_baseline()
    assert service.existing_warnings()
    assert key not in repr(service.existing_warnings())
    assert key.encode() not in saved_bytes(service)

    other = make_key()
    write("b.py", code.replace("{key}", other))
    report = service.check_project()
    assert report.new
    assert other not in json.dumps(asdict(report))
    assert "<hidden>" in json.dumps(asdict(report))


def test_short_password_is_hidden(service, write):
    write("a.py", 'password = "abc"\nalphabet = abc\n')
    service.create_baseline()
    findings = service.existing_warnings()
    assert findings
    for finding in findings:
        assert finding.code == 'password = "<hidden>"'
        assert "'abc'" not in finding.message


def hidden_code(code, secret):
    """Hide a secret that another scanner found, in a warning with this code."""
    source, shown = (
        Finding("s", "R", "HIGH", "HIGH", "m", "a.py", 1, 1, 1, text, "", "", False)
        for text in (secret, code)
    )
    return protect([source, shown], {source: secret}, b"key")[1].code


def test_short_secret_does_not_ruin_other_words():
    assert hidden_code("abcdef = f('abc')", "abc") == "abcdef = f('<hidden>')"


def test_one_line_of_a_long_key_is_hidden():
    long_line = "A1b2C3d4E5f6G7h8I9"
    assert hidden_code(f"x = {long_line}", f"start\n{long_line}\nend") == "x = <hidden>"


def test_encoded_key_hides_the_whole_statement(service, write):
    encoded = base64.b64encode(f"token = {make_key()}".encode()).decode()
    write("a.py", f'data = "{encoded}"\n')
    service.create_baseline()
    [finding] = service.existing_warnings()
    assert finding.code == "<hidden>"
    assert encoded.encode() not in saved_bytes(service)


def test_private_key_of_many_lines_is_hidden(service, write):
    body = [make_key()[4:] + make_key()[4:] for _ in range(12)]
    kind = "RSA PRIVATE KEY"
    text = "\r\n".join([f"-----BEGIN {kind}-----", *body, f"-----END {kind}-----"])
    write("server.txt", text)
    service.create_baseline()
    assert service.existing_warnings()
    assert not [line for line in body if line in repr(service.existing_warnings())]


def test_database_holds_no_source_code(service, write):
    write("a.py", "import subprocess\nvery_private_name = 1\n")
    service.create_baseline()
    assert b"very_private_name" not in saved_bytes(service)


def test_replacing_one_key_with_another_is_noticed(service, write):
    write("a.py", f'account = "{make_key()}"\n')
    service.create_baseline()
    assert service.check_project().existing_count == 1
    write("a.py", f'account = "{make_key()}"\n')
    report = service.check_project()
    [pair] = report.changed
    # They look the same once hidden, but their fingerprints differ.
    assert pair.before.code == pair.after.code == 'account = "<hidden>"'
    assert pair.before.code_id != pair.after.code_id


@pytest.mark.skipif(not shutil.which("git"), reason="needs Git")
def test_moving_a_key_to_a_private_file_is_a_good_repair(service, root, write):
    subprocess.run(["git", "init", "-q", root], check=True)
    key = make_key()
    write(".gitignore", ".env\n")
    write("a.py", f'account = "{key}"\n')
    service.create_baseline()
    write("a.py", 'import os\n\naccount = os.environ["ACCOUNT"]\n')
    write(".env", f"ACCOUNT={key}\n")
    report = service.check_project()
    assert report.summary == "No new warnings in 3 file(s)."
    assert [finding.path for finding in report.resolved] == ["a.py"]
