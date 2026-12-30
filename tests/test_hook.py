import json
import random
import string
from datetime import timedelta

import pytest
from conftest import SHELL_CALL

from agentmcp import hook
from agentmcp.scanners.bandit import BanditScanner
from agentmcp.service import Service
from agentmcp.snapshot import BaselineStore

EVAL = "def calculate(text):\n    return eval(text)\n"


@pytest.fixture
def service(root, tmp_path):
    # Bandit alone is faster; one test below uses both scanners.
    return Service(root, BaselineStore(tmp_path / "data"), [BanditScanner()])


@pytest.fixture
def after_edit(service):
    def send(session="one"):
        event = {"hook_event_name": "PostToolUse", "session_id": session}
        result = hook.answer(service, event)
        return result.get("hookSpecificOutput", {}).get("additionalContext", "")

    return send


def stop(service, active=False):
    event = {
        "hook_event_name": "Stop",
        "session_id": "one",
        "stop_hook_active": active,
    }
    return hook.answer(service, event)


def test_new_warning_is_told_once(service, write, after_edit):
    write("a.py", SHELL_CALL)
    service.create_baseline()
    assert after_edit() == ""
    write("b.py", EVAL)
    message = after_edit()
    assert "b.py:2 [new] B307" in message
    assert "return eval(text)" in message
    assert "a.py" not in message
    # The same warning on another line is still the same warning.
    write("b.py", "import os\n\n" + EVAL)
    assert after_edit() == ""
    assert "B307" in after_edit(session="two")


def test_warning_that_comes_back_is_told_again(service, write, after_edit):
    write("a.py", "x = 1\n")
    service.create_baseline()
    write("a.py", EVAL)
    assert after_edit()
    write("a.py", "x = 1\n")
    assert after_edit() == ""
    write("a.py", EVAL)
    assert after_edit()


def test_second_identical_warning_is_told(service, write, after_edit):
    write("a.py", "x = 1\n")
    service.create_baseline()
    write("a.py", EVAL)
    assert after_edit()
    write("a.py", EVAL + "\n\n" + EVAL)
    assert after_edit().count("B307") == 1


def test_changed_and_moved_warnings_are_told(service, write, root, after_edit):
    write("a.py", EVAL)
    write("b.py", SHELL_CALL)
    service.create_baseline()
    write("a.py", EVAL.replace("eval(text)", "eval(text + '')"))
    (root / "b.py").rename(root / "c.py")
    message = after_edit()
    assert "a.py:2 [changed] B307" in message
    assert "c.py:5 [moved from another file] B602" in message


def test_stop_catches_what_the_edit_hook_missed(service, write):
    write("a.py", "x = 1\n")
    service.create_baseline()
    assert stop(service) == {}
    write("a.py", EVAL)  # such as by a shell command
    result = stop(service)
    assert result["decision"] == "block"
    assert "B307" in result["reason"]
    assert result["systemMessage"] == "AgentMCP: Warnings: 1 new."
    # Nothing changed since, such as when the developer only asked a question.
    assert stop(service) == {}


def test_developer_is_told_again_when_something_changes(service, write, after_edit):
    write("a.py", "x = 1\n")
    service.create_baseline()
    write("a.py", EVAL)
    assert after_edit()
    assert stop(service) == {"systemMessage": "AgentMCP: Warnings: 1 new."}
    assert after_edit() == ""  # an edit in between must not repeat it
    assert stop(service) == {}
    write("a.py", EVAL + "\n\n" + SHELL_CALL)
    assert after_edit()
    assert stop(service) == {"systemMessage": "AgentMCP: Warnings: 3 new."}


def test_stop_does_not_repeat_what_the_edit_hook_said(service, write, after_edit):
    write("a.py", "x = 1\n")
    service.create_baseline()
    write("a.py", EVAL)
    assert after_edit()
    assert "decision" not in stop(service)


def test_stop_never_blocks_twice_in_a_row(service, write):
    write("a.py", "x = 1\n")
    service.create_baseline()
    write("a.py", EVAL)
    assert "decision" not in stop(service, active=True)


def test_incomplete_check_is_told_once_and_forgets_nothing(service, write, after_edit):
    write("a.py", "x = 1\n")
    service.create_baseline()
    write("a.py", EVAL)
    write("b.py", "x = 1\n")
    assert after_edit()
    write("a.py", EVAL + "def (\n")
    message = after_edit()
    assert "incomplete" in message
    assert "a.py: syntax error" in message
    assert after_edit() == ""
    write("a.py", EVAL)
    assert after_edit() == ""  # this warning was told before the file broke


def test_missing_starting_copy_is_told_to_the_developer_once(service):
    result = stop(service)
    assert list(result) == ["systemMessage"]
    assert "agentmcp baseline" in result["systemMessage"]
    assert stop(service) == {}


def test_long_lists_are_shortened(service, write, after_edit):
    write("a.py", "x = 1\n")
    service.create_baseline()
    write("a.py", "".join(f"eval(x{n} + '{'y' * 900}')\n" for n in range(30)))
    message = after_edit()
    assert "and 20 more" in message
    assert len(message) < 10_000


def test_keys_stay_hidden(root, tmp_path, write):
    service = Service(root, BaselineStore(tmp_path / "data"))
    write("a.py", "x = 1\n")
    service.create_baseline()
    key = "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))
    write("a.py", f'token = "{key}"\n')
    event = {"hook_event_name": "PostToolUse", "session_id": "نام"}
    output = hook.run(service, json.dumps(event, ensure_ascii=False).encode())
    assert "github-pat" in output
    assert "<hidden>" in output
    assert key not in output
    assert key.encode() not in (tmp_path / "data" / "agentmcp.sqlite3").read_bytes()


def test_old_sessions_are_forgotten(root, tmp_path, monkeypatch):
    store = BaselineStore(tmp_path / "data")
    store.remember_told(root, "old", {"a"})
    assert store.told(root, "old") == {"a"}
    monkeypatch.setattr("agentmcp.snapshot.REMEMBER_SESSIONS", timedelta(days=-1))
    store.remember_told(root, "new", {"b"})
    assert store.told(root, "old") == set()
