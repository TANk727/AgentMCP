import json
import os
import subprocess

import pytest

from agentmcp.connect import connect
from agentmcp.service import AgentMCPError


def settings_of(root):
    return json.loads((root / ".claude/settings.local.json").read_text("utf-8"))


def send(root, tmp_path, data):
    """Start exactly what is written in the settings, as Claude Code would."""
    [group] = settings_of(root)["hooks"]["PostToolUse"]
    [command] = group["hooks"]
    return subprocess.run(
        [command["command"], *command["args"]],
        input=data,
        cwd=root,
        env={**os.environ, "AGENTMCP_DATA_DIR": str(tmp_path / "data")},
        capture_output=True,
        encoding="utf-8",
        check=False,
    )


EVENT = json.dumps({"hook_event_name": "PostToolUse", "session_id": "one"})


def test_command_in_the_settings_works(root, write, tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTMCP_DATA_DIR", str(tmp_path / "data"))
    from agentmcp.service import Service

    write("a.py", "x = 1\n")
    # The project must not be able to replace parts of AgentMCP.
    write("json.py", "raise SystemExit('replaced')\n")
    write("agentmcp/cli.py", "raise SystemExit('replaced')\n")
    connect(root)
    Service(root).create_baseline()

    process = send(root, tmp_path, EVENT)
    assert (process.returncode, process.stdout, process.stderr) == (0, "", "")
    write("a.py", "eval(x)\n")
    process = send(root, tmp_path, EVENT)
    answer = json.loads(process.stdout)["hookSpecificOutput"]
    assert answer["hookEventName"] == "PostToolUse"
    assert "a.py:1 [new] B307" in answer["additionalContext"]


@pytest.mark.parametrize("data", ["", "not json", "[]", "{}"])
def test_trouble_never_stops_the_agent(root, tmp_path, data):
    connect(root)
    process = send(root, tmp_path, data)
    # 2 would be an order to the agent. 1 only shows the developer an error.
    assert process.returncode == 1
    assert "AgentMCP did not check this" in process.stderr


def test_other_settings_are_kept_and_repeating_is_safe(root, write):
    other = {"matcher": "Bash", "hooks": [{"type": "command", "command": "mine"}]}
    before = {"permissions": {"allow": ["نام"]}, "hooks": {"PostToolUse": [other]}}
    write(".claude/settings.local.json", "\ufeff" + json.dumps(before))
    file, changed = connect(root)
    assert changed
    after = settings_of(root)
    assert after["permissions"] == before["permissions"]
    assert after["hooks"]["PostToolUse"][0] == other
    assert after["hooks"]["PostToolUse"][1]["matcher"] == "Edit|Write|NotebookEdit"
    assert "matcher" not in after["hooks"]["Stop"][0]

    assert connect(root) == (file, False)
    assert settings_of(root) == after
    assert [path.name for path in file.parent.iterdir()] == [file.name]


def test_old_command_is_replaced_not_added(root):
    connect(root)
    file = root / ".claude/settings.local.json"
    settings = settings_of(root)
    settings["hooks"]["Stop"][0]["hooks"][0]["command"] = "old python"
    file.write_text(json.dumps(settings), "utf-8")
    assert connect(root)[1]
    [group] = settings_of(root)["hooks"]["Stop"]
    assert group["hooks"][0]["command"] != "old python"


@pytest.mark.parametrize(
    "text", ["{broken", "[]", '{"hooks": []}', '{"hooks": {"Stop": {}}}']
)
def test_unreadable_settings_are_not_touched(root, write, text):
    file = write(".claude/settings.local.json", text)
    with pytest.raises(AgentMCPError, match="Nothing was changed"):
        connect(root)
    assert file.read_text("utf-8") == text


def test_missing_folder(root):
    with pytest.raises(AgentMCPError, match="Not a folder"):
        connect(root / "missing")
