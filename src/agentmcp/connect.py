"""Add our hooks to a project's Claude Code settings."""

import json
import os
import sys
from pathlib import Path

from agentmcp.service import AgentMCPError

EDIT_TOOLS = "Edit|Write|NotebookEdit"


def connect(project: Path) -> tuple[Path, bool]:
    """Return the settings file, and whether it had to be changed."""
    if not project.is_dir():
        raise AgentMCPError(f"Not a folder: {project}")
    project = project.resolve()
    # The "local" file is for one person: it holds paths from this computer.
    file = project / ".claude" / "settings.local.json"
    before = _read(file)
    after = json.loads(json.dumps(before))  # a separate copy
    hooks = after.setdefault("hooks", {})
    _check_type(hooks, dict, file)
    for event, matcher in (("PostToolUse", EDIT_TOOLS), ("Stop", None)):
        groups = hooks.setdefault(event, [])
        _check_type(groups, list, file)
        groups[:] = [group for group in groups if not _is_ours(group)]
        group = {"matcher": matcher} if matcher else {}
        groups.append(group | {"hooks": [_command(project)]})
    if after == before:
        return file, False

    file.parent.mkdir(exist_ok=True)
    # Write beside the file, then swap: a crash cannot leave half a file.
    temporary = file.with_name(file.name + ".agentmcp")
    text = json.dumps(after, indent=2, ensure_ascii=False) + "\n"
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, file)
    return file, True


def _command(project: Path) -> dict:
    return {
        "type": "command",
        # With "args", Claude Code starts the program directly, without a shell.
        "command": sys.executable,
        # -I: do not import modules from the project folder.
        "args": ["-I", "-m", "agentmcp.cli", "hook", str(project)],
        "timeout": 300,
    }


def _is_ours(group: object) -> bool:
    """We always put our command in a group of its own."""
    try:
        [hook] = group["hooks"]
        return hook["args"][1:4] == ["-m", "agentmcp.cli", "hook"]
    except (KeyError, TypeError, ValueError):
        return False


def _read(file: Path) -> dict:
    try:
        settings = json.loads(file.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        raise AgentMCPError(f"Nothing was changed: cannot read {file}: {error}") from error
    _check_type(settings, dict, file)
    return settings


def _check_type(value: object, kind: type, file: Path) -> None:
    if not isinstance(value, kind):
        raise AgentMCPError(f"Nothing was changed: {file} has an unexpected form")
