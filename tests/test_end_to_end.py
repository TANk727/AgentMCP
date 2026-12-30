"""The real thing: separate processes, real Bandit, real MCP messages."""

import asyncio
import os
import subprocess
import sys

import pytest
from conftest import SHELL_CALL
from mcp import Client, StdioServerParameters

AGENTMCP = [sys.executable, "-m", "agentmcp.cli"]


@pytest.fixture
def environment(tmp_path):
    return {**os.environ, "AGENTMCP_DATA_DIR": str(tmp_path / "data")}


def ask(root, environment, tool):
    async def conversation():
        server = StdioServerParameters(
            command=AGENTMCP[0], args=[*AGENTMCP[1:], "serve", str(root)], env=environment
        )
        async with Client(server, read_timeout_seconds=60) as client:
            tools = {tool.name for tool in (await client.list_tools()).tools}
            return tools, await client.call_tool(tool, {})

    return asyncio.run(conversation())


def test_agent_sees_only_the_new_warning(root, write, environment):
    write("app.py", SHELL_CALL)
    subprocess.run([*AGENTMCP, "baseline", str(root)], env=environment, check=True)

    write(
        "app.py",
        "import os\n\n" + SHELL_CALL + "\n\ndef ping(host):\n"
        "    subprocess.run('ping ' + host, shell=True)\n",
    )
    tools, answer = ask(root, environment, "check_project")

    # No tool here may create a starting copy.
    assert tools == {"check_project", "list_existing_warnings"}
    assert not answer.is_error
    report = answer.structured_content
    assert report["status"] == "ok"
    assert [(f["rule_id"], f["line"], f["scope"]) for f in report["new"]] == [
        ("B602", 11, "ping")
    ]
    assert report["existing_count"] == 2
    assert report["resolved"] == []

    _, answer = ask(root, environment, "list_existing_warnings")
    assert [f["rule_id"] for f in answer.structured_content["result"]] == ["B404", "B602"]


def test_agent_is_told_when_there_is_no_starting_copy(root, environment):
    _, answer = ask(root, environment, "check_project")
    assert answer.is_error
    assert "agentmcp baseline" in answer.content[0].text
