# AgentMCP

A security framework for AI-assisted software development.

AgentMCP checks code while an AI coding agent is writing it. It shows which security problems are new, sends them back to the agent, and checks whether each repair is real.

> **Status:** first working version. It checks Python code with Bandit, looks for passwords and keys with Betterleaks, for unsafe packages with OSV-Scanner and for unsafe Dockerfiles with Trivy, separates new warnings from old ones, answers a coding agent over MCP, and tells Claude Code about new warnings automatically. Not built yet: checking repairs, and saved reports.

## How it will work

1. Save a starting copy of the project before the agent begins.
2. Watch for saved files and check them.
3. Compare the results with the starting copy, so that new warnings are kept apart from old ones.
4. Send new warnings to the agent.
5. Check each repair. Reject it if the warning is only hidden, the problem has moved or the feature is lost.
6. Show the evidence to the developer, who makes the final decision.

## Planned tools

| Part | Tool |
|---|---|
| Language | Python 3.14 |
| Connection to the agent | Model Context Protocol (MCP) and a Claude Code hook |
| Python code | Bandit |
| Passwords and keys | Betterleaks |
| Packages | OSV-Scanner |
| Dockerfiles | Trivy |
| Local records | SQLite |

## Try it

You need [uv](https://docs.astral.sh/uv/). It installs Python 3.14 if you do not have it. In the AgentMCP folder:

```bash
uv sync
```

Download the scanners for packages and Dockerfiles (about 160 MB, once). You can skip this if your project has neither:

```bash
uv run agentmcp setup
```

Add `--npm` to check JavaScript packages too (226 MB more).

Save a starting copy of the project you want to protect, **before** the agent begins:

```bash
uv run agentmcp baseline "path/to/project"
```

See what is new at any time:

```bash
uv run agentmcp check "path/to/project"
```

The exit code is 0 for nothing new, 1 for something to look at, and 2 if the check is not complete.

### Connect Claude Code

Run this inside the project you want to protect. Use full paths:

```bash
claude mcp add agentmcp -- uv run --directory "full/path/to/AgentMCP" agentmcp serve "full/path/to/project"
```

In PowerShell, put quotes around the two dashes: `"--"`.

Then ask Claude Code to "check the project with agentmcp".

### Get warnings automatically

With the step above, Claude Code checks only when it is asked. To have new warnings sent to it after every edit, run this in the AgentMCP folder:

```bash
uv run agentmcp connect "full/path/to/project"
```

Then restart Claude Code. This adds two hooks to `.claude/settings.local.json` in the project. To turn it off, delete them from that file. It works only with Claude Code.

### Connect another agent

AgentMCP works with any agent that can start a local MCP server. The start command is always the same:

```bash
uv run --directory "full/path/to/AgentMCP" agentmcp serve "full/path/to/project"
```

Only the settings file differs. On Windows, write paths with `/`, such as `C:/Users/me/AgentMCP`.

**VS Code Copilot** (`.mcp.json` in the project folder) and **Gemini CLI** (`.gemini/settings.json` in the project folder):

```json
{
  "mcpServers": {
    "agentmcp": {
      "command": "uv",
      "args": ["run", "--directory", "full/path/to/AgentMCP", "agentmcp", "serve", "full/path/to/project"]
    }
  }
}
```

For VS Code, also add `"type": "stdio"` and `"tools": ["*"]` beside `"command"`. Gemini CLI starts the server only in a folder you trust; run `gemini trust` there.

**Codex** (`~/.codex/config.toml`):

```toml
[mcp_servers.agentmcp]
command = "uv"
args = ["run", "--directory", "full/path/to/AgentMCP", "agentmcp", "serve", "full/path/to/project"]
```

These settings follow each tool's own documentation or source code, but we have only tested the connection with Claude Code. For any other agent, look up "MCP server" in its documentation and use the start command above.

### Run the tests

```bash
uv run pytest
```

## Documents

- [Project plan](docs/PLAN.md)
- [How it is built](docs/DESIGN.md)
- [Team rules](CONTRIBUTING.md)

## Team

| Member | Main area |
|---|---|
| Tanveer Ahmed | Starting copy, warning matching |
| Muhammad Anus | Python and secret checks, repair checking |
| Muhammad Kabeer | Package and Dockerfile checks |
| Ammarah Younus | Agent connection, records, experiment runs |

Supervisor: Dr. Lubna Aziz

Final Year Project, BS Artificial Intelligence, Iqra University, Karachi.
