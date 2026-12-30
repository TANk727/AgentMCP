# AgentMCP

A security framework for AI-assisted software development.

AgentMCP checks code while an AI coding agent is writing it. It shows which security problems are new, sends them back to the agent, and checks whether each repair is real.

> **Status:** first working version. It checks Python code with Bandit, separates new warnings from old ones, and answers a coding agent over MCP. Not built yet: watching for saved files, sending warnings automatically (for now the agent has to ask), checking repairs, and the other scanners.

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

Then ask Claude Code to "check the project with agentmcp".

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
