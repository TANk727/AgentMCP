# AgentMCP

A security framework for AI-assisted software development.

AgentMCP checks code while an AI coding agent is writing it. It shows which security problems are new, sends them back to the agent, and checks whether each repair is real.

> **Status:** planning. There is no working code yet.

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
| Passwords and keys | Betterleaks or Gitleaks (to be chosen) |
| Packages | OSV-Scanner |
| Dockerfiles | Trivy |
| Local records | SQLite |

## Documents

- [Project plan](docs/PLAN.md)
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
