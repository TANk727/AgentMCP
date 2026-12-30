"""The "agentmcp setup" command: download what is missing, then try it."""

import tempfile
from collections.abc import Callable
from pathlib import Path

from agentmcp.scanners.osv import OsvScanner
from agentmcp.scanners.trivy import TrivyScanner
from agentmcp.snapshot import ProjectFiles, data_folder
from agentmcp.tools import LISTS, OSV, TRIVY, SetupFailed, Toolbox

__all__ = ["SetupFailed", "set_up"]

# Each scanner must find something in its file.
EXAMPLES = {
    "requirements.txt": "jinja2==2.10\n",
    "Dockerfile": "FROM python:latest\nUSER root\n",
}


def set_up(
    npm: bool,
    update: bool,
    say: Callable[[str], None],
    tools: Toolbox | None = None,
) -> None:
    tools = tools or Toolbox(data_folder())
    for tool in (OSV, TRIVY):
        say(f"{tool.name} {tool.version} ...")
        done = tools.install(tool)
        say("  downloaded and verified" if done else "  already installed")
    for ecosystem, language in LISTS.items():
        installed = tools.package_list(ecosystem).exists()
        if ecosystem == "npm" and not npm and not installed:
            continue
        say(f"List of unsafe {language} packages ...")
        done = tools.install_list(ecosystem, update)
        say("  downloaded" if done else "  already installed (--update gets a new one)")
    say("Trying them ...")
    _try(tools)
    say("  both work")
    if update:
        say("Now make new starting copies: agentmcp baseline --replace")


def _try(tools: Toolbox) -> None:
    with tempfile.TemporaryDirectory(prefix="agentmcp-") as folder:
        project = ProjectFiles(Path(folder), dict(EXAMPLES))
        for scanner in (OsvScanner(tools), TrivyScanner(tools)):
            result = scanner.scan(project)
            if result.status != "ok" or not result.findings:
                reasons = "; ".join(error.reason for error in result.errors)
                raise SetupFailed(f"{scanner.name} does not work here. {reasons}")
