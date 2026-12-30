"""The MCP server: how the coding agent talks to AgentMCP.

There is deliberately no tool for making a starting copy. An agent that could
make one could turn its own new warnings into old ones.
"""

from pathlib import Path

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from agentmcp.models import CheckReport, Finding
from agentmcp.service import AgentMCPError, Service

INSTRUCTIONS = """\
AgentMCP reports security warnings that appeared since the developer saved a \
starting copy of this project. Call check_project after changing files. \
Fix the cause of each new or changed warning and keep the feature working; \
comments such as "# nosec" do not remove warnings. Passwords and keys are shown \
as <hidden>. To repair one, read it from an environment variable instead, and \
tell the developer to replace the old key. Only the developer may create or \
replace the starting copy."""


def build_server(root: Path, service: Service | None = None) -> MCPServer:
    """The project is fixed here, so the agent cannot choose another folder."""
    service = service or Service(root)
    server = MCPServer("agentmcp", instructions=INSTRUCTIONS)

    @server.tool()
    def check_project() -> CheckReport:
        """Check the project and compare it with the starting copy.

        Look at `status` first. Unless it is "ok", some files were not checked,
        and an empty list does not mean the code is clean. "resolved" means a
        warning is no longer reported, not that the repair was proved correct.
        """
        try:
            return service.check_project()
        except AgentMCPError as error:
            raise ToolError(str(error)) from error

    @server.tool()
    def list_existing_warnings() -> list[Finding]:
        """List the warnings the project already had in the starting copy.

        The agent did not cause these. Do not fix them unless asked to.
        """
        try:
            return service.existing_warnings()
        except AgentMCPError as error:
            raise ToolError(str(error)) from error

    return server
