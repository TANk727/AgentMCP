"""What every scanner must provide."""

from typing import Protocol

from agentmcp.models import ScanResult
from agentmcp.snapshot import ProjectFiles


class Scanner(Protocol):
    name: str

    def scan(self, project: ProjectFiles) -> ScanResult:
        """Check the files. Report trouble in the result; never hide it."""
        ...
