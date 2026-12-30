"""The records that every part of AgentMCP passes around."""

from dataclasses import dataclass, field
from typing import Literal

# ok      = every file was checked
# partial = some files could not be checked
# failed  = nothing useful was checked
Status = Literal["ok", "partial", "failed"]


@dataclass(frozen=True)
class Finding:
    """One warning from one scanner."""

    scanner: str
    rule_id: str
    severity: str
    confidence: str
    message: str
    path: str  # relative to the project, always with "/"
    line: int  # the line the scanner points at
    start_line: int  # first and last line of the whole statement
    end_line: int
    code: str  # the whole statement, with passwords and keys hidden
    code_id: str  # a fingerprint of the real code; equal code has an equal id
    scope: str  # enclosing class/function, such as "User.save"; "" at top level
    suppressed: bool  # someone wrote "# nosec" or "betterleaks:allow" on it


@dataclass(frozen=True)
class CheckError:
    """Something that could not be checked. path is "" for a general error."""

    path: str
    reason: str


@dataclass(frozen=True)
class ScanResult:
    """What one scanner found.

    "secrets" gives the real password or key behind a finding. It exists only in
    memory, so that privacy.py can remove it. It must never be saved or shown.
    """

    status: Status
    findings: list[Finding] = field(default_factory=list)
    errors: list[CheckError] = field(default_factory=list)
    unchecked_paths: set[str] = field(default_factory=set)
    secrets: dict[Finding, str] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class Pair:
    """An old warning and the current warning it became."""

    before: Finding
    after: Finding


@dataclass(frozen=True)
class CheckReport:
    """The answer to: what changed since the starting copy?"""

    status: Status
    summary: str
    baseline_created_at: str
    files_checked: int
    new: list[Finding]
    changed: list[Pair]
    moved: list[Pair]
    resolved: list[Finding]
    not_checked: list[Finding]  # old warnings in files we could not check
    existing_count: int
    errors: list[CheckError]
    skipped: list[str]  # folders and files left out on purpose
    notes: list[str]  # other things to know when reading the result
