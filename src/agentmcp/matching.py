"""Decide which warnings are new and which were there at the start.

Everything here works on values already in memory: no files, no scanners.
Each old warning is paired with at most one current warning. That is why a
second copy of an old problem counts as new.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from agentmcp.models import Finding, Pair


@dataclass
class MatchResult:
    existing: list[Pair] = field(default_factory=list)
    moved: list[Pair] = field(default_factory=list)  # now in another file
    changed: list[Pair] = field(default_factory=list)  # same place, edited code
    new: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    not_checked: list[Finding] = field(default_factory=list)


def match_findings(
    old: list[Finding],
    current: list[Finding],
    old_texts: dict[str, str],
    current_texts: dict[str, str],
    unchecked_paths: set[str],
) -> MatchResult:
    """Compare two sets of warnings.

    unchecked_paths are files we could not check this time. Their old warnings
    are "not checked": their absence tells us nothing.
    """
    result = MatchResult(
        not_checked=[finding for finding in old if finding.path in unchecked_paths]
    )
    old_left = [finding for finding in old if finding.path not in unchecked_paths]
    new_left = list(current)
    line_maps: dict[str, dict[int, int]] = {}

    def expected_line(before: Finding) -> int | None:
        """Where the old warning's line is now, or None if it was edited."""
        path = before.path
        if path not in line_maps:
            line_maps[path] = map_unchanged_lines(
                old_texts.get(path, ""), current_texts.get(path, "")
            )
        return line_maps[path].get(before.line)

    def same_rule(a: Finding, b: Finding) -> bool:
        return (a.scanner, a.rule_id) == (b.scanner, b.rule_id)

    def same_code(a: Finding, b: Finding) -> bool:
        return same_rule(a, b) and _squash(a.code) == _squash(b.code)

    def in_place(a: Finding, b: Finding) -> bool:
        return a.path == b.path and same_code(a, b) and expected_line(a) == b.line

    def same_file(a: Finding, b: Finding) -> bool:
        return a.path == b.path and same_code(a, b)

    def edited(a: Finding, b: Finding) -> bool:
        return a.path == b.path and same_rule(a, b) and a.scope == b.scope

    # Strictest rule first, so a sure match is never taken by a weaker one.
    steps: list[tuple[Callable[[Finding, Finding], bool], list[Pair]]] = [
        (in_place, result.existing),
        (same_file, result.existing),
        (same_code, result.moved),
        (edited, result.changed),
    ]
    for matches, pairs in steps:
        still_old = []
        for before in old_left:
            candidates = [after for after in new_left if matches(before, after)]
            if not candidates:
                still_old.append(before)
                continue
            near = expected_line(before) or before.line
            after = min(candidates, key=lambda finding: abs(finding.line - near))
            new_left.remove(after)
            pairs.append(Pair(before, after))
        old_left = still_old

    result.new = new_left
    result.resolved = old_left
    return result


def map_unchanged_lines(old: str, new: str) -> dict[int, int]:
    """Map old line numbers to new ones, for lines that were not edited."""
    matcher = SequenceMatcher(None, old.split("\n"), new.split("\n"), autojunk=False)
    return {
        block.a + offset + 1: block.b + offset + 1
        for block in matcher.get_matching_blocks()
        for offset in range(block.size)
    }


def _squash(code: str) -> str:
    """Ignore differences in spacing and indentation."""
    return " ".join(code.split())
