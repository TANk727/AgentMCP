"""The command line, used by the developer."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from agentmcp.models import CheckReport, Finding
from agentmcp.service import AgentMCPError, Service


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentmcp",
        description="Shows which security warnings are new since the starting copy.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    baseline = commands.add_parser("baseline", help="save a starting copy")
    baseline.add_argument(
        "--replace", action="store_true", help="replace the starting copy already saved"
    )
    check = commands.add_parser(
        "check", help="compare with the starting copy (exit code 0, 1 or 2)"
    )
    check.add_argument("--json", action="store_true", help="print the full report")
    serve = commands.add_parser("serve", help="start the MCP server for an agent")
    for command in (baseline, check, serve):
        command.add_argument("project", type=Path, nargs="?", default=Path("."))

    options = parser.parse_args(arguments)
    # Source code can hold characters that a Windows console cannot show.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        if options.command == "baseline":
            return _baseline(options.project, options.replace)
        if options.command == "check":
            return _check(options.project, options.json)
        return _serve(options.project)
    except AgentMCPError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


def _baseline(project: Path, replace: bool) -> int:
    baseline, scan = Service(project).create_baseline(replace)
    print(
        f"Starting copy saved: {len(baseline.texts)} Python file(s), "
        f"{len(baseline.findings)} existing warning(s)."
    )
    for error in scan.errors:
        print(f"  not checked: {error.path or 'general'}: {error.reason}")
    return 0


def _check(project: Path, as_json: bool) -> int:
    """0 = nothing new, 1 = something to look at, 2 = the check is not complete."""
    report = Service(project).check_project()
    if as_json:
        print(json.dumps(asdict(report), indent=2))
    else:
        _print_report(report)
    if report.status != "ok":
        return 2
    return 1 if report.new or report.changed or report.moved else 0


def _serve(project: Path) -> int:
    if not project.is_dir():
        raise AgentMCPError(f"Not a folder: {project}")
    # Imported here because it is slow, and the other commands do not need it.
    from agentmcp.server import build_server

    build_server(project).run()
    return 0


def _print_report(report: CheckReport) -> None:
    print(report.summary)
    print(f"Compared with the starting copy from {report.baseline_created_at}.")
    for finding in report.new:
        print(f"  NEW      {_line(finding)}")
    for pair in report.changed:
        print(f"  CHANGED  {_line(pair.after)}")
    for pair in report.moved:
        print(f"  MOVED    {_line(pair.after)} (was in {pair.before.path})")
    for finding in report.resolved:
        print(f"  GONE     {_line(finding)}")
    for error in report.errors:
        print(f"  NOT CHECKED  {error.path or 'general'}: {error.reason}")
    if report.skipped_folders:
        print(f"Folders skipped: {', '.join(report.skipped_folders)}")
    print(f"Existing warnings still present: {report.existing_count}")


def _line(finding: Finding) -> str:
    hidden = " [has # nosec]" if finding.suppressed else ""
    return (
        f"{finding.path}:{finding.line} {finding.rule_id} "
        f"{finding.severity}: {finding.message}{hidden}"
    )


if __name__ == "__main__":
    sys.exit(main())
