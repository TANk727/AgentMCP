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
    connect = commands.add_parser(
        "connect", help="make Claude Code show new warnings automatically"
    )
    setup = commands.add_parser(
        "setup", help="download the scanners for packages and Dockerfiles"
    )
    setup.add_argument(
        "--npm", action="store_true", help="also check JavaScript packages (226 MB)"
    )
    setup.add_argument(
        "--update", action="store_true", help="get today's list of unsafe packages"
    )
    hook = commands.add_parser("hook", help="used by Claude Code, not by people")
    for command in (baseline, check, serve, connect, hook):
        command.add_argument("project", type=Path, nargs="?", default=Path("."))

    options = parser.parse_args(arguments)
    # Source code can hold characters that a Windows console cannot show.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        if options.command == "setup":
            return _setup(options.npm, options.update)
        if options.command == "baseline":
            return _baseline(options.project, options.replace)
        if options.command == "check":
            return _check(options.project, options.json)
        if options.command == "connect":
            return _connect(options.project)
        if options.command == "hook":
            return _hook(options.project)
        return _serve(options.project)
    except AgentMCPError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


def _baseline(project: Path, replace: bool) -> int:
    baseline, check = Service(project).create_baseline(replace)
    print(
        f"Starting copy saved: {len(check.project.texts)} file(s), "
        f"{len(baseline.findings)} existing warning(s)."
    )
    for error in check.errors:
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


def _setup(npm: bool, update: bool) -> int:
    from agentmcp.setup import SetupFailed, set_up

    try:
        set_up(npm, update, say=print)
    except SetupFailed as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


def _connect(project: Path) -> int:
    from agentmcp.connect import connect

    file, changed = connect(project)
    print(f"{'Connected' if changed else 'Already connected'}: {file}")
    print("Restart Claude Code in that project if it is open.")
    if not Service(project).store.load(project):
        print(f'Next, save a starting copy: agentmcp baseline "{project}"')
    return 0


def _hook(project: Path) -> int:
    """Never return 2: Claude Code would take that as an order to the agent."""
    from agentmcp.hook import run

    try:
        # Read bytes, because Windows may expect text that is not UTF-8.
        if output := run(Service(project), sys.stdin.buffer.read()):
            print(output)
    except Exception as error:  # noqa: BLE001 - our bugs must not stop the agent
        print(f"AgentMCP did not check this: {error!r}", file=sys.stderr)
        return 1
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
    if report.skipped:
        print(f"Skipped: {', '.join(report.skipped)}")
    for note in report.notes:
        print(f"Note: {note}")
    print(f"Existing warnings still present: {report.existing_count}")


def _line(finding: Finding) -> str:
    hidden = " [has an ignore comment]" if finding.suppressed else ""
    return (
        f"{finding.path}:{finding.line} {finding.rule_id} "
        f"{finding.severity}: {finding.message}{hidden}"
    )


if __name__ == "__main__":
    sys.exit(main())
