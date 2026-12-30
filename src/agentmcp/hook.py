"""Tell the agent about warnings without waiting to be asked.

Claude Code runs this after the agent edits a file (PostToolUse) and when the
agent is about to finish (Stop). It sends JSON to us and reads our JSON answer.
"""

import hashlib
import json
from collections import Counter

from agentmcp.models import CheckReport, Finding
from agentmcp.service import NoBaseline, Service

MOST_SHOWN = 10  # Claude Code cuts off long messages
MOST_CODE = 300

ADVICE = """\
Repair the cause of each one and keep the feature working. Comments such as \
"# nosec" do not remove a warning. If the developer asked you to leave the code \
as it is, do not change it: say which warnings remain."""


def answer(service: Service, event: dict) -> dict:
    """Decide what to say. An empty answer means there is nothing to say."""
    name = event["hook_event_name"]
    session = event["session_id"]
    told = service.store.told(service.root, session)
    try:
        report = service.check_project()
    except NoBaseline as error:
        # Only the developer can fix this, so the agent is not told.
        service.store.remember_told(service.root, session, told | {"no baseline"})
        return {} if "no baseline" in told else {"systemMessage": f"AgentMCP: {error}"}

    current = _with_ids(report)
    if report.status != "ok":
        current[f"status {report.status}"] = _describe_trouble(report)
    untold = [text for key, text in current.items() if key not in told]

    if report.status == "ok":
        # Forget repaired warnings, so that they are told again if they return.
        remember = set(current)
    else:
        # A warning may be missing only because its file was not checked.
        remember = told | set(current)

    # Tell the developer what is still open, but only when it has changed.
    state = "said " + hashlib.sha256("\n".join(sorted(current)).encode()).hexdigest()
    show = name == "Stop" and bool(current) and state not in told
    if name == "Stop":
        remember = {key for key in remember if not key.startswith("said ")} | {state}
    else:
        remember |= {key for key in told if key.startswith("said ")}
    service.store.remember_told(service.root, session, remember)

    message = _message(untold, report.notes) if untold else ""
    if name == "PostToolUse":
        if not message:
            return {}
        return {
            "hookSpecificOutput": {
                "hookEventName": name,
                "additionalContext": message,
            }
        }
    if name != "Stop":
        return {}

    result = {}
    if show:
        result["systemMessage"] = f"AgentMCP: {report.summary}"
    # If the agent is already continuing because of us, let it finish.
    if message and not event.get("stop_hook_active"):
        result |= {"decision": "block", "reason": message}
    return result


def run(service: Service, data: bytes) -> str:
    result = answer(service, json.loads(data.decode("utf-8")))
    return json.dumps(result) if result else ""


def _with_ids(report: CheckReport) -> dict[str, str]:
    """Describe each warning the agent should know of, under a lasting name.

    The name leaves out the line number, because that changes when the agent
    edits something above. Identical warnings are numbered.
    """
    items = (
        [("new", finding) for finding in report.new]
        + [("changed", pair.after) for pair in report.changed]
        + [("moved from another file", pair.after) for pair in report.moved]
    )
    seen: Counter[str] = Counter()
    described = {}
    for label, finding in items:
        key = f"{finding.scanner} {finding.rule_id} {finding.code_id} {finding.path}"
        seen[key] += 1
        described[f"{key} {seen[key]}"] = _describe(label, finding)
    return described


def _describe(label: str, finding: Finding) -> str:
    code = finding.code.strip()
    if len(code) > MOST_CODE:
        code = code[:MOST_CODE] + " ..."
    return (
        f"- {finding.path}:{finding.line} [{label}] {finding.rule_id} "
        f"({finding.severity}): {finding.message}\n  Code: {code}"
    )


def _describe_trouble(report: CheckReport) -> str:
    reasons = [
        f"{error.path}: {error.reason}" if error.path else error.reason
        for error in report.errors[:3]
    ]
    return (
        f"- The check is {'incomplete' if report.status == 'partial' else 'failed'}, "
        f"so there may be other problems. {'; '.join(reasons)}"
    )


def _message(untold: list[str], notes: list[str]) -> str:
    lines = ["AgentMCP compared the project with its starting copy and found:"]
    lines += untold[:MOST_SHOWN]
    if len(untold) > MOST_SHOWN:
        lines.append(
            f"- and {len(untold) - MOST_SHOWN} more. Call check_project to see all."
        )
    return "\n".join([*lines, *notes, ADVICE])
