import os

import pytest
from conftest import SHELL_CALL

from agentmcp.scanners.bandit import BanditScanner
from agentmcp.scanners.betterleaks import BetterleaksScanner
from agentmcp.service import AgentMCPError, NoBaseline, Service
from agentmcp.snapshot import BaselineStore


@pytest.fixture
def service(root, tmp_path):
    return Service(root, BaselineStore(tmp_path / "data"))


def rules(findings):
    return [finding.rule_id for finding in findings]


def test_check_without_a_starting_copy(service):
    with pytest.raises(NoBaseline, match="agentmcp baseline"):
        service.check_project()
    with pytest.raises(NoBaseline):
        service.existing_warnings()


def test_nothing_new(service, write):
    write("a.py", SHELL_CALL)
    service.create_baseline()
    report = service.check_project()
    assert report.summary == "No new warnings in 1 file(s)."
    assert (report.status, report.new, report.existing_count) == ("ok", [], 2)
    assert rules(service.existing_warnings()) == ["B404", "B602"]


def test_new_warning(service, write):
    write("a.py", SHELL_CALL)
    service.create_baseline()
    write("a.py", "import os\n" + SHELL_CALL + "    eval(command)\n")
    report = service.check_project()
    assert rules(report.new) == ["B307"]
    assert report.existing_count == 2
    assert report.summary == "Warnings: 1 new."


def test_broken_file_keeps_its_old_warnings_as_not_checked(service, write):
    write("a.py", SHELL_CALL)
    write("b.py", "x = 1\n")
    service.create_baseline()
    write("a.py", SHELL_CALL + "def (\n")
    report = service.check_project()
    assert report.status == "partial"
    assert report.summary.startswith("INCOMPLETE CHECK")
    assert report.resolved == []
    assert rules(report.not_checked) == ["B404", "B602"]
    assert report.files_checked == 1


def test_failed_check_is_never_called_clean(service, write):
    write("a.py", SHELL_CALL)
    service.create_baseline()
    service.scanners = [
        BanditScanner(timeout_seconds=0.001),
        BetterleaksScanner(timeout_seconds=0.001),
    ]
    report = service.check_project()
    assert report.status == "failed"
    assert report.summary.startswith("CHECK FAILED")
    assert report.resolved == []
    assert report.files_checked == 0


def test_starting_copy_is_not_replaced_by_accident(service, write):
    write("a.py", "x = 1\n")
    service.create_baseline()
    write("a.py", SHELL_CALL)
    with pytest.raises(AgentMCPError, match="--replace"):
        service.create_baseline()
    assert rules(service.check_project().new) == ["B404", "B602"]
    service.create_baseline(replace=True)
    assert service.check_project().new == []


def test_no_starting_copy_from_a_failed_check(service, write):
    write("a.py", "x = 1\n")
    service.scanners = [BanditScanner(timeout_seconds=0.001)]
    with pytest.raises(AgentMCPError, match="longer than"):
        service.create_baseline()
    with pytest.raises(NoBaseline):
        service.check_project()


def test_one_failed_scanner_does_not_spoil_the_other(service, write):
    write("a.py", SHELL_CALL)
    service.create_baseline()
    service.scanners[1] = BetterleaksScanner(timeout_seconds=0.001)
    write("a.py", SHELL_CALL + "    eval(command)\n")
    report = service.check_project()
    assert report.status == "partial"
    assert rules(report.new) == ["B307"]
    assert report.existing_count == 2


def test_code_put_in_a_skipped_folder_is_mentioned(service, write):
    write("a.py", "x = 1\n")
    service.create_baseline()
    write("venv/hidden.py", SHELL_CALL)
    assert service.check_project().skipped == ["venv"]


@pytest.mark.skipif(os.name == "nt", reason="links need special rights on Windows")
def test_a_file_that_cannot_be_read_makes_the_check_incomplete(service, root, write):
    write("a.py", "x = 1\n")
    service.create_baseline()
    (root / "link.py").symlink_to(root.parent / "outside.py")
    report = service.check_project()
    assert report.status == "partial"
    assert [error.path for error in report.errors] == ["link.py"]
