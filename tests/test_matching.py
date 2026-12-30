"""Each test gives two versions of a project and says what should be new.

A line containing "eval(" is a warning with rule EVAL. This keeps these tests
about matching only: Bandit does not run here.
"""

import re

from agentmcp.matching import map_unchanged_lines, match_findings
from agentmcp.models import Finding


def warnings_in(files):
    found = []
    for path, text in files.items():
        scope = ""
        for number, line in enumerate(text.split("\n"), start=1):
            if name := re.match(r"def (\w+)", line):
                scope = name[1]
            if "eval(" in line:
                found.append(
                    Finding(
                        "fake", "EVAL", "HIGH", "HIGH", "m", path,
                        number, number, number, line, " ".join(line.split()), scope, False,
                    )
                )  # fmt: skip
    return found


def compare(old, new, unchecked=()):
    current = [f for f in warnings_in(new) if f.path not in unchecked]
    return match_findings(
        warnings_in(old),
        current,
        {path: text.split("\n") for path, text in old.items()},
        {path: text.split("\n") for path, text in new.items()},
        {("fake", path) for path in unchecked},
    )


def counts(result):
    return {
        name: len(items) for name, items in vars(result).items() if items
    }  # only the lists that are not empty


OLD = "def f(x):\n    eval(x)\n"


def test_nothing_changed():
    assert counts(compare({"a.py": OLD}, {"a.py": OLD})) == {"existing": 1}


def test_lines_added_above():
    result = compare({"a.py": OLD}, {"a.py": "import os\n\n\n" + OLD})
    assert counts(result) == {"existing": 1}


def test_new_warning_beside_an_old_one():
    result = compare({"a.py": OLD}, {"a.py": OLD + "    eval(y)\n"})
    assert counts(result) == {"existing": 1, "new": 1}
    assert result.new[0].line == 3


def test_function_moved_within_the_file():
    other = "def g():\n    a = 1\n    b = 2\n    return a + b\n"
    result = compare({"a.py": OLD + other}, {"a.py": other + OLD})
    assert counts(result) == {"existing": 1}


def test_only_indentation_changed():
    result = compare({"a.py": OLD}, {"a.py": "def f(x):\n    if x:\n        eval(x)\n"})
    assert counts(result) == {"existing": 1}


def test_renamed_file():
    result = compare({"a.py": OLD}, {"b.py": OLD})
    assert counts(result) == {"moved": 1}
    assert result.moved[0].before.path == "a.py"
    assert result.moved[0].after.path == "b.py"


def test_copy_in_another_file_is_new():
    result = compare({"a.py": OLD}, {"a.py": OLD, "b.py": OLD})
    assert counts(result) == {"existing": 1, "new": 1}
    assert result.new[0].path == "b.py"


def test_copy_above_the_original_is_the_new_one():
    old = "def f(x):\n    a = 1\n    eval(x)\n"
    new = "def before(x):\n    eval(x)\n\n" + old
    result = compare({"a.py": old}, {"a.py": new})
    assert counts(result) == {"existing": 1, "new": 1}
    assert result.new[0].line == 2


def test_edited_line_is_changed():
    result = compare({"a.py": OLD}, {"a.py": "def f(x):\n    eval(x + y)\n"})
    assert counts(result) == {"changed": 1}


def test_adding_nosec_is_changed_not_gone():
    result = compare({"a.py": OLD}, {"a.py": "def f(x):\n    eval(x)  # nosec\n"})
    assert counts(result) == {"changed": 1}


def test_same_rule_in_a_different_function_is_new():
    result = compare({"a.py": OLD}, {"a.py": "def g(y):\n    eval(y)\n"})
    assert counts(result) == {"new": 1, "resolved": 1}


def test_deleted_line_and_deleted_file_are_resolved():
    assert counts(compare({"a.py": OLD}, {"a.py": "def f(x):\n    pass\n"})) == {
        "resolved": 1
    }
    assert counts(compare({"a.py": OLD}, {})) == {"resolved": 1}


def test_identical_warnings_are_counted_one_by_one():
    twice = "def f(x):\n    eval(x)\n    eval(x)\n"
    three = twice + "    eval(x)\n"
    assert counts(compare({"a.py": twice}, {"a.py": twice})) == {"existing": 2}
    assert counts(compare({"a.py": twice}, {"a.py": three})) == {"existing": 2, "new": 1}
    assert counts(compare({"a.py": twice}, {"a.py": OLD})) == {
        "existing": 1,
        "resolved": 1,
    }


def test_the_deleted_one_of_two_identical_warnings_is_the_one_resolved():
    second = "def g(x):\n    eval(x)\n"
    result = compare({"a.py": OLD + second}, {"a.py": second})
    assert counts(result) == {"existing": 1, "resolved": 1}
    assert result.resolved[0].scope == "f"


def test_unchecked_file_is_never_resolved_and_never_the_source_of_a_move():
    result = compare({"a.py": OLD}, {"a.py": "def (", "b.py": OLD}, unchecked=["a.py"])
    assert counts(result) == {"new": 1, "not_checked": 1}


def test_different_rules_never_match():
    [before] = warnings_in({"a.py": OLD})
    after = Finding(**{**vars(before), "rule_id": "OTHER"})
    result = match_findings([before], [after], {}, {}, set())
    assert counts(result) == {"new": 1, "resolved": 1}


def test_line_map():
    assert map_unchanged_lines(list("abc"), list("naXc")) == {1: 2, 3: 4}
