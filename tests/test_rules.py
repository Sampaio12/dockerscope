import pathlib

from dockerscope.parser import parse_dockerfile
from dockerscope.rules import lint

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def ids(findings):
    return {f.rule_id for f in findings}


def test_bad_example_flags_the_big_ones():
    doc = parse_dockerfile((EXAMPLES / "Dockerfile.bad").read_text())
    found = ids(lint(doc))
    for expected in ("DS001", "DS003", "DS004", "DS006", "DS008", "DS009",
                     "DS010", "DS011", "DS012", "DS013", "DS014", "DS015", "DS016", "DS019"):
        assert expected in found, f"missing {expected}: {sorted(found)}"


def test_good_example_is_clean_of_serious_findings():
    doc = parse_dockerfile((EXAMPLES / "Dockerfile.good").read_text())
    findings = lint(doc)
    serious = [f for f in findings if f.severity in ("critical", "high", "medium")]
    assert serious == [], [(f.rule_id, f.message) for f in serious]


def test_unknown_copy_from_stage():
    doc = parse_dockerfile("FROM python:3.12\nCOPY --from=nope /x /x\nUSER app\n")
    assert "DS017" in ids(lint(doc))


def test_root_user_explicit():
    doc = parse_dockerfile("FROM python:3.12\nUSER root\n")
    root = [f for f in lint(doc) if f.rule_id == "DS008"]
    assert root and root[0].severity == "high"


def test_shell_form_cmd():
    doc = parse_dockerfile("FROM python:3.12\nUSER app\nCMD python app.py\n")
    assert "DS018" in ids(lint(doc))


def test_unused_stage_info():
    doc = parse_dockerfile(
        "FROM python:3.12 AS unused\nRUN echo x\nFROM python:3.12\nUSER app\nCMD [\"python\"]\n")
    assert "DS020" in ids(lint(doc))
