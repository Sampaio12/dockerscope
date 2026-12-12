import json
import pathlib

from dockerscope.cli import main
from dockerscope.ignoregen import generate
from dockerscope.models import Finding
from dockerscope.report import to_html, to_json, to_text
from dockerscope.scoring import grade, score

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def test_score_and_grade():
    assert score([]) == 100 and grade(100) == "A"
    f = [Finding("X", "critical", "boom")]
    assert score(f) == 85 and grade(85) == "B"
    assert grade(10) == "F"


def test_reports_render():
    findings = [Finding("DS001", "high", "unpinned", line=1, hint="pin it")]
    assert "DS001" in to_text(findings, "Dockerfile")
    data = json.loads(to_json(findings, "Dockerfile"))
    assert data["score"] == 90 and data["findings"][0]["rule_id"] == "DS001"
    page = to_html(findings, "Dockerfile")
    assert "<html" in page and "90/100" in page


def test_cli_lint_bad_fails_on_high(tmp_path):
    target = tmp_path / "Dockerfile"
    target.write_text((EXAMPLES / "Dockerfile.bad").read_text())
    assert main(["lint", str(target), "--fail-on", "high"]) == 1


def test_cli_lint_good_passes(tmp_path, capsys):
    target = tmp_path / "Dockerfile"
    target.write_text((EXAMPLES / "Dockerfile.good").read_text())
    assert main(["lint", str(target), "--fail-on", "medium"]) == 0
    assert "Score:" in capsys.readouterr().out


def test_cli_compose_json(tmp_path, capsys):
    target = tmp_path / "docker-compose.yml"
    target.write_text((EXAMPLES / "docker-compose.yml").read_text())
    assert main(["compose", str(target), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["counts"]["critical"] >= 2


def test_cli_scan_and_ignore(tmp_path):
    (tmp_path / "Dockerfile").write_text((EXAMPLES / "Dockerfile.good").read_text())
    assert main(["scan", str(tmp_path)]) == 0  # no .dockerignore -> DS021 finding, exit 0 w/o fail-on
    out = tmp_path / ".dockerignore"
    assert main(["ignore", "--ecosystem", "python", "-o", str(out)]) == 0
    content = out.read_text()
    assert "__pycache__/" in content and ".env" in content


def test_ignore_unknown_ecosystem():
    try:
        generate(["rustacean"])
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")


def test_cli_missing_file():
    assert main(["lint", "/nonexistent/Dockerfile"]) == 2
