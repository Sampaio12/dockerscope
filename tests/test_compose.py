import pathlib

from dockerscope.compose import analyze_compose, lint_compose_text, parse_yaml_subset

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def test_yaml_subset_nested():
    data = parse_yaml_subset(
        "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n      - \"8443:443\"\n    privileged: true\n")
    web = data["services"]["web"]
    assert web["image"] == "nginx:1.27"
    assert web["ports"] == ["8080:80", "8443:443"]
    assert web["privileged"] is True


def test_yaml_env_list_and_map():
    data = parse_yaml_subset(
        "services:\n  a:\n    image: x:1\n    environment:\n      FOO: bar\n      EMPTY:\n")
    assert data["services"]["a"]["environment"] == {"FOO": "bar", "EMPTY": None}


def test_example_compose_findings():
    findings = lint_compose_text((EXAMPLES / "docker-compose.yml").read_text())
    found = {f.rule_id for f in findings}
    for expected in ("CS001", "CS002", "CS003", "CS005", "CS006", "CS007", "CS009"):
        assert expected in found, f"missing {expected}: {sorted(found)}"
    assert any(f.severity == "critical" for f in findings)


def test_clean_compose_has_no_criticals():
    text = (
        "services:\n  api:\n    image: myorg/api:2.0.1\n    restart: unless-stopped\n"
        "    ports:\n      - \"127.0.0.1:8000:8000\"\n"
        "    healthcheck:\n      test: [\"CMD\", \"curl\", \"-f\", \"http://localhost:8000/h\"]\n")
    findings = analyze_compose(parse_yaml_subset(text))
    assert [f for f in findings if f.severity in ("critical", "high")] == []


def test_missing_services():
    findings = analyze_compose({"version": "3"})
    assert findings and findings[0].rule_id == "CS000"
