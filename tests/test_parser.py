from dockerscope.parser import parse_dockerfile, parse_env_pairs, split_copy_args


def test_continuation_and_comments():
    doc = parse_dockerfile("# comment\nFROM python:3.12\nRUN apt-get update \\\n    && apt-get install -y curl\n")
    assert [i.keyword for i in doc.instructions] == ["FROM", "RUN"]
    assert "apt-get install" in doc.instructions[1].args
    assert doc.instructions[1].line == 3


def test_multistage_names():
    doc = parse_dockerfile("FROM golang:1.22 AS builder\nRUN go build ./...\nFROM alpine:3.20\nCOPY --from=builder /app /app\n")
    assert len(doc.stages) == 2
    assert doc.stages[0].name == "builder"
    assert doc.stages[1].tag == "3.20"
    assert doc.stages[0].is_pinned


def test_tag_and_digest():
    doc = parse_dockerfile("FROM python:3.12@sha256:abc123\n")
    st = doc.stages[0]
    assert st.tag == "3.12" and st.digest == "sha256:abc123" and st.is_pinned


def test_unpinned_stage():
    doc = parse_dockerfile("FROM ubuntu\n")
    assert not doc.stages[0].is_pinned and doc.stages[0].tag is None


def test_env_pairs_modern_and_legacy():
    assert parse_env_pairs("A=1 B=two") == [("A", "1"), ("B", "two")]
    assert parse_env_pairs("HOME /root") == [("HOME", "/root")]


def test_split_copy_args():
    flags, sources, dest = split_copy_args("--from=builder --chown=app:app /out /app")
    assert "--from=builder" in flags and sources == ["/out"] and dest == "/app"


def test_case_insensitive_keywords():
    doc = parse_dockerfile("from python:3.12\nrun echo hi\n")
    assert [i.keyword for i in doc.instructions] == ["FROM", "RUN"]
