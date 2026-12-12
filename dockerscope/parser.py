"""Dockerfile parser.

Handles comments, blank lines, backslash line continuations, parser
directives, case-insensitive keywords and multi-stage builds (FROM ... AS).
Pure stdlib; it never executes or builds anything.
"""
from __future__ import annotations

import re

from .models import DockerfileDoc, Instruction, Stage

_KEYWORD_RE = re.compile(r"^\s*([A-Za-z]+)\s+(.*)$", re.DOTALL)
_FROM_RE = re.compile(
    r"^(?:--platform=\S+\s+)?(?P<image>\S+)(?:\s+(?i:as)\s+(?P<name>\S+))?\s*$"
)


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash-continued lines; return (start_line, content) pairs."""
    out: list[tuple[int, str]] = []
    buf = ""
    start = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        stripped = line.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start = lineno
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        out.append((start, buf.strip()))
        buf = ""
    if buf.strip():
        out.append((start, buf.strip()))
    return out


def parse_dockerfile(text: str) -> DockerfileDoc:
    doc = DockerfileDoc()
    stage_index = -1
    for lineno, content in _logical_lines(text):
        m = _KEYWORD_RE.match(content)
        if not m:
            doc.parse_warnings.append(f"line {lineno}: could not parse instruction")
            continue
        keyword = m.group(1).upper()
        args = m.group(2).strip()
        if keyword == "FROM":
            stage_index += 1
            fm = _FROM_RE.match(args)
            if fm:
                doc.stages.append(
                    Stage(
                        index=stage_index,
                        base_image=fm.group("image"),
                        name=fm.group("name"),
                        line=lineno,
                    )
                )
            else:
                doc.parse_warnings.append(f"line {lineno}: malformed FROM")
                doc.stages.append(Stage(index=stage_index, base_image=args, line=lineno))
        doc.instructions.append(
            Instruction(
                keyword=keyword,
                args=args,
                line=lineno,
                stage_index=max(stage_index, 0),
            )
        )
    return doc


def parse_env_pairs(args: str) -> list[tuple[str, str]]:
    """Parse ENV/ARG arguments into (key, value) pairs.

    Supports both `ENV KEY=value KEY2=value2` and legacy `ENV KEY value`.
    """
    tokens = args.split()
    if not tokens:
        return []
    if "=" not in tokens[0]:
        # legacy form: ENV KEY the rest is the value
        return [(tokens[0], " ".join(tokens[1:]))]
    pairs: list[tuple[str, str]] = []
    for tok in tokens:
        if "=" in tok:
            key, value = tok.split("=", 1)
            pairs.append((key, value.strip("\"'")))
    return pairs


def split_copy_args(args: str) -> tuple[list[str], list[str], str]:
    """Split COPY/ADD args into (flags, sources, destination)."""
    tokens = args.split()
    flags = [t for t in tokens if t.startswith("--")]
    rest = [t for t in tokens if not t.startswith("--")]
    if len(rest) < 2:
        return flags, rest, ""
    return flags, rest[:-1], rest[-1]
