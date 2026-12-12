"""DockerScope command-line interface.

Usage:
  dockerscope lint <Dockerfile> [--format text|json|html] [--fail-on critical|high|medium|low]
  dockerscope compose <docker-compose.yml> [--format text|json|html] [--fail-on ...]
  dockerscope scan <dir>            # lint Dockerfile + compose files in a project dir
  dockerscope ignore [--ecosystem python,node] [-o .dockerignore]
"""
from __future__ import annotations

import argparse
import pathlib
import sys

from .compose import lint_compose_text
from .ignoregen import ECOSYSTEMS, generate
from .models import Finding
from .parser import parse_dockerfile
from .report import to_html, to_json, to_text
from .rules import lint

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")


def _render(findings: list[Finding], target: str, fmt: str) -> str:
    if fmt == "json":
        return to_json(findings, target)
    if fmt == "html":
        return to_html(findings, target)
    return to_text(findings, target)


def _exit_code(findings: list[Finding], fail_on: str | None) -> int:
    if not fail_on:
        return 0
    threshold = SEVERITY_RANK[fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0


def _lint_dockerfile(path: pathlib.Path) -> list[Finding]:
    doc = parse_dockerfile(path.read_text(encoding="utf-8", errors="replace"))
    findings = lint(doc)
    for w in doc.parse_warnings:
        findings.append(Finding("DS000", "medium", f"Parse warning: {w}", source=path.name))
    return findings


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=("text", "json", "html"), default="text")
    p.add_argument("--fail-on", choices=tuple(SEVERITY_RANK), default=None,
                   help="exit 1 when a finding at or above this severity exists")
    p.add_argument("-o", "--output", default=None, help="write the report to this file")


def _emit(findings, target, args) -> int:
    rendered = _render(findings, target, args.format)
    if args.output:
        pathlib.Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(rendered, end="")
    return _exit_code(findings, args.fail_on)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dockerscope", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_lint = sub.add_parser("lint", help="lint a Dockerfile")
    p_lint.add_argument("path")
    _add_common(p_lint)

    p_comp = sub.add_parser("compose", help="analyze a docker-compose file")
    p_comp.add_argument("path")
    _add_common(p_comp)

    p_scan = sub.add_parser("scan", help="lint a project directory (Dockerfile + compose)")
    p_scan.add_argument("path")
    _add_common(p_scan)

    p_ign = sub.add_parser("ignore", help="generate a .dockerignore")
    p_ign.add_argument("--ecosystem", default="generic",
                       help=f"comma-separated: {','.join(ECOSYSTEMS)}")
    p_ign.add_argument("-o", "--output", default=".dockerignore")

    args = parser.parse_args(argv)

    if args.command == "lint":
        path = pathlib.Path(args.path)
        if not path.is_file():
            print(f"error: {path} not found", file=sys.stderr)
            return 2
        return _emit(_lint_dockerfile(path), str(path), args)

    if args.command == "compose":
        path = pathlib.Path(args.path)
        if not path.is_file():
            print(f"error: {path} not found", file=sys.stderr)
            return 2
        findings = lint_compose_text(path.read_text(encoding="utf-8", errors="replace"))
        return _emit(findings, str(path), args)

    if args.command == "scan":
        root = pathlib.Path(args.path)
        if not root.is_dir():
            print(f"error: {root} is not a directory", file=sys.stderr)
            return 2
        findings: list[Finding] = []
        dockerfile = root / "Dockerfile"
        if dockerfile.is_file():
            findings.extend(_lint_dockerfile(dockerfile))
        else:
            findings.append(Finding("DS000", "info", "No Dockerfile found in project root.",
                                    source="project"))
        found_compose = False
        for name in COMPOSE_NAMES:
            candidate = root / name
            if candidate.is_file():
                found_compose = True
                findings.extend(lint_compose_text(candidate.read_text(encoding="utf-8", errors="replace")))
        if not (root / ".dockerignore").is_file():
            findings.append(Finding("DS021", "medium",
                                    "Project has no .dockerignore — build context may include secrets and junk.",
                                    source="project",
                                    hint="Run: dockerscope ignore --ecosystem python"))
        return _emit(findings, str(root), args)

    if args.command == "ignore":
        ecosystems = [e.strip() for e in args.ecosystem.split(",") if e.strip()]
        try:
            content = generate(ecosystems)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        pathlib.Path(args.output).write_text(content, encoding="utf-8")
        print(f".dockerignore written to {args.output} ({len(content.splitlines())} lines)")
        return 0

    return 2  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
