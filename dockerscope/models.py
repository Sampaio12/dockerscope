"""Core data models for DockerScope."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_WEIGHT = {"critical": 15, "high": 10, "medium": 5, "low": 2, "info": 0}


@dataclass
class Instruction:
    """One logical Dockerfile instruction (continuations already joined)."""

    keyword: str          # upper-case keyword, e.g. FROM, RUN, COPY
    args: str             # raw argument text
    line: int             # 1-based line where the instruction starts
    stage_index: int = 0  # which build stage it belongs to

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Instruction {self.keyword} line={self.line}>"


@dataclass
class Stage:
    """A build stage introduced by a FROM instruction."""

    index: int
    base_image: str
    name: str | None = None          # AS <name>
    line: int = 0

    @property
    def image_name(self) -> str:
        return self.base_image.split("@")[0].split(":")[0]

    @property
    def tag(self) -> str | None:
        ref = self.base_image.split("@")[0]
        if ":" in ref.rsplit("/", 1)[-1]:
            return ref.rsplit(":", 1)[-1]
        return None

    @property
    def digest(self) -> str | None:
        if "@" in self.base_image:
            return self.base_image.split("@", 1)[1]
        return None

    @property
    def is_pinned(self) -> bool:
        return self.digest is not None or (self.tag is not None and self.tag != "latest")


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    line: int | None = None
    source: str = "Dockerfile"   # Dockerfile | compose:<service> | project
    hint: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "source": self.source,
            "hint": self.hint,
        }


@dataclass
class DockerfileDoc:
    instructions: list[Instruction] = field(default_factory=list)
    stages: list[Stage] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)

    def by_keyword(self, keyword: str) -> list[Instruction]:
        kw = keyword.upper()
        return [i for i in self.instructions if i.keyword == kw]

    def final_stage_instructions(self) -> list[Instruction]:
        if not self.stages:
            return list(self.instructions)
        last = self.stages[-1].index
        return [i for i in self.instructions if i.stage_index == last]
