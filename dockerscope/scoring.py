"""Score computation: 100 minus severity weights, floored at 0, with a grade."""
from __future__ import annotations

from .models import SEVERITY_WEIGHT, Finding


def score(findings: list[Finding]) -> int:
    total = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    return max(0, 100 - total)


def grade(value: int) -> str:
    if value >= 90:
        return "A"
    if value >= 75:
        return "B"
    if value >= 60:
        return "C"
    if value >= 40:
        return "D"
    return "F"


def counts_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_WEIGHT}
    for f in findings:
        counts[f.severity] += 1
    return counts
