"""Risk scoring and aggregation.

The approach: each severity carries a weight; the overall posture is driven by
the worst findings (so ten LOWs never add up to one CRITICAL). External and
internal scores are computed separately then combined, because perimeter risk
and post-breach risk answer different questions.
"""
from __future__ import annotations

from .models import Finding, ScanResult, ScanType, Severity

# Weight per severity for the weighted-count component.
_WEIGHT = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.0,
}


def _grade(score: float) -> str:
    if score >= 80:
        return "F"
    if score >= 60:
        return "D"
    if score >= 40:
        return "C"
    if score >= 20:
        return "B"
    return "A"


def score_findings(findings: list[Finding]) -> dict:
    """Return a 0-100 risk score (higher = worse) plus a breakdown."""
    counts = {s: 0 for s in Severity}
    for f in findings:
        counts[f.severity] += 1

    # Base: the single worst finding sets the floor.
    worst = max((f.severity for f in findings), default=Severity.INFO)
    floor = {
        Severity.CRITICAL: 75.0,
        Severity.HIGH: 50.0,
        Severity.MEDIUM: 25.0,
        Severity.LOW: 8.0,
        Severity.INFO: 0.0,
    }[worst]

    # Volume contribution, with diminishing returns so quantity can raise but
    # not dominate the score.
    weighted = sum(_WEIGHT[s] * counts[s] for s in Severity)
    volume = min(25.0, weighted ** 0.5)

    score = min(100.0, floor + volume)
    return {
        "score": round(score, 1),
        "grade": _grade(score),
        "counts": {s.name: counts[s] for s in Severity},
        "total": len(findings),
    }


def score_result(result: ScanResult) -> dict:
    """Score external, internal, and the combined picture."""
    ext = result.by_scan_type(ScanType.EXTERNAL)
    int_ = result.by_scan_type(ScanType.INTERNAL)
    return {
        "external": score_findings(ext),
        "internal": score_findings(int_),
        "combined": score_findings(result.findings),
    }
