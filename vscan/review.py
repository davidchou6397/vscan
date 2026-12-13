"""Human review / sign-off layer.

Automated findings are a first pass. A reviewer dispositions each finding and
then signs the report off. This module merges that review state onto a report
(as produced by report.json_report.build_report) so every export — HTML, PDF,
Word, dashboard — shows the same reviewed picture.

Dispositions:
    open           尚未複核（預設）
    confirmed      已確認為真
    false_positive 誤報（不計入有效風險）
    accepted_risk  已知並接受風險
    fixed          已修補

Sign-off decisions:
    approved       複核通過，報告可發出
    rejected       需重測 / 退回
"""
from __future__ import annotations

import copy

DISPOSITIONS = {
    "open": "尚未複核",
    "confirmed": "已確認",
    "false_positive": "誤報",
    "accepted_risk": "接受風險",
    "fixed": "已修補",
}
SIGNOFF_DECISIONS = {"approved": "複核通過", "rejected": "退回重測"}

# Dispositions that remove a finding from the EFFECTIVE risk picture.
_EXCLUDE_FROM_EFFECTIVE = {"false_positive", "fixed"}


def apply_review(report: dict, dispositions: dict | None, signoff: dict | None) -> dict:
    """Return a copy of `report` annotated with review state."""
    report = copy.deepcopy(report)
    dispositions = dispositions or {}

    effective_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in report.get("findings", []):
        disp = dispositions.get(f["id"])
        status = disp["status"] if disp else "open"
        f["disposition"] = status
        f["disposition_label"] = DISPOSITIONS.get(status, status)
        if disp:
            f["disposition_note"] = disp.get("note", "")
            f["disposition_reviewer"] = disp.get("reviewer", "")
        if status not in _EXCLUDE_FROM_EFFECTIVE:
            effective_counts[f["severity"]] += 1

    report["review"] = {
        "signoff": signoff,
        "signoff_label": (SIGNOFF_DECISIONS.get(signoff["decision"], signoff["decision"])
                          if signoff else None),
        "effective_counts": effective_counts,
        "reviewed": sum(1 for f in report.get("findings", [])
                        if f.get("disposition", "open") != "open"),
        "total": len(report.get("findings", [])),
    }
    return report
