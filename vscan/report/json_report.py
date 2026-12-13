"""JSON report — the machine-readable canonical output.

Everything else (HTML, PDF, dashboard) renders from this structure.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from ..core.models import ScanResult, Severity
from ..core.scoring import score_result


def build_report(result: ScanResult, meta: dict | None = None) -> dict:
    findings = sorted(
        result.findings,
        key=lambda f: (f.scan_type.value, -int(f.severity)),
    )
    return {
        "meta": meta or {},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scores": score_result(result),
        "targets": [t.display() for t in result.targets],
        "findings": [f.to_dict() for f in findings],
        "errors": result.errors,
        "summary": {
            "total_findings": len(result.findings),
            "critical": sum(1 for f in result.findings if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in result.findings if f.severity == Severity.HIGH),
        },
    }


def write_json(result: ScanResult, path: str, meta: dict | None = None) -> str:
    report = build_report(result, meta)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    return path
