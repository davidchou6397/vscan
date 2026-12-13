"""Core data models for VScan.

All findings, regardless of which scanner produced them, flow through these
models so that scoring and reporting stay uniform.
"""
from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any


class Severity(enum.IntEnum):
    """Severity ordered so that higher == worse (useful for sorting)."""
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return {
            Severity.INFO: "資訊",
            Severity.LOW: "低",
            Severity.MEDIUM: "中",
            Severity.HIGH: "高",
            Severity.CRITICAL: "嚴重",
        }[self]


class ScanType(enum.Enum):
    """Vantage point of the scan. Kept on every finding so external and
    internal results can be stored together but scored/reported separately."""
    EXTERNAL = "external"   # 外網 — simulates an internet attacker
    INTERNAL = "internal"   # 內網 — simulates an already-inside attacker


class Verification(enum.Enum):
    """Whether a finding was merely detected or actually confirmed.

    VScan never weaponizes; 'VERIFIED' here means a non-destructive confirming
    check succeeded (e.g. a weak TLS protocol actually negotiated), never that
    an exploit was run to compromise the target.
    """
    DETECTED = "detected"       # 掃描發現（未驗證）
    VERIFIED = "verified"       # 已驗證（非破壞性確認）
    INFORMATIONAL = "info"      # 僅供參考


@dataclass
class Target:
    """A single host/service to assess."""
    host: str
    port: int | None = None
    scheme: str | None = None          # http / https / None
    scan_type: ScanType = ScanType.EXTERNAL
    label: str | None = None           # human label for the report

    def display(self) -> str:
        base = self.host
        if self.port:
            base = f"{self.host}:{self.port}"
        return self.label or base


@dataclass
class Finding:
    """One issue discovered by a scanner."""
    title: str
    severity: Severity
    scanner: str
    target: str
    scan_type: ScanType
    description: str = ""
    recommendation: str = ""
    verification: Verification = Verification.DETECTED
    cve_ids: list[str] = field(default_factory=list)
    cvss: float | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    found_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        d["severity_label"] = self.severity.label
        d["scan_type"] = self.scan_type.value
        d["verification"] = self.verification.value
        return d


@dataclass
class ScanResult:
    """The full output of one assessment run."""
    targets: list[Target] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    errors: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def by_scan_type(self, scan_type: ScanType) -> list[Finding]:
        return [f for f in self.findings if f.scan_type == scan_type]
