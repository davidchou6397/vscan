"""Adaptive follow-up planner.

ARTEX uses an LLM planner/worker loop to decide what to do next from what it
has found. VScan borrows the *idea* — let discoveries drive the next checks —
but keeps it detection-oriented and rule-based: from the services the port scan
found, propose which deeper checks and (authorized) verifications to run next.

It proposes; it never executes. The operator or orchestrator acts on the plan,
and any active verification still passes Scope + the approval guard.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .core.models import ScanResult, ScanType


@dataclass
class PlannedCheck:
    kind: str          # tls | http | nuclei | smb | cve | note
    target: str
    reason: str
    scan_type: ScanType
    active: bool = False   # True ⇒ needs Scope + approval guard before running

    def to_dict(self) -> dict:
        return {"kind": self.kind, "target": self.target, "reason": self.reason,
                "scan_type": self.scan_type.value, "active": self.active}


# port → list of (check kind, human reason, is-active)
_PORT_RULES: dict[int, list[tuple[str, str, bool]]] = {
    80: [("http", "HTTP 服務，檢查安全標頭", False),
         ("nuclei", "Web 服務，建議 Nuclei 模板驗證", True)],
    8080: [("http", "HTTP 服務，檢查安全標頭", False),
           ("nuclei", "Web 服務，建議 Nuclei 模板驗證", True)],
    443: [("tls", "HTTPS 服務，檢查 TLS 與憑證", False),
          ("http", "HTTPS 服務，檢查安全標頭", False),
          ("nuclei", "Web 服務，建議 Nuclei 模板驗證", True)],
    8443: [("tls", "HTTPS 服務，檢查 TLS 與憑證", False),
           ("nuclei", "Web 服務，建議 Nuclei 模板驗證", True)],
    22: [("cve", "SSH banner，建議比對 OpenSSH 版本漏洞", False)],
    445: [("smb", "SMB 服務，建議深入檢查 SMBv1 與共享權限", False)],
    3389: [("note", "RDP 對外開放，建議確認 NLA 與來源限制", False)],
}


def plan_followups(result: ScanResult) -> list[PlannedCheck]:
    """From discovered open ports, propose follow-up checks (deduplicated)."""
    seen: set[tuple] = set()
    plans: list[PlannedCheck] = []
    for f in result.findings:
        if f.scanner != "ports":
            continue
        port = f.evidence.get("port")
        if port is None:
            continue
        host = f.target.split(":")[0]
        for kind, reason, active in _PORT_RULES.get(port, []):
            key = (kind, host, f.scan_type)
            if key in seen:
                continue
            seen.add(key)
            plans.append(PlannedCheck(
                kind=kind, target=host, reason=reason,
                scan_type=f.scan_type, active=active,
            ))
    # strongest first: active verifications, then passive checks
    plans.sort(key=lambda p: (not p.active, p.kind))
    return plans
