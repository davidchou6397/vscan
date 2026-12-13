"""Approval gate (human-in-the-loop) for active verification.

Inspired by ARTEX's guard/intercept idea, adapted to VScan's defensive stance:
before any ACTIVE verification action runs against a target (a Nuclei run, a
Metasploit check), it must pass this gate. The gate:

  1. enforces the authorization Scope (defence in depth with the runners);
  2. asks an approver (human-in-the-loop) unless explicitly auto-approved;
  3. records every intended action in an audit log, approved or not.

This strengthens the safety story: nothing active happens silently, and every
decision is attributable. It never grants anything the Scope forbids.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from .scope import Scope

# An approver takes (action, target, detail) and returns True to allow.
Approver = Callable[[str, str, str], bool]


@dataclass
class GateDecision:
    action: str
    target: str
    detail: str
    allowed: bool
    reason: str
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "action": self.action, "target": self.target, "detail": self.detail,
            "allowed": self.allowed, "reason": self.reason, "ts": self.ts,
        }


class ApprovalGuard:
    def __init__(
        self,
        scope: Scope,
        auto_approve: bool = False,
        approver: Approver | None = None,
    ):
        self.scope = scope
        self.auto_approve = auto_approve
        self.approver = approver
        self.audit: list[GateDecision] = []

    def request(self, action: str, target: str, detail: str = "") -> bool:
        """Decide whether `action` may run against `target`. Records the decision."""
        if not self.scope.is_authorized(target):
            return self._record(action, target, detail, False, "標的不在授權範圍內")
        if self.auto_approve:
            return self._record(action, target, detail, True, "已設定自動核准（授權範圍內）")
        if self.approver is not None:
            try:
                ok = bool(self.approver(action, target, detail))
            except Exception as exc:  # approver failure = deny
                return self._record(action, target, detail, False, f"核准程序錯誤：{exc}")
            return self._record(action, target, detail, ok,
                                "核准人同意" if ok else "核准人拒絕")
        # No approver and not auto-approved: default deny (safe default).
        return self._record(action, target, detail, False,
                            "未提供核准程序且未自動核准，預設拒絕")

    def _record(self, action, target, detail, allowed, reason) -> bool:
        self.audit.append(GateDecision(action, target, detail, allowed, reason))
        return allowed

    def audit_log(self) -> list[dict]:
        return [d.to_dict() for d in self.audit]
