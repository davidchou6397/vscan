"""End-to-end automation pipeline.

Chains the whole assessment into one runnable flow:

    scan → CVE/N-day enrich → plan follow-ups → (gated) active verification
         → dedupe → result + plan + guard audit

This is the ARTEX-style "discover then act" loop, kept within VScan's boundary:
active verification only runs on in-scope web services and only when the
approval guard allows it. For unattended / scheduled automation, pass a guard
with auto_approve=True — it still enforces Scope and logs every decision, so
"automatic" never means "outside the authorized scope".
"""
from __future__ import annotations

from dataclasses import dataclass

from .core.models import ScanResult, ScanType, Target
from .core.orchestrator import Orchestrator
from .scanners.tls_scanner import TLSScanner
from .scanners.http_headers import HTTPHeaderScanner
from .scanners.port_scanner import PortScanner
from .scanners.malware_scanner import MalwareScanner
from .scanners import cve_matcher
from .intel.feeds import VulnFeed
from .verify.scope import Scope, ScopeError
from .verify.nuclei_runner import NucleiRunner
from .verify.guard import ApprovalGuard
from .planner import plan_followups, PlannedCheck
from .dedup import dedupe

# Web ports → scheme, for reconstructing verification targets.
_WEB_PORTS = {80: "http", 8080: "http", 443: "https", 8443: "https"}


@dataclass
class PipelineResult:
    result: ScanResult
    plan: list[dict]
    guard_audit: list[dict]
    merged: int


class Pipeline:
    def __init__(
        self,
        scope: Scope,
        feed: VulnFeed | None = None,
        guard: ApprovalGuard | None = None,
        run_active: bool = False,
        malware_path: str | None = None,
        yara_rules: str | None = None,
    ):
        self.scope = scope
        self.feed = feed
        self.guard = guard
        self.run_active = run_active
        self.malware_path = malware_path
        self.yara_rules = yara_rules

    def run(self, targets: list[Target]) -> PipelineResult:
        scanners = [TLSScanner(), HTTPHeaderScanner(), PortScanner()]
        if self.malware_path:
            scanners.append(MalwareScanner(
                scan_path=self.malware_path, yara_rules=self.yara_rules))

        result = Orchestrator(scanners).run(targets)
        cve_matcher.enrich(result, feed=self.feed)

        plan: list[PlannedCheck] = plan_followups(result)

        if self.run_active:
            self._run_active(result)

        merged = dedupe(result)
        audit = self.guard.audit_log() if self.guard else []
        return PipelineResult(result, [p.to_dict() for p in plan], audit, merged)

    # --- active verification (gated) ------------------------------------
    def _run_active(self, result: ScanResult) -> None:
        web_targets = self._web_targets(result)
        if not web_targets:
            return
        runner = NucleiRunner(self.scope, guard=self.guard)
        if not runner.available():
            result.errors.append("自動流程：未偵測到 nuclei，已略過主動驗證（規劃建議仍保留）。")
            return
        try:
            for f in runner.run(web_targets):
                result.add(f)
        except ScopeError as exc:
            result.errors.append(str(exc))

    @staticmethod
    def _web_targets(result: ScanResult) -> list[Target]:
        out: list[Target] = []
        seen: set[tuple] = set()
        for f in result.findings:
            if f.scanner != "ports":
                continue
            port = f.evidence.get("port")
            if port not in _WEB_PORTS:
                continue
            host = f.target.split(":")[0]
            key = (host, port)
            if key in seen:
                continue
            seen.add(key)
            out.append(Target(host=host, port=port, scheme=_WEB_PORTS[port],
                              scan_type=f.scan_type))
        return out


def automated_scan(
    targets: list[Target],
    scope_entries: list[str],
    feed: VulnFeed | None = None,
    auto_approve: bool = True,
    approver=None,
    malware_path: str | None = None,
    yara_rules: str | None = None,
) -> PipelineResult:
    """Convenience: build the guard + pipeline and run active verification.

    auto_approve=True is for unattended runs (in-scope checks run automatically);
    pass approver instead for human-in-the-loop. Scope is mandatory — an empty
    scope means no active verification will be approved.
    """
    scope = Scope(scope_entries, resolve_hostnames=True)
    guard = ApprovalGuard(scope, auto_approve=auto_approve, approver=approver)
    pipeline = Pipeline(scope, feed=feed, guard=guard, run_active=True,
                        malware_path=malware_path, yara_rules=yara_rules)
    return pipeline.run(targets)
