"""Metasploit orchestration — CHECK-ONLY.

This runner confirms whether a target *appears* vulnerable using Metasploit
modules' non-destructive `check()` method. It is the "is it really exploitable"
assurance at a safe level: a check sends reconnaissance-grade probes and reports
a verdict, it does NOT run the exploit or deliver a payload.

Hard boundary enforced in code:
  - the ONLY framework method this module ever calls is `.check()`
  - there is no code path that calls `.exploit()`, `.run()`, or sets a payload
  - it is opt-in (disabled unless explicitly enabled)
  - every target is checked against the authorization Scope first
  - the operator supplies which modules to check; VScan ships none that weaponize

VScan does not author or ship exploit modules. Modules come from the operator's
installed Metasploit framework, run under written authorization.

Requires a running msfrpcd and the `pymetasploit3` client (optional import). If
unavailable, the runner skips. A client can also be injected for testing.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..core.models import Finding, ScanType, Severity, Target, Verification
from .scope import Scope

# Metasploit check codes that indicate the target is (likely) vulnerable.
_POSITIVE = {"vulnerable", "appears"}
_CODE_SEV = {
    "vulnerable": Severity.HIGH,   # confirmed vulnerable by check
    "appears": Severity.MEDIUM,    # likely vulnerable
}


@dataclass
class CheckJob:
    """One module-check request supplied by the operator."""
    module: str          # e.g. "exploit/..." — chosen by the operator, not VScan
    rhost: str
    rport: int | None = None
    scan_type: ScanType = ScanType.EXTERNAL
    options: dict | None = None


class MetasploitRunner:
    name = "metasploit"
    description = "Metasploit check-only 驗證（僅非破壞性 check，不執行利用）"

    def __init__(
        self,
        scope: Scope,
        enabled: bool = False,
        client=None,
        password: str | None = None,
        host: str = "127.0.0.1",
        port: int = 55553,
        ssl: bool = True,
        guard=None,
    ):
        self.scope = scope
        self.enabled = enabled
        self._client = client
        self._conn = {"password": password, "server": host, "port": port, "ssl": ssl}
        self.guard = guard  # optional ApprovalGuard (human-in-the-loop)

    def available(self) -> bool:
        if not self.enabled:
            return False
        if self._client is not None:
            return True
        try:
            import pymetasploit3.msfrpc  # noqa: F401
        except ImportError:
            return False
        return self._conn["password"] is not None

    def _client_obj(self):
        if self._client is not None:
            return self._client
        from pymetasploit3.msfrpc import MsfRpcClient
        self._client = MsfRpcClient(
            self._conn["password"], server=self._conn["server"],
            port=self._conn["port"], ssl=self._conn["ssl"],
        )
        return self._client

    def run(self, jobs: list[CheckJob]) -> list[Finding]:
        if not self.available() or not jobs:
            return []
        client = self._client_obj()
        findings: list[Finding] = []
        for job in jobs:
            self.scope.require(job.rhost)  # refuse out-of-scope
            # If a guard is set, each check must also pass the approval gate.
            if self.guard is not None and not self.guard.request(
                    "msf-check", job.rhost, f"Metasploit check：{job.module}"):
                continue
            verdict = self._check_one(client, job)
            if verdict is None:
                continue
            code, message = verdict
            if code not in _POSITIVE:
                continue
            findings.append(Finding(
                title=f"Metasploit check 判定可能可利用：{job.module}",
                severity=_CODE_SEV.get(code, Severity.MEDIUM),
                scanner="metasploit",
                target=f"{job.rhost}:{job.rport}" if job.rport else job.rhost,
                scan_type=job.scan_type,
                description=f"模組 {job.module} 的 check 回報：{code}（{message}）。"
                            f"此為非破壞性確認，未執行利用。",
                recommendation="確認屬實後，依該弱點修補；需要概念驗證時由授權人員以 Metasploit 手動進行。",
                verification=Verification.VERIFIED,
                evidence={"module": job.module, "check_code": code},
            ))
        return findings

    def _check_one(self, client, job: CheckJob):
        """Call ONLY the module's check() method. No exploitation path exists."""
        try:
            module = client.modules.use("exploit", _strip_prefix(job.module))
            module["RHOSTS"] = job.rhost
            if job.rport:
                module["RPORT"] = job.rport
            for k, v in (job.options or {}).items():
                module[k] = v
            result = module.check()  # <-- the only framework action taken
        except Exception as exc:  # pragma: no cover - framework/runtime errors
            return None
        if not isinstance(result, dict):
            return None
        return str(result.get("code", "unknown")).lower(), result.get("message", "")


def _strip_prefix(module: str) -> str:
    return module[len("exploit/"):] if module.startswith("exploit/") else module
