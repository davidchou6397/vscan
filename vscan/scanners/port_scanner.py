"""TCP service discovery.

A straightforward TCP connect sweep over a configurable port list, plus a
light banner read to fingerprint the service/version. This is standard
inventory work — it identifies what is listening so other modules (and the CVE
matcher) know what to assess. It does not attempt to exploit anything.

Authorisation note: only scan hosts you own or are explicitly authorised to
test. The CLI records the authorised scope in the report.
"""
from __future__ import annotations

import socket
from collections.abc import Iterable

from .base import BaseScanner
from ..core.models import Finding, Severity, Target, Verification

# Common ports worth inventorying. Extend via config in production.
DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017,
]

# Ports that are sensitive to expose to the internet (external scan only).
_RISKY_EXTERNAL = {
    23: ("Telnet", Severity.HIGH),
    445: ("SMB", Severity.HIGH),
    3389: ("RDP", Severity.HIGH),
    3306: ("MySQL", Severity.HIGH),
    5432: ("PostgreSQL", Severity.HIGH),
    6379: ("Redis", Severity.CRITICAL),
    9200: ("Elasticsearch", Severity.HIGH),
    27017: ("MongoDB", Severity.HIGH),
    5900: ("VNC", Severity.HIGH),
}


class PortScanner(BaseScanner):
    name = "ports"
    description = "TCP 連線式服務探測與 banner 指紋辨識"

    def __init__(self, ports: list[int] | None = None, timeout: float = 2.0):
        self.ports = ports or DEFAULT_PORTS
        self.timeout = timeout

    def scan(self, target: Target) -> Iterable[Finding]:
        open_ports: dict[int, str] = {}
        for port in self.ports:
            banner = self._probe(target.host, port)
            if banner is not None:
                open_ports[port] = banner

        for port, banner in open_ports.items():
            # Record what's listening (informational — feeds CVE matcher).
            yield Finding(
                title=f"開放連接埠 {port}",
                severity=Severity.INFO,
                scanner=self.name,
                target=f"{target.host}:{port}",
                scan_type=target.scan_type,
                description=f"偵測到服務；banner：{banner or '（無）'}",
                recommendation="確認此服務是否必須對外，非必要請關閉或限制來源。",
                verification=Verification.VERIFIED,
                evidence={"port": port, "banner": banner},
            )
            # Risky exposure is only a finding from the external vantage point.
            if target.scan_type.value == "external" and port in _RISKY_EXTERNAL:
                svc, sev = _RISKY_EXTERNAL[port]
                yield Finding(
                    title=f"{svc} 服務直接暴露於外網（埠 {port}）",
                    severity=sev,
                    scanner=self.name,
                    target=f"{target.host}:{port}",
                    scan_type=target.scan_type,
                    description=f"{svc} 不應直接對公網開放，極易成為攻擊入口。",
                    recommendation=f"移至內網、加上防火牆白名單或改走 VPN；勿將 {svc} 直接曝露於網際網路。",
                    verification=Verification.VERIFIED,
                    evidence={"port": port, "service": svc},
                )

    def _probe(self, host: str, port: int) -> str | None:
        """Return banner string if open, '' if open but silent, None if closed."""
        try:
            with socket.create_connection((host, port), self.timeout) as sock:
                sock.settimeout(self.timeout)
                try:
                    data = sock.recv(128)
                    return data.decode("latin-1", "replace").strip()
                except (socket.timeout, OSError):
                    return ""
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None
