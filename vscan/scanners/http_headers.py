"""HTTP security-header assessment.

Sends a single ordinary GET request and inspects response headers for missing
or weak security controls. Entirely passive — it is the same request a browser
makes.
"""
from __future__ import annotations

import urllib.request
import urllib.error
from collections.abc import Iterable

from .base import BaseScanner
from ..core.models import Finding, Severity, Target, Verification

# header : (friendly name, severity if missing, recommendation)
_EXPECTED = {
    "strict-transport-security": (
        "HSTS", Severity.MEDIUM,
        "加入 Strict-Transport-Security 標頭，強制瀏覽器只走 HTTPS。",
    ),
    "content-security-policy": (
        "CSP", Severity.MEDIUM,
        "設定 Content-Security-Policy，降低 XSS 與資料注入風險。",
    ),
    "x-frame-options": (
        "X-Frame-Options", Severity.LOW,
        "設定 X-Frame-Options 或 CSP frame-ancestors，防止點擊劫持。",
    ),
    "x-content-type-options": (
        "X-Content-Type-Options", Severity.LOW,
        "設定 X-Content-Type-Options: nosniff。",
    ),
}


class HTTPHeaderScanner(BaseScanner):
    name = "http_headers"
    description = "HTTP 安全標頭檢查（HSTS、CSP、X-Frame-Options 等）"

    def __init__(self, timeout: float = 8.0):
        self.timeout = timeout

    def applies_to(self, target: Target) -> bool:
        return target.scheme in ("http", "https") or target.port in (80, 443)

    def scan(self, target: Target) -> Iterable[Finding]:
        scheme = target.scheme or ("https" if target.port == 443 else "http")
        url = f"{scheme}://{target.host}"
        if target.port and target.port not in (80, 443):
            url += f":{target.port}"

        req = urllib.request.Request(url, headers={"User-Agent": "VScan/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
        except (urllib.error.URLError, OSError):
            return

        for header, (label, severity, rec) in _EXPECTED.items():
            if header not in headers:
                yield Finding(
                    title=f"缺少安全標頭：{label}",
                    severity=severity,
                    scanner=self.name,
                    target=target.display(),
                    scan_type=target.scan_type,
                    description=f"回應未包含 {header} 標頭。",
                    recommendation=rec,
                    verification=Verification.VERIFIED,
                )

        server = headers.get("server")
        if server and any(ch.isdigit() for ch in server):
            yield Finding(
                title="伺服器標頭洩漏版本資訊",
                severity=Severity.LOW,
                scanner=self.name,
                target=target.display(),
                scan_type=target.scan_type,
                description=f"Server 標頭：{server}，洩漏具體版本有助於攻擊者比對已知漏洞。",
                recommendation="移除或遮蔽 Server / X-Powered-By 等版本標頭。",
                verification=Verification.VERIFIED,
                evidence={"server": server},
            )
