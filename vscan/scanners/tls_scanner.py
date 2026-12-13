"""TLS / certificate assessment.

Passive and non-intrusive: it opens a normal TLS connection the way any client
would, then inspects what the server negotiated and presented. It does not
attack the server.

Checks:
  - deprecated protocols still accepted (TLS 1.0 / 1.1)
  - certificate expiry (expired / expiring soon)
  - self-signed / hostname mismatch
"""
from __future__ import annotations

import datetime
import socket
import ssl
from collections.abc import Iterable

from .base import BaseScanner
from ..core.models import Finding, Severity, Target, Verification

_DEPRECATED = {
    # ssl protocol constant : (label, severity)
    ssl.TLSVersion.TLSv1: ("TLS 1.0", Severity.HIGH),
    ssl.TLSVersion.TLSv1_1: ("TLS 1.1", Severity.MEDIUM),
}


class TLSScanner(BaseScanner):
    name = "tls"
    description = "TLS 協定版本、憑證效期與憑證有效性檢查（被動連線）"

    def __init__(self, timeout: float = 6.0):
        self.timeout = timeout

    def applies_to(self, target: Target) -> bool:
        return target.scheme == "https" or target.port == 443

    def scan(self, target: Target) -> Iterable[Finding]:
        port = target.port or 443
        yield from self._check_certificate(target, port)
        yield from self._check_protocols(target, port)

    # --- certificate -----------------------------------------------------
    def _check_certificate(self, target: Target, port: int) -> Iterable[Finding]:
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((target.host, port), self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=target.host) as ss:
                    cert = ss.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            yield Finding(
                title="憑證驗證失敗（自簽或主機名不符）",
                severity=Severity.MEDIUM,
                scanner=self.name,
                target=target.display(),
                scan_type=target.scan_type,
                description=f"TLS 憑證無法通過標準驗證：{exc.verify_message or exc}",
                recommendation="改用受信任 CA 簽發且與主機名相符的憑證（如 Let's Encrypt）。",
                verification=Verification.VERIFIED,
            )
            return
        except (socket.timeout, OSError):
            return  # host not reachable on TLS; port scanner reports reachability

        not_after = cert.get("notAfter")
        if not_after:
            expires = datetime.datetime.strptime(
                not_after, "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=datetime.timezone.utc)
            days = (expires - datetime.datetime.now(datetime.timezone.utc)).days
            if days < 0:
                sev, title = Severity.HIGH, "TLS 憑證已過期"
            elif days < 30:
                sev, title = Severity.MEDIUM, f"TLS 憑證即將到期（{days} 天）"
            else:
                sev, title = None, None
            if sev:
                yield Finding(
                    title=title,
                    severity=sev,
                    scanner=self.name,
                    target=target.display(),
                    scan_type=target.scan_type,
                    description=f"憑證到期日：{not_after}",
                    recommendation="在到期前更新憑證，並設定自動續期（ACME）。",
                    verification=Verification.VERIFIED,
                    evidence={"not_after": not_after, "days_left": days},
                )

    # --- protocol versions ----------------------------------------------
    def _check_protocols(self, target: Target, port: int) -> Iterable[Finding]:
        for version, (label, severity) in _DEPRECATED.items():
            if self._accepts(target.host, port, version):
                yield Finding(
                    title=f"伺服器仍接受已淘汰協定 {label}",
                    severity=severity,
                    scanner=self.name,
                    target=target.display(),
                    scan_type=target.scan_type,
                    description=f"伺服器與用戶端成功協商 {label}，此版本已不安全。",
                    recommendation="於伺服器 / 負載平衡器停用 TLS 1.0 與 1.1，僅保留 TLS 1.2 以上。",
                    verification=Verification.VERIFIED,
                    evidence={"protocol": label},
                )

    def _accepts(self, host: str, port: int, version: ssl.TLSVersion) -> bool:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = version
            ctx.maximum_version = version
        except ValueError:
            return False  # this Python build cannot offer that version
        try:
            with socket.create_connection((host, port), self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    return True
        except Exception:
            return False
