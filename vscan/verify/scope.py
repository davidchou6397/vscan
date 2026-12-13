"""Authorization scope guard.

Nothing in the verification layer may touch a target that is not inside the
operator's declared, authorized scope. This is the control that keeps VScan on
the right side of the line: verification only ever runs against hosts the
client has signed off on.

Scope is declared as a list of entries:
  - exact hostnames:  "app.example.com"
  - IPs:              "203.0.113.10"
  - CIDR blocks:      "10.0.0.0/24", "203.0.113.0/24"

A hostname target is authorized only if it is listed explicitly, or if it
resolves (optionally) to an IP inside an authorized CIDR.
"""
from __future__ import annotations

import ipaddress
import socket


class ScopeError(PermissionError):
    """Raised when an out-of-scope target is submitted for verification."""


class Scope:
    def __init__(self, entries: list[str], resolve_hostnames: bool = False):
        self.hosts: set[str] = set()
        self.networks: list[ipaddress._BaseNetwork] = []
        self.resolve = resolve_hostnames
        for raw in entries:
            raw = raw.strip()
            if not raw:
                continue
            try:
                self.networks.append(ipaddress.ip_network(raw, strict=False))
            except ValueError:
                self.hosts.add(raw.lower())

    def is_empty(self) -> bool:
        return not self.hosts and not self.networks

    def is_authorized(self, host: str) -> bool:
        host = host.strip().lower()
        if host in self.hosts:
            return True
        # Direct IP match against CIDRs.
        ip = self._as_ip(host)
        if ip is not None and any(ip in net for net in self.networks):
            return True
        # Optionally resolve a hostname and check the resolved IP.
        if ip is None and self.resolve and self.networks:
            for resolved in self._resolve(host):
                if any(resolved in net for net in self.networks):
                    return True
        return False

    def require(self, host: str) -> None:
        if self.is_empty():
            raise ScopeError(
                "未設定授權範圍 (scope)；驗證層拒絕執行。請以書面授權的標的設定 scope。"
            )
        if not self.is_authorized(host):
            raise ScopeError(f"標的 {host} 不在授權範圍內，拒絕驗證。")

    @staticmethod
    def _as_ip(host: str):
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            return None

    @staticmethod
    def _resolve(host: str) -> list:
        try:
            infos = socket.getaddrinfo(host, None)
            return [ipaddress.ip_address(i[4][0]) for i in infos]
        except (socket.gaierror, ValueError):
            return []
