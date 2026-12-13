"""CPE fingerprint engine.

Maps a service banner or HTTP Server header to a precise CPE identity
(vendor, product, version) so the CVE matcher can query the NVD index
accurately — instead of the previous naive 'first word + first x.y' regex.

A fingerprint is a regex plus the CPE vendor/product it implies and how to
build the version string from the regex groups. The bundled set covers common
services; extend it at runtime from a JSON file (recog-style) via
`Fingerprinter(extra_json="fingerprints.json")`.

This is detection metadata only — it identifies software, it does not attack it.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class CPE:
    vendor: str
    product: str
    version: str

    def as_str(self) -> str:
        return f"cpe:2.3:a:{self.vendor}:{self.product}:{self.version}"


@dataclass
class Fingerprint:
    name: str
    pattern: str
    vendor: str
    product: str
    version_tpl: str = r"\1"     # how to build version from regex groups
    service: str | None = None   # optional hint: 'ssh','http','ftp','smtp',...

    def __post_init__(self):
        self._re = re.compile(self.pattern, re.IGNORECASE)

    def match(self, text: str) -> CPE | None:
        m = self._re.search(text)
        if not m:
            return None
        try:
            version = m.expand(self.version_tpl)
        except (re.error, IndexError):
            return None
        if not version:
            return None
        return CPE(self.vendor.lower(), self.product.lower(), version)


# Bundled starter fingerprints. Vendor/product follow NVD CPE naming.
_BUILTIN: list[Fingerprint] = [
    # --- SSH ---
    Fingerprint("openssh", r"OpenSSH[_/]([0-9]+\.[0-9]+(?:p[0-9]+)?)",
                "openbsd", "openssh", r"\1", service="ssh"),
    Fingerprint("dropbear", r"dropbear[_ ]?v?([0-9]+\.[0-9]+)",
                "dropbear_ssh_project", "dropbear_ssh", r"\1", service="ssh"),
    # --- Web servers (HTTP Server header) ---
    Fingerprint("nginx", r"nginx/([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
                "f5", "nginx", r"\1", service="http"),
    Fingerprint("apache_httpd", r"Apache/([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
                "apache", "http_server", r"\1", service="http"),
    Fingerprint("iis", r"Microsoft-IIS/([0-9]+\.[0-9]+)",
                "microsoft", "internet_information_services", r"\1", service="http"),
    Fingerprint("lighttpd", r"lighttpd/([0-9]+\.[0-9]+\.[0-9]+)",
                "lighttpd", "lighttpd", r"\1", service="http"),
    Fingerprint("openssl_hdr", r"OpenSSL/([0-9]+\.[0-9]+\.[0-9]+[a-z]?)",
                "openssl", "openssl", r"\1", service="http"),
    Fingerprint("php", r"PHP/([0-9]+\.[0-9]+\.[0-9]+)",
                "php", "php", r"\1", service="http"),
    Fingerprint("tomcat", r"(?:Apache[ -]?)?Tomcat/?([0-9]+\.[0-9]+\.[0-9]+)",
                "apache", "tomcat", r"\1", service="http"),
    # --- FTP ---
    Fingerprint("proftpd", r"ProFTPD ([0-9]+\.[0-9]+\.[0-9]+)",
                "proftpd", "proftpd", r"\1", service="ftp"),
    Fingerprint("vsftpd", r"vsFTPd ([0-9]+\.[0-9]+\.[0-9]+)",
                "vsftpd_project", "vsftpd", r"\1", service="ftp"),
    Fingerprint("pureftpd", r"Pure-FTPd.*?([0-9]+\.[0-9]+\.[0-9]+)",
                "pureftpd", "pure-ftpd", r"\1", service="ftp"),
    # --- Mail ---
    Fingerprint("exim", r"Exim ([0-9]+\.[0-9]+)",
                "exim", "exim", r"\1", service="smtp"),
    Fingerprint("postfix", r"Postfix",
                "postfix", "postfix", r"0", service="smtp"),  # version rarely in banner
    # --- Databases ---
    Fingerprint("mysql", r"([0-9]+\.[0-9]+\.[0-9]+)[-_]?.*?(?:mysql|mariadb)?",
                "oracle", "mysql", r"\1", service="mysql"),
    Fingerprint("mariadb", r"([0-9]+\.[0-9]+\.[0-9]+)-MariaDB",
                "mariadb", "mariadb", r"\1", service="mysql"),
    Fingerprint("redis", r"redis_version:([0-9]+\.[0-9]+\.[0-9]+)",
                "redis", "redis", r"\1", service="redis"),
]


class Fingerprinter:
    def __init__(
        self,
        fingerprints: list[Fingerprint] | None = None,
        extra_json: str | None = None,
    ):
        self.fingerprints = list(fingerprints if fingerprints is not None else _BUILTIN)
        if extra_json:
            self.load_json(extra_json)

    def load_json(self, path: str) -> int:
        """Load extra fingerprints. JSON: list of
        {name, pattern, vendor, product, version_tpl?, service?}."""
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        added = 0
        for row in data:
            self.fingerprints.append(Fingerprint(
                name=row["name"], pattern=row["pattern"],
                vendor=row["vendor"], product=row["product"],
                version_tpl=row.get("version_tpl", r"\1"),
                service=row.get("service"),
            ))
            added += 1
        return added

    def identify(self, text: str, service: str | None = None) -> list[CPE]:
        """Return all CPE identities implied by `text`. If `service` is given,
        prefer fingerprints scoped to that service but still allow unscoped
        ones."""
        if not text:
            return []
        out: list[CPE] = []
        seen: set[tuple] = set()
        for fp in self.fingerprints:
            if service and fp.service and fp.service != service:
                continue
            cpe = fp.match(text)
            if cpe and (cpe.vendor, cpe.product, cpe.version) not in seen:
                seen.add((cpe.vendor, cpe.product, cpe.version))
                out.append(cpe)
        return out

    def identify_one(self, text: str, service: str | None = None) -> CPE | None:
        matches = self.identify(text, service)
        return matches[0] if matches else None
