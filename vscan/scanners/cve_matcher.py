"""CVE / N-day matcher — runs as a post-scan enrichment step.

Uses the CPE fingerprint engine to turn service evidence into a precise CPE
identity (vendor, product, version), then queries the vulnerability feed with
vendor disambiguation. Evidence comes from two places:

  - port scanner banners   (evidence['banner'], e.g. 'SSH-2.0-OpenSSH_8.2p1')
  - HTTP header Server line (evidence['server'], e.g. 'nginx/1.18.0')

This is the correct, legal way to "combine 0-day": you cannot download unknown
0-days, but you CAN ingest newly disclosed CVEs (N-day) and match them the
moment they are published — catching targets in the pre-patch window.
"""
from __future__ import annotations

from ..core.models import Finding, ScanResult, Severity, Verification
from ..intel.feeds import VulnFeed
from ..intel.fingerprint import CPE, Fingerprinter

NAME = "cve"
DESCRIPTION = "依 CPE 服務指紋比對已公開漏洞（NVD/N-day feed）"

# Map the port a banner came from to a service hint for the fingerprinter.
_PORT_SERVICE = {
    21: "ftp", 22: "ssh", 25: "smtp", 465: "smtp", 587: "smtp",
    80: "http", 443: "http", 8080: "http", 8443: "http",
    3306: "mysql", 6379: "redis",
}


def _evidence_strings(f: Finding) -> list[tuple[str, str | None]]:
    """Yield (text, service_hint) candidates from a finding's evidence."""
    out = []
    banner = f.evidence.get("banner")
    if banner:
        out.append((banner, _PORT_SERVICE.get(f.evidence.get("port"))))
    server = f.evidence.get("server")
    if server:
        out.append((server, "http"))
    return out


def enrich(
    result: ScanResult,
    feed: VulnFeed | None = None,
    fingerprinter: Fingerprinter | None = None,
) -> None:
    """Fingerprint discovered services and append CVE findings in place."""
    feed = feed or VulnFeed()
    fp = fingerprinter or Fingerprinter()

    seen: set[tuple] = set()  # avoid duplicate (cve, target) findings
    new: list[Finding] = []

    for f in result.findings:
        if f.scanner not in ("ports", "http_headers"):
            continue
        for text, service in _evidence_strings(f):
            for cpe in fp.identify(text, service):
                for vuln in feed.match(cpe.product, cpe.version, vendor=cpe.vendor):
                    key = (vuln["id"], f.target)
                    if key in seen:
                        continue
                    seen.add(key)
                    new.append(_to_finding(vuln, cpe, f))

    for f in new:
        result.add(f)


def _to_finding(vuln: dict, cpe: CPE, src: Finding) -> Finding:
    sev = Severity[vuln.get("severity", "MEDIUM").upper()]
    return Finding(
        title=f"{cpe.product} {cpe.version} 對應已知漏洞 {vuln['id']}",
        severity=sev,
        scanner=NAME,
        target=src.target,
        scan_type=src.scan_type,
        description=vuln.get("summary", ""),
        recommendation=f"升級 {cpe.vendor}:{cpe.product} 至修補版本；修補前以 WAF / 網路限制緩解。",
        verification=Verification.DETECTED,  # matched by fingerprint, not exploit-verified
        cve_ids=[vuln["id"]],
        cvss=vuln.get("cvss"),
        evidence={"vendor": cpe.vendor, "product": cpe.product, "version": cpe.version},
    )
