"""Core logic tests (stdlib only, no network, no heavy deps).

These cover the scanning/verification/pipeline logic that the CI must keep green.
Report exporters (docx/pdf) and live NVD/nuclei are intentionally not tested
here — they need extra packages or network and are exercised separately.
"""
from vscan.core.models import ScanResult, Finding, Severity, ScanType, Verification, Target
from vscan.core.scoring import score_findings
from vscan.dedup import dedupe
from vscan.planner import plan_followups
from vscan.pipeline import Pipeline
from vscan.review import apply_review
from vscan.report.json_report import build_report
from vscan.intel.fingerprint import Fingerprinter
from vscan.intel import version as V
from vscan.intel.feeds import VulnFeed
from vscan.verify.scope import Scope, ScopeError
from vscan.verify.guard import ApprovalGuard
from vscan.verify.nuclei_runner import NucleiRunner


def _f(title, sev, scanner, target, st, **kw):
    return Finding(title=title, severity=sev, scanner=scanner, target=target, scan_type=st, **kw)


def test_scoring_floor_and_grade():
    crit = [_f("x", Severity.CRITICAL, "s", "t", ScanType.EXTERNAL)]
    s = score_findings(crit)
    assert s["grade"] == "F" and s["score"] >= 75
    assert score_findings([])["grade"] == "A"


def test_version_ranges():
    assert V.in_range("7.4", start="7.0", start_inclusive=True, end="7.9", end_inclusive=True)
    assert not V.in_range("8.0", start="7.0", start_inclusive=True, end="7.9", end_inclusive=True)
    assert V.in_range("1.18.0", end="1.20.0", end_inclusive=False)
    assert not V.in_range("1.20.0", end="1.20.0", end_inclusive=False)
    assert V.in_range("2.4.49", exact="2.4.49")


def test_fingerprint_cpe():
    fp = Fingerprinter()
    c = fp.identify_one("SSH-2.0-OpenSSH_8.2p1 Ubuntu", "ssh")
    assert c and c.vendor == "openbsd" and c.product == "openssh" and c.version == "8.2p1"
    cpes = fp.identify("Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f PHP/7.4.3", "http")
    prods = {c.product for c in cpes}
    assert {"http_server", "openssl", "php"} <= prods


def test_feed_vendor_disambiguation():
    feed = VulnFeed(data={"nginx": [
        {"id": "CVE-F5-1", "vendor": "f5", "product": "nginx", "severity": "MEDIUM",
         "constraints": [{"end": "1.20.0", "end_inclusive": False}]},
        {"id": "CVE-OTHER", "vendor": "other", "product": "nginx", "severity": "CRITICAL",
         "constraints": [{"end": "99.0"}]},
    ]})
    hits = feed.match("nginx", "1.18.0", vendor="f5")
    assert [h["id"] for h in hits] == ["CVE-F5-1"]


def test_dedupe_merges_cve_keeps_verified():
    r = ScanResult()
    r.add(_f("a", Severity.MEDIUM, "cve", "10.0.0.5:22", ScanType.INTERNAL,
             cve_ids=["CVE-2020-X"], verification=Verification.DETECTED))
    r.add(_f("b", Severity.HIGH, "nuclei", "10.0.0.5:22", ScanType.INTERNAL,
             cve_ids=["cve-2020-x"], verification=Verification.VERIFIED))
    removed = dedupe(r)
    assert removed == 1
    m = [f for f in r.findings if f.cve_ids][0]
    assert m.severity == Severity.HIGH and m.verification == Verification.VERIFIED
    assert m.evidence["merged_count"] == 2


def test_planner_followups():
    r = ScanResult()
    r.add(_f("p443", Severity.INFO, "ports", "web.local:443", ScanType.EXTERNAL,
             evidence={"port": 443}))
    r.add(_f("p445", Severity.HIGH, "ports", "10.0.0.5:445", ScanType.INTERNAL,
             evidence={"port": 445}))
    kinds = {(p.kind, p.target) for p in plan_followups(r)}
    assert ("tls", "web.local") in kinds
    assert ("nuclei", "web.local") in kinds
    assert ("smb", "10.0.0.5") in kinds


def test_scope_and_guard():
    scope = Scope(["10.0.0.0/24", "app.example.com"])
    assert scope.is_authorized("10.0.0.7")
    assert not scope.is_authorized("8.8.8.8")
    # empty scope refuses
    try:
        Scope([]).require("x"); assert False
    except ScopeError:
        pass
    # default-deny guard
    assert ApprovalGuard(scope).request("nuclei", "10.0.0.7", "d") is False
    # auto-approve within scope only
    g = ApprovalGuard(scope, auto_approve=True)
    assert g.request("nuclei", "10.0.0.7", "d") is True
    assert g.request("nuclei", "8.8.8.8", "d") is False
    assert len(g.audit_log()) == 2


def test_nuclei_url():
    assert NucleiRunner._url(Target("h", 443, "https", ScanType.EXTERNAL)) == "https://h"
    assert NucleiRunner._url(Target("h", 8080, "http", ScanType.EXTERNAL)) == "http://h:8080"
    assert NucleiRunner._url(Target("h", 80, "http", ScanType.EXTERNAL)) == "http://h"


def test_pipeline_web_targets():
    r = ScanResult()
    r.add(_f("p443", Severity.INFO, "ports", "web.local:443", ScanType.EXTERNAL,
             evidence={"port": 443}))
    r.add(_f("p22", Severity.INFO, "ports", "web.local:22", ScanType.EXTERNAL,
             evidence={"port": 22}))
    wt = Pipeline._web_targets(r)
    assert [(t.host, t.port, t.scheme) for t in wt] == [("web.local", 443, "https")]


def test_review_effective_counts():
    r = ScanResult()
    f1 = _f("a", Severity.MEDIUM, "http_headers", "x", ScanType.EXTERNAL)
    f2 = _f("b", Severity.HIGH, "ports", "y", ScanType.INTERNAL)
    r.add(f1); r.add(f2)
    rep = build_report(r, meta={"client": "t"})
    reviewed = apply_review(rep, {f1.id: {"status": "false_positive", "reviewer": "r"}},
                            {"reviewer": "r", "decision": "approved"})
    ec = reviewed["review"]["effective_counts"]
    assert ec["MEDIUM"] == 0 and ec["HIGH"] == 1
    assert reviewed["review"]["signoff_label"] == "複核通過"
