"""Finding deduplication + merge.

Different scan lines can report the same underlying issue — e.g. the CVE
matcher (DETECTED) and Nuclei (VERIFIED) both flag the same CVE on the same
host. ARTEX dedupes findings into a unified report; VScan does the same so a
report shows each real issue once, keeping the strongest evidence.

Merge rules, per group:
  - keep the representative with the highest severity, then the most-verified;
  - union the CVE ids and evidence;
  - record how many raw findings were merged (evidence['merged_count']).
"""
from __future__ import annotations

from .core.models import Finding, ScanResult, Verification


def _key(f: Finding):
    """Group key. CVE-bearing findings group by (target, CVE set) so the same
    CVE from different scanners merges; others group by (scanner, target, title)."""
    if f.cve_ids:
        return ("cve", f.target, frozenset(c.upper() for c in f.cve_ids))
    return ("plain", f.scanner, f.target, f.title)


def _rank(f: Finding):
    # higher severity first, then verified above detected
    return (int(f.severity), 1 if f.verification == Verification.VERIFIED else 0)


def dedupe(result: ScanResult) -> int:
    """Collapse duplicate findings in place. Returns how many were removed."""
    groups: dict[object, list[Finding]] = {}
    for f in result.findings:
        groups.setdefault(_key(f), []).append(f)

    merged: list[Finding] = []
    removed = 0
    for items in groups.values():
        if len(items) == 1:
            merged.append(items[0])
            continue
        items.sort(key=_rank, reverse=True)
        rep = items[0]
        # union CVE ids and evidence from the rest
        cves = {c.upper() for it in items for c in it.cve_ids}
        rep.cve_ids = sorted(cves)
        rep.evidence = dict(rep.evidence)
        rep.evidence["merged_count"] = len(items)
        rep.evidence["merged_scanners"] = sorted({it.scanner for it in items})
        # prefer a verified status if any duplicate was verified
        if any(it.verification == Verification.VERIFIED for it in items):
            rep.verification = Verification.VERIFIED
        merged.append(rep)
        removed += len(items) - 1

    merged.sort(key=lambda f: (f.scan_type.value, -int(f.severity)))
    result.findings = merged
    return removed
