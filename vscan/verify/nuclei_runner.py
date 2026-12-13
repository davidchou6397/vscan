"""Nuclei orchestration.

Nuclei is a community-maintained, template-driven scanner. VScan does not ship
or author templates — it runs the operator's installed `nuclei` with its
community/custom templates against authorized targets, in a safe configuration,
and folds the results into the report as verified findings.

Safe-mode defaults:
  - scope-enforced: every target checked against Scope before running
  - destructive template classes excluded by default (dos / fuzzing / intrusive)
  - rate-limited and time-bounded
  - no exploitation is performed by VScan; nuclei confirms conditions

If the `nuclei` binary is not installed, this runner skips silently.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import os

from ..core.models import Finding, ScanType, Severity, Target, Verification
from .scope import Scope

# Nuclei severities -> VScan severities.
_SEV = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH,
    "medium": Severity.MEDIUM, "low": Severity.LOW,
    "info": Severity.INFO, "unknown": Severity.INFO,
}

# Template tags we exclude by default as potentially disruptive.
DEFAULT_EXCLUDE_TAGS = ["dos", "fuzzing", "intrusive"]


class NucleiRunner:
    name = "nuclei"
    description = "Nuclei 模板掃描（社群維護，safe-mode，非破壞性）"

    def __init__(
        self,
        scope: Scope,
        binary: str = "nuclei",
        exclude_tags: list[str] | None = None,
        rate_limit: int = 100,
        timeout_s: int = 1800,
        extra_args: list[str] | None = None,
        guard=None,
    ):
        self.scope = scope
        self.binary = binary
        self.exclude_tags = exclude_tags if exclude_tags is not None else DEFAULT_EXCLUDE_TAGS
        self.rate_limit = rate_limit
        self.timeout_s = timeout_s
        self.extra_args = extra_args or []
        self.guard = guard  # optional ApprovalGuard (human-in-the-loop)

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    @staticmethod
    def _url(t: Target) -> str:
        """Build the URL nuclei should test for a target."""
        scheme = t.scheme or ("https" if t.port == 443 else "http")
        base = f"{scheme}://{t.host}"
        if t.port and t.port not in (80, 443):
            base += f":{t.port}"
        return base

    def run(self, targets: list[Target]) -> list[Finding]:
        if not self.available():
            return []

        # Enforce authorization scope; drop (and record nothing for) any target
        # outside scope — require() raises, callers handle/record it.
        authorized = []
        for t in targets:
            self.scope.require(t.host)
            # If a guard is set, each target must also pass the approval gate.
            if self.guard is not None and not self.guard.request("nuclei", t.host, "Nuclei 模板掃描"):
                continue
            authorized.append(t)
        if not authorized:
            return []

        url_map = {self._url(t): t for t in authorized}
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("\n".join(url_map.keys()))
            list_path = fh.name

        cmd = [
            self.binary, "-l", list_path,
            "-jsonl", "-silent", "-no-interactsh",
            "-rl", str(self.rate_limit),
        ]
        for tag in self.exclude_tags:
            cmd += ["-exclude-tags", tag]
        cmd += self.extra_args

        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout_s,
            )
        except (subprocess.TimeoutExpired, OSError):
            return []
        finally:
            try:
                os.unlink(list_path)
            except OSError:
                pass

        findings = []
        for line in proc.stdout.splitlines():
            f = self.parse_line(line, url_map)
            if f:
                findings.append(f)
        return findings

    @staticmethod
    def parse_line(line: str, url_map: dict[str, Target] | None = None) -> Finding | None:
        line = line.strip()
        if not line:
            return None
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return None
        info = obj.get("info", {})
        sev = _SEV.get(str(info.get("severity", "info")).lower(), Severity.INFO)
        matched = obj.get("matched-at") or obj.get("host") or ""
        template = obj.get("template-id", "?")

        # Resolve scan_type from the originating target when we can.
        scan_type = ScanType.EXTERNAL
        if url_map:
            for url, tgt in url_map.items():
                if matched.startswith(url) or tgt.host in matched:
                    scan_type = tgt.scan_type
                    break

        cves = [r.upper() for r in info.get("reference", []) if "cve-" in str(r).lower()]
        classification = info.get("classification", {}) or {}
        cve_ids = classification.get("cve-id") or cves or []
        if isinstance(cve_ids, str):
            cve_ids = [cve_ids]

        return Finding(
            title=f"Nuclei 驗證：{info.get('name', template)}",
            severity=sev,
            scanner="nuclei",
            target=matched or template,
            scan_type=scan_type,
            description=info.get("description", "") or f"命中模板 {template}。",
            recommendation=info.get("remediation", "") or "依模板所述弱點進行修補。",
            verification=Verification.VERIFIED,  # nuclei observed the condition
            cve_ids=[c.upper() for c in cve_ids],
            evidence={"template": template, "matched_at": matched},
        )
