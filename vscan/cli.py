"""VScan command-line entry point.

Usage:
    python -m vscan.cli --target https://example.com --scope "..." \
        --out-prefix report [--internal host1,host2] [--malware-path /path]

External targets are given with --target (repeatable). Internal targets with
--internal. The report is written as <prefix>.json and <prefix>.html.
"""
from __future__ import annotations

import argparse
import sys
from urllib.parse import urlparse

from .core.models import ScanType, Target
from .core.orchestrator import Orchestrator
from .scanners.tls_scanner import TLSScanner
from .scanners.http_headers import HTTPHeaderScanner
from .scanners.port_scanner import PortScanner
from .scanners.malware_scanner import MalwareScanner
from .scanners import cve_matcher
from .intel.feeds import VulnFeed
from .verify.scope import Scope, ScopeError
from .verify.nuclei_runner import NucleiRunner
from .report.json_report import write_json, build_report
from .report.html_report import write_html


def _write_formats(result, formats, prefix, meta):
    """Emit the requested report formats. Heavy exporters imported lazily."""
    written = []
    report = build_report(result, meta)
    if "json" in formats:
        import json as _json
        with open(f"{prefix}.json", "w", encoding="utf-8") as fh:
            _json.dump(report, fh, ensure_ascii=False, indent=2)
        written.append(f"{prefix}.json")
    if "html" in formats:
        write_html(result, f"{prefix}.html", meta)
        written.append(f"{prefix}.html")
    if "docx" in formats:
        from .report.docx_report import build_docx
        build_docx(report, f"{prefix}.docx")
        written.append(f"{prefix}.docx")
    if "pdf" in formats:
        from .report.pdf_report import build_pdf
        build_pdf(report, f"{prefix}.pdf")
        written.append(f"{prefix}.pdf")
    if "dashboard" in formats:
        from .report.dashboard import write_dashboard
        write_dashboard(report, f"{prefix}.dashboard.html")
        written.append(f"{prefix}.dashboard.html")
    return written


def _make_target(raw: str, scan_type: ScanType) -> Target:
    if "://" in raw:
        u = urlparse(raw)
        port = u.port or (443 if u.scheme == "https" else 80)
        return Target(host=u.hostname, port=port, scheme=u.scheme, scan_type=scan_type)
    if ":" in raw:
        host, _, p = raw.partition(":")
        return Target(host=host, port=int(p), scan_type=scan_type)
    return Target(host=raw, scan_type=scan_type)


def build_targets(args) -> list[Target]:
    targets: list[Target] = []
    for raw in args.target or []:
        targets.append(_make_target(raw, ScanType.EXTERNAL))
    for raw in (args.internal.split(",") if args.internal else []):
        raw = raw.strip()
        if raw:
            targets.append(_make_target(raw, ScanType.INTERNAL))
    return targets


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vscan", description="VScan 風險評估掃描器")
    p.add_argument("--target", action="append", help="外網標的（可重複），如 https://example.com")
    p.add_argument("--internal", help="內網標的，逗號分隔，如 10.0.0.5,10.0.0.6")
    p.add_argument("--scope", default="", help="授權範圍聲明（寫入報告）")
    p.add_argument("--client", default="—", help="客戶名稱")
    p.add_argument("--malware-path", help="要做惡意程式掃描的本地路徑（如掛載的 web root）")
    p.add_argument("--yara-rules", help="YARA 規則檔路徑")
    p.add_argument("--out-prefix", default="vscan_report", help="輸出檔名前綴")
    p.add_argument("--formats", default="json,html",
                   help="輸出格式，逗號分隔：json,html,docx,pdf,dashboard")
    p.add_argument("--feed-cache", help="NVD 快取檔路徑（由 python -m vscan.intel.feeds 產生）")
    p.add_argument("--verify-nuclei", action="store_true",
                   help="啟用 Nuclei 驗證層（需已安裝 nuclei 且設定 --scope-host）")
    p.add_argument("--scope-host", dest="scope_entries", action="append", default=[],
                   help="授權範圍 host/IP/CIDR（可重複），驗證層只會對範圍內標的執行")
    p.add_argument("--auto", action="store_true",
                   help="自動化流程：掃描→比對→規劃→(scope 內自動核准)主動驗證→去重→報告")
    args = p.parse_args(argv)

    targets = build_targets(args)
    if not targets:
        p.error("至少需要一個 --target 或 --internal 標的")

    feed = VulnFeed(cache_path=args.feed_cache) if args.feed_cache else None

    # --- 自動化流程：一個指令跑完整條管線 ---
    if args.auto:
        from .pipeline import automated_scan
        if not args.scope_entries:
            p.error("--auto 需要至少一個 --scope-host 作為授權範圍")
        pr = automated_scan(
            targets, args.scope_entries, feed=feed, auto_approve=True,
            malware_path=args.malware_path, yara_rules=args.yara_rules,
        )
        meta = {
            "scope": args.scope, "client": args.client,
            "planned_followups": pr.plan, "guard_audit": pr.guard_audit,
        }
        formats = [f.strip() for f in args.formats.split(",") if f.strip()]
        written = _write_formats(pr.result, formats, args.out_prefix, meta)
        print(f"[auto] findings: {len(pr.result.findings)}  merged: {pr.merged}  "
              f"plan: {len(pr.plan)}  guard-decisions: {len(pr.guard_audit)}  "
              f"errors: {len(pr.result.errors)}")
        for path in written:
            print(f"wrote {path}")
        return 0

    scanners = [
        TLSScanner(),
        HTTPHeaderScanner(),
        PortScanner(),
    ]
    if args.malware_path:
        scanners.append(MalwareScanner(
            scan_path=args.malware_path, yara_rules=args.yara_rules,
        ))

    orch = Orchestrator(scanners)
    result = orch.run(targets)

    # Post-scan enrichment: match discovered banners against the vuln feed.
    feed = VulnFeed(cache_path=args.feed_cache) if args.feed_cache else None
    cve_matcher.enrich(result, feed=feed)

    # Opt-in verification layer (orchestrates installed tools; scope-enforced).
    if args.verify_nuclei:
        scope = Scope(args.scope_entries, resolve_hostnames=True)
        runner = NucleiRunner(scope)
        if scope.is_empty():
            result.errors.append("啟用 Nuclei 但未設定 --scope-host，已略過驗證層。")
        elif not runner.available():
            result.errors.append("未偵測到 nuclei 執行檔，已略過 Nuclei 驗證層。")
        else:
            try:
                for f in runner.run(targets):
                    result.add(f)
            except ScopeError as exc:
                result.errors.append(str(exc))

    # Collapse duplicate findings across scan lines into a unified set.
    from .dedup import dedupe
    from .planner import plan_followups
    removed = dedupe(result)

    # Adaptive planner: propose follow-up checks from what was discovered.
    plan = [p.to_dict() for p in plan_followups(result)]

    meta = {"scope": args.scope, "client": args.client, "planned_followups": plan}
    formats = [f.strip() for f in args.formats.split(",") if f.strip()]
    written = _write_formats(result, formats, args.out_prefix, meta)

    print(f"findings: {len(result.findings)}  merged: {removed}  errors: {len(result.errors)}")
    if plan:
        print(f"planned follow-ups: {len(plan)} (see report meta)")
    for path in written:
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
