"""Vulnerability / threat-intel feeds — NVD 2.0 ingestion + local cache.

This is the "combine 0-day the right way" piece. You cannot download unknown
0-days, but you CAN ingest newly disclosed CVEs (N-day) from NVD and match them
against discovered services the moment they are published — catching targets in
the pre-patch window.

Flow:
    feed = VulnFeed(cache_path="nvd_cache.json", api_key="...")
    feed.refresh_from_nvd(days=7)      # incremental: last 7 days of changes
    feed.load_cache()                  # or just load what was fetched before
    feed.match("openssh", "7.4")       # -> [CVE entries affecting 7.4]

Design notes:
  - stdlib only (urllib) so the scanner core stays dependency-free
  - honours NVD rate limits (5 req/30s anon, 50 req/30s with API key)
  - paginates (resultsPerPage up to 2000) and retries transient 403/503/429
  - parses CPE configurations into version-range constraints for accurate
    matching (not naive prefix matching)
"""
from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
import urllib.error

from . import version as _ver

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000  # NVD maximum

# Small offline example set so the pipeline runs with no cache / no network.
_EXAMPLE = {
    "openssh": [{
        "id": "CVE-EXAMPLE-0001", "vendor": "openbsd", "product": "openssh",
        "severity": "HIGH", "cvss": 7.5,
        "summary": "示範資料：此版本區間存在已公開的遠端風險，請升級。",
        "constraints": [{"start": "7.0", "start_inclusive": True,
                         "end": "7.9", "end_inclusive": True}],
    }],
    "nginx": [{
        "id": "CVE-EXAMPLE-0002", "vendor": "f5", "product": "nginx",
        "severity": "MEDIUM", "cvss": 5.3,
        "summary": "示範資料：舊版本存在資訊洩漏風險。",
        "constraints": [{"end": "1.20.0", "end_inclusive": False}],
    }],
}


class VulnFeed:
    def __init__(
        self,
        data: dict | None = None,
        cache_path: str | None = None,
        api_key: str | None = None,
        nvd_url: str = NVD_URL,
    ):
        self.cache_path = cache_path
        self.api_key = api_key or os.environ.get("NVD_API_KEY")
        self.nvd_url = nvd_url
        if data is not None:
            self.data = data
        elif cache_path and os.path.exists(cache_path):
            self.data = self._read_cache(cache_path)
        else:
            self.data = _EXAMPLE

    # --- matching --------------------------------------------------------
    def match(self, product: str, version: str, vendor: str | None = None) -> list[dict]:
        """Return CVE entries whose CPE constraints cover `version`.

        When `vendor` is given, entries are filtered to that CPE vendor, which
        disambiguates products that share a name across vendors."""
        hits = []
        for entry in self.data.get(product.lower(), []):
            if vendor and entry.get("vendor") and entry["vendor"] != vendor.lower():
                continue
            if self._entry_matches(entry, version):
                hits.append(entry)
        return hits

    @staticmethod
    def _entry_matches(entry: dict, version: str) -> bool:
        for c in entry.get("constraints", []):
            if _ver.in_range(
                version,
                start=c.get("start"), start_inclusive=c.get("start_inclusive", False),
                end=c.get("end"), end_inclusive=c.get("end_inclusive", False),
                exact=c.get("exact"),
            ):
                return True
        return False

    # --- cache -----------------------------------------------------------
    @staticmethod
    def _read_cache(path: str) -> dict:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    def load_cache(self, path: str | None = None) -> int:
        path = path or self.cache_path
        self.data = self._read_cache(path)
        return sum(len(v) for v in self.data.values())

    def save_cache(self, path: str | None = None) -> str:
        path = path or self.cache_path
        if not path:
            raise ValueError("no cache_path set")
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, ensure_ascii=False)
        os.replace(tmp, path)
        return path

    # --- live ingestion --------------------------------------------------
    def refresh_from_nvd(
        self,
        days: int | None = None,
        keyword: str | None = None,
        max_pages: int | None = None,
        merge: bool = True,
    ) -> int:
        """Fetch CVEs from NVD and (re)build the product index.

        days    : only CVEs modified in the last N days (incremental update;
                  NVD caps lastMod window at 120 days).
        keyword : restrict to a keyword (e.g. 'openssh') for a scoped pull.
        max_pages: safety cap on pagination.
        merge   : merge into existing data (True) or replace it (False).

        Returns the number of CVE entries now indexed.
        """
        index: dict[str, list[dict]] = {} if not merge else {
            k: list(v) for k, v in self.data.items()
            if not any(e["id"].startswith("CVE-EXAMPLE") for e in v)
        }

        base_params: dict[str, str] = {}
        if days:
            end = time.gmtime()
            start = time.gmtime(time.time() - days * 86400)
            fmt = "%Y-%m-%dT%H:%M:%S.000"
            base_params["lastModStartDate"] = time.strftime(fmt, start)
            base_params["lastModEndDate"] = time.strftime(fmt, end)
        if keyword:
            base_params["keywordSearch"] = keyword

        start_index = 0
        pages = 0
        total = None
        while True:
            params = dict(base_params, resultsPerPage=str(PAGE_SIZE),
                          startIndex=str(start_index))
            payload = self._get(params)
            total = payload.get("totalResults", 0)
            vulns = payload.get("vulnerabilities", [])
            for item in vulns:
                entry = self._parse_cve(item.get("cve", {}))
                for product_key, normalized in entry:
                    index.setdefault(product_key, []).append(normalized)

            start_index += PAGE_SIZE
            pages += 1
            if start_index >= total or not vulns:
                break
            if max_pages and pages >= max_pages:
                break
            self._respect_rate_limit()

        self.data = index
        if self.cache_path:
            self.save_cache()
        return sum(len(v) for v in index.values())

    # --- NVD HTTP + parsing ---------------------------------------------
    def _get(self, params: dict, retries: int = 4) -> dict:
        url = self.nvd_url + "?" + urllib.parse.urlencode(params)
        headers = {"User-Agent": "VScan/0.1"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        delay = 6.0
        last_err: Exception | None = None
        for _ in range(retries):
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=60) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                last_err = e
                if e.code in (403, 429, 503):  # throttled / transient
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise
            except (urllib.error.URLError, TimeoutError) as e:
                last_err = e
                time.sleep(delay)
                delay *= 2
        raise RuntimeError(f"NVD request failed: {last_err}")

    def _respect_rate_limit(self) -> None:
        # Anon: 5 req / 30s -> ~6s each. With key: 50 / 30s -> ~0.6s each.
        time.sleep(0.7 if self.api_key else 6.5)

    @staticmethod
    def _parse_cve(cve: dict) -> list[tuple[str, dict]]:
        """Turn one NVD CVE object into (product_key, normalized_entry) pairs,
        one per distinct affected product."""
        cve_id = cve.get("id", "")
        summary = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                summary = d.get("value", "")
                break

        severity, cvss = VulnFeed._extract_metrics(cve.get("metrics", {}))

        # Group CPE matches by vendor:product.
        grouped: dict[tuple[str, str], list[dict]] = {}
        for node in VulnFeed._iter_nodes(cve.get("configurations", [])):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parsed = VulnFeed._parse_cpe(m.get("criteria", ""))
                if not parsed:
                    continue
                vendor, product, cpe_version = parsed
                constraint = {
                    "start": m.get("versionStartIncluding") or m.get("versionStartExcluding"),
                    "start_inclusive": "versionStartIncluding" in m,
                    "end": m.get("versionEndIncluding") or m.get("versionEndExcluding"),
                    "end_inclusive": "versionEndIncluding" in m,
                }
                # CPE carried an explicit version (not '*'/'-') and no range.
                if (not constraint["start"] and not constraint["end"]
                        and cpe_version not in ("*", "-", "")):
                    constraint = {"exact": cpe_version}
                if constraint.get("start") or constraint.get("end") or constraint.get("exact"):
                    grouped.setdefault((vendor, product), []).append(constraint)

        out: list[tuple[str, dict]] = []
        for (vendor, product), constraints in grouped.items():
            out.append((product, {
                "id": cve_id, "vendor": vendor, "product": product,
                "severity": severity, "cvss": cvss, "summary": summary,
                "constraints": constraints,
            }))
        return out

    @staticmethod
    def _iter_nodes(configurations) -> list[dict]:
        nodes = []
        for cfg in configurations or []:
            nodes.extend(cfg.get("nodes", []))
        return nodes

    @staticmethod
    def _extract_metrics(metrics: dict) -> tuple[str, float | None]:
        for key in ("cvssMetricV31", "cvssMetricV30"):
            arr = metrics.get(key)
            if arr:
                data = arr[0].get("cvssData", {})
                return data.get("baseSeverity", "MEDIUM").upper(), data.get("baseScore")
        arr = metrics.get("cvssMetricV2")
        if arr:
            sev = arr[0].get("baseSeverity", "MEDIUM").upper()
            return sev, arr[0].get("cvssData", {}).get("baseScore")
        return "MEDIUM", None

    @staticmethod
    def _parse_cpe(criteria: str) -> tuple[str, str, str] | None:
        # cpe:2.3:a:vendor:product:version:update:edition:...
        parts = criteria.split(":")
        if len(parts) < 6 or parts[0] != "cpe":
            return None
        vendor, product, cpe_version = parts[3].lower(), parts[4].lower(), parts[5]
        return vendor, product, cpe_version


def _main() -> int:
    import argparse
    p = argparse.ArgumentParser(description="刷新 NVD 漏洞快取")
    p.add_argument("--days", type=int, help="只抓最近 N 天異動的 CVE（增量）")
    p.add_argument("--keyword", help="限定關鍵字，如 openssh")
    p.add_argument("--max-pages", type=int, help="分頁上限（測試用）")
    p.add_argument("--out", default="nvd_cache.json", help="快取輸出路徑")
    p.add_argument("--api-key", help="NVD API key（或設環境變數 NVD_API_KEY）")
    args = p.parse_args()
    feed = VulnFeed(cache_path=args.out, api_key=args.api_key)
    n = feed.refresh_from_nvd(days=args.days, keyword=args.keyword,
                              max_pages=args.max_pages, merge=False)
    print(f"indexed {n} CVE entries -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
