"""Runs enabled scanners over a list of targets and collects findings.

Scanners run concurrently (threads) because they are mostly I/O bound. Each
scanner is isolated: an exception in one never aborts the run, it is recorded
as an error on the result.
"""
from __future__ import annotations

import concurrent.futures
import logging

from .models import ScanResult, Target
from ..scanners.base import BaseScanner

log = logging.getLogger("vscan.orchestrator")


class Orchestrator:
    def __init__(self, scanners: list[BaseScanner], max_workers: int = 8):
        self.scanners = scanners
        self.max_workers = max_workers

    def run(self, targets: list[Target]) -> ScanResult:
        result = ScanResult(targets=list(targets))
        jobs = [
            (scanner, target)
            for target in targets
            for scanner in self.scanners
            if scanner.applies_to(target)
        ]

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            future_map = {
                pool.submit(self._safe_scan, scanner, target): (scanner, target)
                for scanner, target in jobs
            }
            for future in concurrent.futures.as_completed(future_map):
                scanner, target = future_map[future]
                try:
                    findings = future.result()
                    for f in findings:
                        result.add(f)
                except Exception as exc:  # pragma: no cover - defensive
                    msg = f"{scanner.name} failed on {target.display()}: {exc}"
                    log.warning(msg)
                    result.errors.append(msg)

        import time
        result.finished_at = time.time()
        return result

    @staticmethod
    def _safe_scan(scanner: BaseScanner, target: Target):
        log.info("running %s on %s", scanner.name, target.display())
        return list(scanner.scan(target))
