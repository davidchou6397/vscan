"""Anonymous usage-telemetry store and aggregator.

Receives one de-identified record per client run and aggregates:
  - total distinct installs (by anonymous install_id)
  - active installs in the last 30 days
  - breakdown by region (country code) and by app version

Privacy: records carry no raw MAC/serial, no username, no file or behaviour
data — only what the client discloses in its EULA. install_id is an anonymous
GUID; hwid is already a one-way hash. Thread-safe, JSON-persisted so counts
survive restarts. Swap for a real datastore in production.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import Counter

_WINDOW_30D = 30 * 24 * 3600


class TelemetryStore:
    def __init__(self, path: str | None = None):
        self._lock = threading.Lock()
        self._path = path
        # install_id -> {region, version, os, first_seen, last_seen, runs}
        self._installs: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if self._path and os.path.exists(self._path):
            try:
                with open(self._path, encoding="utf-8") as fh:
                    self._installs = json.load(fh)
            except (OSError, json.JSONDecodeError):
                self._installs = {}

    def _save(self) -> None:
        if not self._path:
            return
        try:
            tmp = self._path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self._installs, fh)
            os.replace(tmp, self._path)
        except OSError:
            pass

    def ingest(self, rec: dict) -> bool:
        """Record one run. Returns False if the payload is unusable."""
        install_id = str(rec.get("install_id") or "").strip()
        if not install_id or len(install_id) > 64:
            return False
        now = time.time()
        region = str(rec.get("region") or "??")[:8]
        version = str(rec.get("app_version") or "?")[:24]
        os_str = str(rec.get("os") or "?")[:80]
        with self._lock:
            cur = self._installs.get(install_id)
            if cur is None:
                self._installs[install_id] = {
                    "region": region, "version": version, "os": os_str,
                    "first_seen": now, "last_seen": now, "runs": 1,
                }
            else:
                cur.update(region=region, version=version, os=os_str, last_seen=now)
                cur["runs"] = int(cur.get("runs", 0)) + 1
            self._save()
        return True

    def stats(self) -> dict:
        now = time.time()
        with self._lock:
            total = len(self._installs)
            active = 0
            by_region: Counter = Counter()
            by_version: Counter = Counter()
            total_runs = 0
            for v in self._installs.values():
                by_region[v.get("region", "??")] += 1
                by_version[v.get("version", "?")] += 1
                total_runs += int(v.get("runs", 0))
                if now - float(v.get("last_seen", 0)) <= _WINDOW_30D:
                    active += 1
        return {
            "total_installs": total,
            "active_30d": active,
            "total_runs": total_runs,
            "by_region": dict(by_region.most_common()),
            "by_version": dict(by_version.most_common()),
        }
