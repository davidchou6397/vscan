"""Upstream update monitor.

Watches GitHub repos (e.g. the ARTEX reference project and VScan's own repo) for
new commits or releases, by calling the public GitHub API at runtime. It only
READS — it detects that something changed and records what was last seen. It
never pulls, applies, or rebuilds anything on its own; that is the proposer +
human-approval + apply steps, deliberately separate.
"""
from __future__ import annotations

import json
import os
import urllib.request
import urllib.error
from dataclasses import dataclass

GITHUB_API = "https://api.github.com"


@dataclass
class Update:
    repo: str
    kind: str     # "commit" | "release" | "error"
    ref: str      # short sha or tag
    title: str
    date: str
    url: str

    def to_dict(self) -> dict:
        return self.__dict__


class GitHubMonitor:
    def __init__(self, state_path: str | None = None, token: str | None = None,
                 timeout: int = 25):
        self.state_path = state_path
        self.token = token or os.environ.get("GITHUB_TOKEN")
        self.timeout = timeout
        self.state: dict = self._load()

    def _load(self) -> dict:
        if self.state_path and os.path.exists(self.state_path):
            try:
                with open(self.state_path, encoding="utf-8") as fh:
                    return json.load(fh)
            except Exception:
                return {}
        return {}

    def _save(self) -> None:
        if not self.state_path:
            return
        try:
            with open(self.state_path, "w", encoding="utf-8") as fh:
                json.dump(self.state, fh, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _get(self, path: str):
        req = urllib.request.Request(GITHUB_API + path, headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "VScan-UpdateMonitor/0.1",
            **({"Authorization": f"Bearer {self.token}"} if self.token else {}),
        })
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read().decode("utf-8"))

    def check(self, repo: str) -> list[Update]:
        """Return updates for `repo` not seen before; update stored state."""
        updates: list[Update] = []
        prev = dict(self.state.get(repo, {}))

        # latest commit
        try:
            commits = self._get(f"/repos/{repo}/commits?per_page=1")
            if isinstance(commits, list) and commits:
                c = commits[0]
                sha = c["sha"]
                if sha != prev.get("last_sha"):
                    updates.append(Update(
                        repo, "commit", sha[:10],
                        c["commit"]["message"].splitlines()[0][:100],
                        c["commit"]["author"]["date"], c.get("html_url", "")))
                prev["last_sha"] = sha
        except Exception as exc:
            updates.append(Update(repo, "error", "", f"commit 檢查失敗：{exc}", "", ""))

        # latest release (absent is fine)
        try:
            rel = self._get(f"/repos/{repo}/releases/latest")
            tag = rel.get("tag_name")
            if tag and tag != prev.get("last_release"):
                updates.append(Update(
                    repo, "release", tag, rel.get("name") or tag,
                    rel.get("published_at", ""), rel.get("html_url", "")))
                prev["last_release"] = tag
        except Exception:
            pass

        self.state[repo] = prev
        self._save()
        return updates
