"""Pluggable LLM client for summarizing upstream changes.

Two backends, configured by env or constructor — use whichever strong open
model you prefer:
  - "openai"  : any OpenAI-compatible HTTP endpoint (a hosted open model, or a
                provider). Needs base_url + model, optional api_key.
  - "ollama"  : a LOCAL model served by Ollama (base_url like
                http://localhost:11434), needs model.

Env: VSCAN_LLM_BACKEND, VSCAN_LLM_BASEURL, VSCAN_LLM_APIKEY, VSCAN_LLM_MODEL.

The client only READS upstream text and returns a summary/proposal string. It
has no ability to change code — it informs the human-reviewed proposal. If it
is unconfigured or unreachable, summarize() returns None and the pipeline falls
back to a plain changelog.
"""
from __future__ import annotations

import json
import os
import urllib.request


class LlmClient:
    def __init__(self, backend: str | None = None, base_url: str | None = None,
                 api_key: str | None = None, model: str | None = None,
                 timeout: int = 90):
        self.backend = backend or os.environ.get("VSCAN_LLM_BACKEND")
        self.base_url = base_url or os.environ.get("VSCAN_LLM_BASEURL")
        self.api_key = api_key or os.environ.get("VSCAN_LLM_APIKEY")
        self.model = model or os.environ.get("VSCAN_LLM_MODEL")
        self.timeout = timeout

    def available(self) -> bool:
        return bool(self.backend and self.base_url and self.model)

    def summarize(self, system: str, user: str) -> str | None:
        if not self.available():
            return None
        try:
            if self.backend == "ollama":
                return self._ollama(system, user)
            return self._openai(system, user)
        except Exception:
            return None

    def _post(self, path: str, body: dict, auth: bool) -> dict:
        data = json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if auth and self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(self.base_url.rstrip("/") + path,
                                     data=data, headers=headers)
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read().decode("utf-8"))

    def _openai(self, system: str, user: str) -> str:
        d = self._post("/chat/completions", {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "temperature": 0.2,
        }, auth=True)
        return d["choices"][0]["message"]["content"]

    def _ollama(self, system: str, user: str) -> str:
        d = self._post("/api/chat", {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "stream": False,
        }, auth=False)
        return d["message"]["content"]
