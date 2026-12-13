"""Internal scan agent (probe).

Runs inside the client's internal network. It makes only OUTBOUND HTTPS calls to
the backend — enroll once, then poll for jobs and post results — so the client
opens no inbound ports.

For each job it runs the standard VScan scanners locally against the job's
targets (marked INTERNAL), enforcing the authorization scope that travels with
the job, then posts the report back.
"""
from __future__ import annotations

import json
import time
import urllib.request
import urllib.error
from dataclasses import dataclass

from ..core.models import ScanType, Target
from ..core.orchestrator import Orchestrator
from ..scanners.tls_scanner import TLSScanner
from ..scanners.http_headers import HTTPHeaderScanner
from ..scanners.port_scanner import PortScanner
from ..scanners import cve_matcher
from ..report.json_report import build_report
from ..verify.scope import Scope, ScopeError
from . import protocol


@dataclass
class AgentConfig:
    backend_url: str                 # e.g. https://apphub.center/care/vscan-api
    enroll_token: str
    agent_name: str = "internal-probe"
    tenant: str = "default"
    poll_interval: float = 15.0
    request_timeout: float = 30.0


class Agent:
    def __init__(self, config: AgentConfig):
        self.cfg = config
        self.agent_token: str | None = None
        self.agent_id: str | None = None

    # --- HTTP (outbound only) -------------------------------------------
    def _post(self, path: str, body: dict, auth: bool = False) -> dict:
        return self._request("POST", path, body, auth)

    def _get(self, path: str, auth: bool = True) -> dict:
        return self._request("GET", path, None, auth)

    def _request(self, method: str, path: str, body: dict | None, auth: bool) -> dict:
        url = self.cfg.backend_url.rstrip("/") + path
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"}
        if auth and self.agent_token:
            headers["Authorization"] = f"Bearer {self.agent_token}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self.cfg.request_timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    # --- lifecycle -------------------------------------------------------
    def enroll(self) -> None:
        resp = self._post("/agent/enroll", protocol.enroll_request(
            self.cfg.enroll_token, self.cfg.agent_name, self.cfg.tenant))
        self.agent_id = resp["agent_id"]
        self.agent_token = resp["agent_token"]

    def poll_once(self) -> int:
        """Fetch pending jobs, run them, post results. Returns job count."""
        if not self.agent_token:
            raise RuntimeError("agent not enrolled")
        resp = self._get("/agent/jobs")
        jobs = [protocol.Job.from_dict(j) for j in resp.get("jobs", [])]
        for job in jobs:
            report = self._run_job(job)
            self._post("/agent/results", protocol.result_envelope(job.job_id, report), auth=True)
        return len(jobs)

    def run_forever(self, max_cycles: int | None = None) -> None:
        if not self.agent_token:
            self.enroll()
        cycles = 0
        while max_cycles is None or cycles < max_cycles:
            try:
                self.poll_once()
            except (urllib.error.URLError, TimeoutError):
                pass  # backend unreachable; keep trying
            cycles += 1
            time.sleep(self.cfg.poll_interval)

    # --- job execution ---------------------------------------------------
    def _run_job(self, job: protocol.Job) -> dict:
        scope = Scope(job.scope, resolve_hostnames=True)
        targets: list[Target] = []
        errors: list[str] = []
        for jt in job.targets:
            try:
                scope.require(jt.host)  # local enforcement (defense in depth)
            except ScopeError as exc:
                errors.append(str(exc))
                continue
            targets.append(Target(
                host=jt.host, port=jt.port, scheme=jt.scheme,
                scan_type=ScanType.INTERNAL,
            ))

        scanners = [TLSScanner(), HTTPHeaderScanner(), PortScanner()]
        result = Orchestrator(scanners).run(targets)
        result.errors.extend(errors)
        cve_matcher.enrich(result)

        return build_report(result, meta={
            "agent_id": self.agent_id, "job_id": job.job_id,
            "scope": "、".join(job.scope), "source": "internal-agent",
        })
