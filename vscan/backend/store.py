"""Backend state store — tenants, agents, job queue, results, review state.

In-memory and thread-safe for the skeleton. Swap for a real datastore
(Postgres on the GCP VM, Firestore, etc.) in production — the method surface is
intentionally small so it is easy to back with a DB.

Multi-tenant isolation:
  - every agent belongs to a tenant (derived from the enroll token, NOT from
    anything the agent asserts)
  - jobs inherit their agent's tenant
  - all operator reads/writes are checked against the caller's tenant; a tenant
    can never see or touch another tenant's agents, jobs, or reports
"""
from __future__ import annotations

import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field


@dataclass
class Agent:
    agent_id: str
    token: str
    name: str
    tenant: str
    created: float = field(default_factory=time.time)
    last_seen: float | None = None


@dataclass
class JobRecord:
    job_id: str
    agent_id: str
    tenant: str
    targets: list
    scope: list
    options: dict
    status: str = "pending"      # pending -> dispatched -> done
    created: float = field(default_factory=time.time)
    report: dict | None = None
    # review state
    dispositions: dict = field(default_factory=dict)   # finding_id -> dict
    signoff: dict | None = None                         # {reviewer, decision, note, ts}


class TenantError(PermissionError):
    """Raised on a cross-tenant access attempt."""


class Store:
    def __init__(self):
        self._lock = threading.RLock()
        self._agents: dict[str, Agent] = {}
        self._token_index: dict[str, str] = {}   # agent token -> agent_id
        self._jobs: dict[str, JobRecord] = {}

    # --- agents ----------------------------------------------------------
    def enroll(self, name: str, tenant: str) -> Agent:
        with self._lock:
            agent = Agent(
                agent_id="agt_" + secrets.token_hex(8),
                token=secrets.token_urlsafe(32),
                name=name, tenant=tenant,
            )
            self._agents[agent.agent_id] = agent
            self._token_index[agent.token] = agent.agent_id
            return agent

    def authenticate(self, token: str | None) -> str | None:
        if not token:
            return None
        with self._lock:
            for known, agent_id in self._token_index.items():
                if hmac.compare_digest(known, token):
                    self._agents[agent_id].last_seen = time.time()
                    return agent_id
        return None

    def agent_tenant(self, agent_id: str) -> str | None:
        with self._lock:
            a = self._agents.get(agent_id)
            return a.tenant if a else None

    def agent_in_tenant(self, agent_id: str, tenant: str) -> bool:
        return self.agent_tenant(agent_id) == tenant

    # --- jobs ------------------------------------------------------------
    def create_job(self, agent_id: str, tenant: str, targets: list, scope: list,
                   options: dict | None = None) -> JobRecord:
        with self._lock:
            agent = self._agents.get(agent_id)
            if not agent:
                raise KeyError("unknown agent")
            if agent.tenant != tenant:
                raise TenantError("agent belongs to another tenant")
            job = JobRecord(
                job_id="job_" + secrets.token_hex(8),
                agent_id=agent_id, tenant=tenant, targets=targets, scope=scope,
                options=options or {},
            )
            self._jobs[job.job_id] = job
            return job

    def next_jobs(self, agent_id: str, limit: int = 10) -> list[JobRecord]:
        with self._lock:
            out = []
            for job in self._jobs.values():
                if job.agent_id == agent_id and job.status == "pending":
                    job.status = "dispatched"
                    out.append(job)
                    if len(out) >= limit:
                        break
            return out

    def submit_result(self, agent_id: str, job_id: str, report: dict) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or job.agent_id != agent_id:   # agent can only write its own
                return False
            job.report = report
            job.status = "done"
            return True

    def get_job(self, job_id: str, tenant: str) -> JobRecord:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                raise KeyError("unknown job")
            if job.tenant != tenant:
                raise TenantError("job belongs to another tenant")
            return job

    def list_jobs(self, tenant: str) -> list[JobRecord]:
        with self._lock:
            return [j for j in self._jobs.values() if j.tenant == tenant]

    # --- review ----------------------------------------------------------
    def set_disposition(self, job_id: str, tenant: str, finding_id: str,
                        status: str, reviewer: str, note: str = "") -> bool:
        with self._lock:
            job = self.get_job(job_id, tenant)
            job.dispositions[finding_id] = {
                "status": status, "reviewer": reviewer, "note": note, "ts": time.time(),
            }
            return True

    def sign_off(self, job_id: str, tenant: str, reviewer: str,
                 decision: str, note: str = "") -> bool:
        with self._lock:
            job = self.get_job(job_id, tenant)
            job.signoff = {
                "reviewer": reviewer, "decision": decision, "note": note, "ts": time.time(),
            }
            return True
