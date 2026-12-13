"""Shared schemas for agent <-> backend communication.

All messages are JSON. The agent only ever makes outbound requests:
    POST /agent/enroll     once, to obtain an agent token
    GET  /agent/jobs       poll for pending jobs (outbound)
    POST /agent/results    return a completed job's report (outbound)

So the client's internal network needs no inbound firewall opening — every
connection originates from inside.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class JobTarget:
    host: str
    port: int | None = None
    scheme: str | None = None

    @staticmethod
    def from_dict(d: dict) -> "JobTarget":
        return JobTarget(host=d["host"], port=d.get("port"), scheme=d.get("scheme"))


@dataclass
class Job:
    """A scan job dispatched to an agent. Scope travels with the job so the
    agent can enforce authorization locally as well."""
    job_id: str
    targets: list[JobTarget] = field(default_factory=list)
    scope: list[str] = field(default_factory=list)
    options: dict = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d

    @staticmethod
    def from_dict(d: dict) -> "Job":
        return Job(
            job_id=d["job_id"],
            targets=[JobTarget.from_dict(t) for t in d.get("targets", [])],
            scope=list(d.get("scope", [])),
            options=dict(d.get("options", {})),
        )


# Wire helpers -----------------------------------------------------------
def enroll_request(enroll_token: str, agent_name: str, tenant: str) -> dict:
    return {"enroll_token": enroll_token, "agent_name": agent_name, "tenant": tenant}


def result_envelope(job_id: str, report: dict) -> dict:
    return {"job_id": job_id, "report": report}
