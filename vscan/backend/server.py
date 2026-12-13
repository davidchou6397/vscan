"""Backend HTTP server (skeleton).

Agent endpoints (outbound-initiated by the probe) + operator endpoints (queue
jobs, read reports, review/sign-off). Stdlib HTTP server to stay
dependency-free; in production run behind HTTPS (GCP LB / apphub.center) and
port this routing to FastAPI/Flask with a real datastore.

Multi-tenant:
  - enroll tokens map to a tenant; the agent's claimed tenant is ignored
  - operator keys map to a tenant; every operator action is tenant-scoped

Endpoints:
  POST /agent/enroll                 {enroll_token, agent_name} -> {agent_id, agent_token}
  GET  /agent/jobs                   (Bearer agent_token) -> {jobs:[...]}
  POST /agent/results                (Bearer agent_token) {job_id, report} -> {ok}
  POST /jobs                         (X-Operator-Key) {agent_id, targets, scope} -> {job_id}
  GET  /jobs                         (X-Operator-Key) -> {jobs:[...]}  # this tenant only
  GET  /jobs/<id>                    (X-Operator-Key) -> {status, report(reviewed)}
  POST /jobs/<id>/disposition        (X-Operator-Key) {finding_id, status, reviewer, note}
  POST /jobs/<id>/signoff            (X-Operator-Key) {reviewer, decision, note}
"""
from __future__ import annotations

import json
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .store import Store, TenantError
from .telemetry_store import TelemetryStore
from ..review import apply_review


def _lookup_tenant(mapping: dict[str, str], presented: str) -> str | None:
    """Constant-time lookup of a tenant by secret, without early-exit leaks."""
    found = None
    for secret, tenant in mapping.items():
        if hmac.compare_digest(secret, presented or ""):
            found = tenant
    return found


def make_handler(store: Store, enroll_tokens: dict[str, str],
                 operator_keys: dict[str, str],
                 telemetry: TelemetryStore | None = None):
    telemetry = telemetry or TelemetryStore()
    class Handler(BaseHTTPRequestHandler):
        server_version = "VScanBackend/0.2"

        def _json(self, code: int, obj: dict) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length", 0))
            if not length:
                return {}
            try:
                return json.loads(self.rfile.read(length).decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                return {}

        def _bearer(self) -> str | None:
            auth = self.headers.get("Authorization", "")
            return auth[7:] if auth.startswith("Bearer ") else None

        def _operator_tenant(self) -> str | None:
            return _lookup_tenant(operator_keys, self.headers.get("X-Operator-Key", ""))

        def log_message(self, *args):
            pass

        # -- routing --
        def do_POST(self):
            if self.path == "/telemetry" or self.path == "/api/telemetry":
                return self._telemetry()
            if self.path == "/agent/enroll":
                return self._enroll()
            if self.path == "/agent/results":
                return self._results()
            if self.path == "/jobs":
                return self._create_job()
            if self.path.endswith("/disposition"):
                return self._disposition(self._job_id_from(self.path, "/disposition"))
            if self.path.endswith("/signoff"):
                return self._signoff(self._job_id_from(self.path, "/signoff"))
            self._json(404, {"error": "not found"})

        def do_GET(self):
            if self.path == "/stats" or self.path == "/api/stats":
                return self._stats()
            if self.path == "/agent/jobs":
                return self._poll_jobs()
            if self.path == "/jobs":
                return self._list_jobs()
            if self.path.startswith("/jobs/"):
                return self._get_job(self.path[len("/jobs/"):])
            self._json(404, {"error": "not found"})

        @staticmethod
        def _job_id_from(path: str, suffix: str) -> str:
            return path[len("/jobs/"):-len(suffix)]

        # -- telemetry (public ingest; stats is operator-gated) --
        def _telemetry(self):
            # Anonymous usage ping. No auth: the record is de-identified.
            # Production: add rate limiting / basic abuse protection at the LB.
            ok = telemetry.ingest(self._body())
            self._json(200 if ok else 400, {"ok": ok})

        def _stats(self):
            # Aggregated counts are not public — require a valid operator key.
            if not self._operator_tenant():
                return self._json(401, {"error": "unauthorized"})
            self._json(200, telemetry.stats())

        # -- agent endpoints --
        def _enroll(self):
            data = self._body()
            tenant = _lookup_tenant(enroll_tokens, str(data.get("enroll_token", "")))
            if not tenant:
                return self._json(401, {"error": "invalid enroll token"})
            agent = store.enroll(name=data.get("agent_name", "agent"), tenant=tenant)
            self._json(200, {"agent_id": agent.agent_id, "agent_token": agent.token})

        def _poll_jobs(self):
            agent_id = store.authenticate(self._bearer())
            if not agent_id:
                return self._json(401, {"error": "unauthorized"})
            jobs = store.next_jobs(agent_id)
            self._json(200, {"jobs": [
                {"job_id": j.job_id, "targets": j.targets, "scope": j.scope,
                 "options": j.options} for j in jobs
            ]})

        def _results(self):
            agent_id = store.authenticate(self._bearer())
            if not agent_id:
                return self._json(401, {"error": "unauthorized"})
            data = self._body()
            ok = store.submit_result(agent_id, data.get("job_id", ""), data.get("report", {}))
            self._json(200 if ok else 400, {"ok": ok})

        # -- operator endpoints (tenant-scoped) --
        def _create_job(self):
            tenant = self._operator_tenant()
            if not tenant:
                return self._json(401, {"error": "unauthorized"})
            data = self._body()
            try:
                job = store.create_job(
                    agent_id=data.get("agent_id", ""), tenant=tenant,
                    targets=data.get("targets", []), scope=data.get("scope", []),
                    options=data.get("options", {}),
                )
            except KeyError:
                return self._json(404, {"error": "unknown agent"})
            except TenantError:
                return self._json(403, {"error": "agent belongs to another tenant"})
            self._json(200, {"job_id": job.job_id})

        def _list_jobs(self):
            tenant = self._operator_tenant()
            if not tenant:
                return self._json(401, {"error": "unauthorized"})
            self._json(200, {"jobs": [
                {"job_id": j.job_id, "agent_id": j.agent_id, "status": j.status,
                 "created": j.created} for j in store.list_jobs(tenant)
            ]})

        def _get_job(self, job_id: str):
            tenant = self._operator_tenant()
            if not tenant:
                return self._json(401, {"error": "unauthorized"})
            try:
                job = store.get_job(job_id, tenant)
            except KeyError:
                return self._json(404, {"error": "unknown job"})
            except TenantError:
                return self._json(403, {"error": "forbidden"})
            report = job.report
            if report is not None:
                report = apply_review(report, job.dispositions, job.signoff)
            self._json(200, {"status": job.status, "report": report})

        def _disposition(self, job_id: str):
            tenant = self._operator_tenant()
            if not tenant:
                return self._json(401, {"error": "unauthorized"})
            data = self._body()
            try:
                store.set_disposition(
                    job_id, tenant, data.get("finding_id", ""),
                    data.get("status", "open"), data.get("reviewer", ""),
                    data.get("note", ""),
                )
            except KeyError:
                return self._json(404, {"error": "unknown job"})
            except TenantError:
                return self._json(403, {"error": "forbidden"})
            self._json(200, {"ok": True})

        def _signoff(self, job_id: str):
            tenant = self._operator_tenant()
            if not tenant:
                return self._json(401, {"error": "unauthorized"})
            data = self._body()
            try:
                store.sign_off(
                    job_id, tenant, data.get("reviewer", ""),
                    data.get("decision", "approved"), data.get("note", ""),
                )
            except KeyError:
                return self._json(404, {"error": "unknown job"})
            except TenantError:
                return self._json(403, {"error": "forbidden"})
            self._json(200, {"ok": True})

    return Handler


def _as_token_map(value, default_tenant="default") -> dict[str, str]:
    """Accept either a plain secret string or a {secret: tenant} dict."""
    if isinstance(value, dict):
        return value
    return {value: default_tenant}


def serve(host: str = "0.0.0.0", port: int = 8787,
          enroll_token="change-me", operator_key="change-me",
          store: Store | None = None,
          telemetry_path: str | None = None) -> ThreadingHTTPServer:
    store = store or Store()
    telemetry = TelemetryStore(telemetry_path)
    handler = make_handler(store, _as_token_map(enroll_token),
                           _as_token_map(operator_key), telemetry)
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.vscan_store = store
    httpd.vscan_telemetry = telemetry
    return httpd


if __name__ == "__main__":
    import argparse, os
    p = argparse.ArgumentParser(description="VScan backend (skeleton)")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--enroll-token", default=os.environ.get("VSCAN_ENROLL_TOKEN", "change-me"))
    p.add_argument("--operator-key", default=os.environ.get("VSCAN_OPERATOR_KEY", "change-me"))
    p.add_argument("--telemetry-path", default=os.environ.get("VSCAN_TELEMETRY_PATH", "telemetry.json"))
    args = p.parse_args()
    srv = serve(args.host, args.port, args.enroll_token, args.operator_key,
                telemetry_path=args.telemetry_path)
    print(f"VScan backend on {args.host}:{args.port}")
    srv.serve_forever()
