"""Update subsystem tests (stdlib only; GitHub API mocked, no network)."""
from vscan.update.monitor import GitHubMonitor
from vscan.update.proposer import UpdateProposer
from vscan.update.llm import LlmClient
from vscan.update.apply import apply_update, NotApproved


def _fake_get(path):
    if "commits" in path:
        return [{"sha": "abc123def456",
                 "commit": {"message": "feat: x\nbody", "author": {"date": "2026-12-13T00:00:00Z"}},
                 "html_url": "http://x"}]
    raise Exception("no release")


def test_monitor_state_tracks_seen():
    m = GitHubMonitor(state_path=None)
    m._get = _fake_get
    first = m.check("owner/repo")
    assert any(u.kind == "commit" and u.ref == "abc123def4" for u in first)
    second = m.check("owner/repo")  # same sha stored → no new commit
    assert not any(u.kind == "commit" for u in second)


def test_proposer_pending_without_llm():
    m = GitHubMonitor()
    m._get = _fake_get
    prop = UpdateProposer(m, LlmClient()).propose("owner/repo")
    assert prop is not None
    assert prop.status == "pending_approval" and prop.approved is False


def test_apply_requires_approval():
    try:
        apply_update(approved=False, test_cmd="true")
        assert False
    except NotApproved:
        pass


def test_apply_runs_and_aborts_on_test_failure():
    ok, steps = apply_update(approved=True, test_cmd="true", build_cmd="true")
    assert ok and [s.label for s in steps] == ["test", "build"]
    ok2, steps2 = apply_update(approved=True, test_cmd="false", build_cmd="true")
    assert ok2 is False and [s.label for s in steps2] == ["test"]  # build never ran


# --- telemetry store ---
def test_telemetry_counts_and_regions(tmp_path):
    from vscan.backend.telemetry_store import TelemetryStore
    s = TelemetryStore(str(tmp_path / "t.json"))
    assert s.ingest({"install_id": "a", "region": "TW", "app_version": "0.2.0"})
    assert s.ingest({"install_id": "a", "region": "TW", "app_version": "0.2.0"})
    assert s.ingest({"install_id": "b", "region": "US", "app_version": "0.2.1"})
    assert not s.ingest({"install_id": "", "region": "TW"})
    st = s.stats()
    assert st["total_installs"] == 2
    assert st["active_30d"] == 2
    assert st["total_runs"] == 3
    assert st["by_region"] == {"TW": 1, "US": 1}


def test_telemetry_persists(tmp_path):
    from vscan.backend.telemetry_store import TelemetryStore
    p = str(tmp_path / "t.json")
    TelemetryStore(p).ingest({"install_id": "x", "region": "JP", "app_version": "0.2.0"})
    assert TelemetryStore(p).stats()["total_installs"] == 1
