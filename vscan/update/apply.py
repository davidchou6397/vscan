"""Apply an approved update: run tests, then rebuild — only with explicit
human approval.

This is the gate between "a proposal exists" and "the system changes". It
refuses unless `approved=True`, runs the configured test command FIRST and
aborts the rebuild if tests fail, and returns a full log. There is no automatic
path from monitor/proposer to here — a human must review the proposal and pass
approval, by design.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass


class NotApproved(Exception):
    pass


@dataclass
class StepResult:
    label: str
    command: str
    returncode: int
    output: str


def apply_update(
    approved: bool,
    test_cmd: str | None = None,
    build_cmd: str | None = None,
    timeout: int = 1800,
) -> tuple[bool, list[StepResult]]:
    """Run tests then build, only if approved. Returns (success, step logs).

    Tests run first; if they fail, the build is NOT run. Both commands come
    from the operator's config, never from upstream or the LLM."""
    if not approved:
        raise NotApproved("未經人工核准，拒絕套用與 rebuild。請先審閱提案並明確核准。")

    results: list[StepResult] = []
    for label, cmd in (("test", test_cmd), ("build", build_cmd)):
        if not cmd:
            continue
        try:
            p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                               timeout=timeout)
            out = (p.stdout + p.stderr)[-4000:]
            results.append(StepResult(label, cmd, p.returncode, out))
            if p.returncode != 0:
                return False, results  # abort: tests/build failed
        except subprocess.TimeoutExpired:
            results.append(StepResult(label, cmd, -1, "逾時"))
            return False, results

    return True, results
