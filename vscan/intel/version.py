"""Minimal version comparison for CPE range matching.

Good enough for service-banner fingerprints (e.g. '8.2', '1.18.0', '7.4p1').
For production-grade accuracy use `packaging.version` or a real CPE matcher;
this stdlib-only helper keeps the core dependency-free.
"""
from __future__ import annotations

import re


def parse(v: str) -> tuple[int, ...]:
    """'8.2p1' -> (8, 2, 1). Non-numeric tails become trailing numbers so
    '7.4p1' sorts after '7.4'."""
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums) or (0,)


def _cmp(a: str, b: str) -> int:
    ta, tb = parse(a), parse(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def in_range(
    version: str,
    *,
    start: str | None = None,
    start_inclusive: bool = False,
    end: str | None = None,
    end_inclusive: bool = False,
    exact: str | None = None,
) -> bool:
    """True if `version` satisfies the given CPE constraints.

    - exact: version must equal it (ignoring non-numeric suffix differences)
    - start/end with inclusive flags define an open/closed interval
    - with no constraints at all, returns False (a CPE with no version info
      should be handled by the caller, not treated as 'matches everything')
    """
    if exact is not None:
        return _cmp(version, exact) == 0

    if start is None and end is None:
        return False

    if start is not None:
        c = _cmp(version, start)
        if c < 0 or (c == 0 and not start_inclusive):
            return False
    if end is not None:
        c = _cmp(version, end)
        if c > 0 or (c == 0 and not end_inclusive):
            return False
    return True
