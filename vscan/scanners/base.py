"""Scanner interface. Every scan module subclasses this."""
from __future__ import annotations

import abc
from collections.abc import Iterable

from ..core.models import Finding, Target


class BaseScanner(abc.ABC):
    name: str = "base"
    #: human-readable description shown in the report methodology section
    description: str = ""

    def applies_to(self, target: Target) -> bool:
        """Override to skip targets a scanner cannot handle."""
        return True

    @abc.abstractmethod
    def scan(self, target: Target) -> Iterable[Finding]:
        """Yield findings for a single target. Must not raise for normal
        'nothing found' cases — just yield nothing."""
        raise NotImplementedError
