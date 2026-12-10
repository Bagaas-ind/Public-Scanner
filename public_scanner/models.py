"""Shared result models."""

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass
class Finding:
    category: str
    title: str
    severity: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    target: str
    mode: str
    started_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    completed_at: str | None = None
    modules: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "mode": self.mode,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "modules": self.modules,
            "data": self.data,
            "findings": [asdict(item) for item in self.findings],
            "errors": self.errors,
        }
