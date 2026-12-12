"""Shared, JSON-serializable scanner data models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class Finding:
    """Represent one auditable observation and its limited evidence."""

    category: str
    title: str
    detail: str
    severity: int = 0
    pid: int | None = None
    profile: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    recommendation: str = (
        "If you do not recognize this item, ask your exam support team how to resolve it."
    )

    def to_dict(self) -> dict[str, Any]:
        """Return this finding as a JSON-compatible dictionary."""
        return asdict(self)


@dataclass
class ScanReport:
    """Collect findings, scan warnings, and a normalized integrity score."""

    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    integrity_score: int = 100

    def add(self, finding: Finding) -> None:
        """Append a finding to this report."""
        self.findings.append(finding)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation of this report."""
        return {
            "started_at": self.started_at,
            "integrity_score": self.integrity_score,
            "warnings": list(self.warnings),
            "findings": [item.to_dict() for item in self.findings],
        }
