"""Calculate a conservative additive integrity score from scanner findings."""

from __future__ import annotations

from dataclasses import dataclass

from core.models import Finding

TRUSTED_SIGNERS = {
    "microsoft corporation",
    "google llc",
    "google inc.",
    "mozilla corporation",
}

CATEGORY_MULTIPLIERS = {
    "environment": 1.0,
    "window": 1.0,
    "process": 1.0,
    "browser": 0.75,
    "network": 0.5,
    "audio": 0.5,
    "device": 0.25,
    "correlation": 1.0,
}


@dataclass(frozen=True)
class ScoreResult:
    """Represent a bounded score with the contributing risk points."""

    integrity_score: int
    risk_points: int


def calculate_integrity_score(findings: list[Finding]) -> ScoreResult:
    """Subtract weighted additive evidence from 100; never infer guilt from one signal."""
    contributions: dict[tuple[str, str], float] = {}
    for index, finding in enumerate(findings):
        severity = max(0, min(25, finding.severity))
        signer = str(
            finding.evidence.get("signer")
            or finding.evidence.get("publisher")
            or ""
        ).strip().lower()
        if signer in TRUSTED_SIGNERS:
            severity = min(severity, 1)
        if finding.evidence.get("signature_trusted") is True:
            severity = min(severity, 1)
        weight = severity * CATEGORY_MULTIPLIERS.get(finding.category, 1.0)
        # Repeated sockets/modules from the same entity should not overwhelm
        # independent signal categories or turn ordinary connection volume into a verdict.
        if finding.pid is not None:
            identity = ("pid", str(finding.pid))
        elif finding.profile:
            identity = ("profile", finding.profile)
        else:
            identity = ("finding", str(index))
        key = (identity[0] + ":" + identity[1], finding.category)
        contributions[key] = max(contributions.get(key, 0.0), weight)
    points = sum(contributions.values())
    risk_points = min(100, round(points))
    return ScoreResult(integrity_score=max(0, 100 - risk_points), risk_points=risk_points)
