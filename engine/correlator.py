"""Correlate scanner observations by process ID and browser profile."""

from __future__ import annotations

from collections import defaultdict

from core.models import Finding


def correlate_findings(findings: list[Finding]) -> list[Finding]:
    """Append compact correlation findings for entities with cross-category signals."""
    grouped: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.pid is not None:
            grouped[("pid", str(finding.pid))].append(finding)
        if finding.profile:
            grouped[("profile", finding.profile)].append(finding)

    correlations: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for identity, related in grouped.items():
        if identity in seen:
            continue
        seen.add(identity)
        corroborating = [item for item in related if item.severity >= 4]
        categories = sorted({item.category for item in corroborating})
        if len(corroborating) < 2 or len(categories) < 2:
            continue
        label = "process" if identity[0] == "pid" else "browser profile"
        correlations.append(
            Finding(
                category="correlation",
                title=f"Multiple signal categories correlate to one {label}",
                detail=f"{len(corroborating)} higher-confidence observations across "
                f"{', '.join(categories)} "
                f"share {label} {identity[1]}. Correlation is not proof of wrongdoing.",
                severity=5,
                pid=int(identity[1]) if identity[0] == "pid" else None,
                profile=identity[1] if identity[0] == "profile" else None,
                evidence={
                    "categories": categories,
                    "observation_titles": [
                        item.title for item in corroborating[:12]
                    ],
                },
                recommendation="Review the underlying observations together before taking action.",
            )
        )
    return findings + correlations
