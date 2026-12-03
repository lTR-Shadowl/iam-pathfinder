"""Core data models for IAM Pathfinder."""

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Statement:
    effect: str
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    conditions: dict[str, Any] = field(default_factory=dict)


@dataclass
class Policy:
    name: str
    statements: list[Statement] = field(default_factory=list)


@dataclass
class Principal:
    id: str
    name: str
    principal_type: str  # "user", "role", "serviceAccount", "group"
    provider: str  # "aws" or "gcp"
    attached_policies: list[str] = field(default_factory=list)
    assume_roles: list[str] = field(default_factory=list)
    trust_statements: list[dict[str, Any]] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    permissions: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    relation: str  # "ASSUMES_ROLE", "HAS_POLICY", "GRANTS_PERMISSION", "HAS_ROLE"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    provider: str
    principal: str
    path: list[str]
    matched_permissions: list[str]
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "provider": self.provider,
            "principal": self.principal,
            "path": self.path,
            "matched_permissions": self.matched_permissions,
            "description": self.description,
            "remediation": self.remediation,
        }


@dataclass
class ScanReport:
    provider: str
    source_file: str
    total_principals: int
    total_edges: int
    findings: list[Finding] = field(default_factory=list)

    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            sev = finding.severity.upper()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "source_file": self.source_file,
            "total_principals": self.total_principals,
            "total_edges": self.total_edges,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }
