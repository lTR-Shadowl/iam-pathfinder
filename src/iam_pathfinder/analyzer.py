"""Rule-based IAM permission and trust path analyzer."""

from pathlib import Path
from typing import Any

import yaml

from .graph import IAMGraph
from .models import Finding, Policy, Principal, ScanReport


DEFAULT_RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "iam_risk_rules.yaml"


def load_rules(rules_path: str | Path | None = None) -> list[dict[str, Any]]:
    path = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
    if not path.exists():
        raise FileNotFoundError(f"Rules file not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        payload = yaml.safe_load(fh) or {}
    return payload.get("rules", [])


def _has_wildcard_resource(principal: Principal, policies: dict[str, Policy]) -> bool:
    for pol_name in principal.attached_policies:
        policy = policies.get(pol_name)
        if not policy:
            continue
        for stmt in policy.statements:
            if stmt.effect.lower() == "allow" and "*" in stmt.resources:
                return True
    return False


def _check_trust_policy(principal: Principal, rule: dict[str, Any]) -> Finding | None:
    if principal.principal_type != "role" or not principal.trust_statements:
        return None

    for stmt in principal.trust_statements:
        if stmt.get("Effect") != "Allow":
            continue
        aws_principals = stmt.get("Principal", {}).get("AWS", [])
        if isinstance(aws_principals, str):
            aws_principals = [aws_principals]
        has_condition = bool(stmt.get("Condition"))

        if "*" in aws_principals or (
            any(":root" in str(p) for p in aws_principals) and not has_condition
        ):
            return Finding(
                rule_id=rule["id"],
                title=rule["title"],
                severity=rule["severity"],
                category=rule["category"],
                provider="aws",
                principal=principal.id,
                path=[f"external:{aws_principals}", principal.id],
                matched_permissions=["sts:AssumeRole"],
                description=rule["description"],
                remediation=rule["remediation"],
            )
    return None


def analyze_iam(
    provider: str,
    source_file: str,
    principals: list[Principal],
    policies: dict[str, Policy],
    graph: IAMGraph,
    rules_path: str | Path | None = None,
) -> ScanReport:
    """Evaluate all principals and graph paths against declarative YAML rules."""
    rules = [r for r in load_rules(rules_path) if r.get("provider", "").lower() == provider.lower()]
    findings: list[Finding] = []

    for principal in principals:
        reachable = graph.reachable_permissions(principal.id)
        perm_set = set(reachable.keys()) | principal.permissions

        for rule in rules:
            if rule.get("check_type") == "trust_policy":
                finding = _check_trust_policy(principal, rule)
                if finding:
                    findings.append(finding)
                continue

            # Role-based checks (e.g., GCP primitive roles)
            any_of_roles = rule.get("any_of_roles", [])
            if any_of_roles:
                matched_roles = [r for r in any_of_roles if r in principal.roles]
                if matched_roles:
                    findings.append(
                        Finding(
                            rule_id=rule["id"],
                            title=rule["title"],
                            severity=rule["severity"],
                            category=rule["category"],
                            provider=provider,
                            principal=principal.id,
                            path=[principal.id, f"role:{matched_roles[0]}"],
                            matched_permissions=matched_roles,
                            description=rule["description"],
                            remediation=rule["remediation"],
                        )
                    )
                continue

            required = rule.get("required_permissions", [])
            any_of = rule.get("any_of_permissions", [])

            if required and not all(req in perm_set for req in required):
                continue
            if any_of and not any(opt in perm_set for opt in any_of):
                continue
            if rule.get("wildcard_resource") and not _has_wildcard_resource(principal, policies):
                # Still check if wildcard came through an assumed role
                if "*" not in reachable:
                    continue

            matched = [p for p in (required + any_of) if p in perm_set]
            if not matched:
                continue

            sample_path = reachable.get(matched[0], [principal.id, f"perm:{matched[0]}"])
            findings.append(
                Finding(
                    rule_id=rule["id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    category=rule["category"],
                    provider=provider,
                    principal=principal.id,
                    path=sample_path,
                    matched_permissions=matched,
                    description=rule["description"],
                    remediation=rule["remediation"],
                )
            )

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (severity_rank.get(f.severity.upper(), 9), f.rule_id))

    return ScanReport(
        provider=provider,
        source_file=str(source_file),
        total_principals=len(principals),
        total_edges=len(graph.edges),
        findings=findings,
    )
