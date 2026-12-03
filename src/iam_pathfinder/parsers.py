"""Parsers for AWS and GCP IAM JSON configuration snapshots."""

import json
from pathlib import Path
from typing import Any

from .models import Policy, Principal, Statement


def _ensure_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        return tuple(str(item) for item in value)
    return (str(value),)


def detect_provider(data: dict[str, Any]) -> str:
    """Auto-detect cloud provider from snapshot structure."""
    if "bindings" in data or "project_id" in data:
        return "gcp"
    if "Users" in data or "Roles" in data or "Policies" in data:
        return "aws"
    raise ValueError("Unable to auto-detect cloud provider. Pass --provider aws|gcp explicitly.")


def parse_aws_snapshot(data: dict[str, Any]) -> tuple[list[Principal], dict[str, Policy]]:
    """Parse an AWS IAM JSON snapshot into Principals and Policies."""
    policies: dict[str, Policy] = {}
    for policy_name, doc in data.get("Policies", {}).items():
        statements: list[Statement] = []
        for stmt in doc.get("Statement", []):
            statements.append(
                Statement(
                    effect=stmt.get("Effect", "Allow"),
                    actions=_ensure_tuple(stmt.get("Action")),
                    resources=_ensure_tuple(stmt.get("Resource")),
                    conditions=stmt.get("Condition", {}) or {},
                )
            )
        policies[policy_name] = Policy(name=policy_name, statements=statements)

    principals: list[Principal] = []

    for user in data.get("Users", []):
        user_id = user.get("Arn") or f"user:{user['UserName']}"
        principals.append(
            Principal(
                id=user_id,
                name=user["UserName"],
                principal_type="user",
                provider="aws",
                attached_policies=list(user.get("AttachedPolicies", [])),
                assume_roles=list(user.get("AssumeRoles", [])),
            )
        )

    for role in data.get("Roles", []):
        role_id = role.get("Arn") or f"role:{role['RoleName']}"
        trust_doc = role.get("AssumeRolePolicyDocument", {}) or {}
        trust_stmts = trust_doc.get("Statement", []) or []
        principals.append(
            Principal(
                id=role_id,
                name=role["RoleName"],
                principal_type="role",
                provider="aws",
                attached_policies=list(role.get("AttachedPolicies", [])),
                trust_statements=trust_stmts,
            )
        )

    return principals, policies


def parse_gcp_snapshot(data: dict[str, Any]) -> tuple[list[Principal], dict[str, Policy]]:
    """Parse a GCP IAM policy snapshot into Principals and synthetic Policies."""
    principal_map: dict[str, Principal] = {}
    policies: dict[str, Policy] = {}

    for binding in data.get("bindings", []):
        role_name = binding.get("role", "unknown-role")
        perms = tuple(binding.get("permissions", []))
        if role_name not in policies:
            policies[role_name] = Policy(
                name=role_name,
                statements=[Statement(effect="Allow", actions=perms, resources=("*",))],
            )

        for member in binding.get("members", []):
            if ":" in member:
                m_type, m_name = member.split(":", 1)
            else:
                m_type, m_name = "member", member

            if member not in principal_map:
                principal_map[member] = Principal(
                    id=member,
                    name=m_name,
                    principal_type=m_type,
                    provider="gcp",
                )
            p = principal_map[member]
            if role_name not in p.roles:
                p.roles.append(role_name)
            p.permissions.update(perms)

    return list(principal_map.values()), policies


def load_snapshot(
    file_path: str | Path, provider: str | None = None
) -> tuple[str, list[Principal], dict[str, Policy]]:
    """Load and parse a cloud IAM snapshot from disk."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Snapshot file not found: {path}")

    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)

    resolved_provider = (provider or detect_provider(data)).lower()
    if resolved_provider == "aws":
        principals, policies = parse_aws_snapshot(data)
    elif resolved_provider == "gcp":
        principals, policies = parse_gcp_snapshot(data)
    else:
        raise ValueError(f"Unsupported provider: {resolved_provider}")

    return resolved_provider, principals, policies
