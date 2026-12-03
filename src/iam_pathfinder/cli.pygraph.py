"""Directed IAM Permission & Trust Graph implementation (pure Python)."""

from collections import defaultdict, deque

from .models import GraphEdge, Policy, Principal


class IAMGraph:
    """Directed graph modeling identities, roles, policies, and permissions."""

    def __init__(self) -> None:
        self.nodes: dict[str, str] = {}  # node_id -> node_type
        self.edges: list[GraphEdge] = []
        self.adj: dict[str, list[GraphEdge]] = defaultdict(list)

    def add_node(self, node_id: str, node_type: str) -> None:
        if node_id not in self.nodes:
            self.nodes[node_id] = node_type

    def add_edge(self, source: str, target: str, relation: str) -> None:
        edge = GraphEdge(source=source, target=target, relation=relation)
        self.edges.append(edge)
        self.adj[source].append(edge)

    @classmethod
    def build(cls, principals: list[Principal], policies: dict[str, Policy]) -> "IAMGraph":
        graph = cls()
        principal_by_id = {p.id: p for p in principals}

        for p in principals:
            graph.add_node(p.id, p.principal_type)

            # AWS AssumeRole edges
            for target_role_id in p.assume_roles:
                if target_role_id in principal_by_id:
                    graph.add_node(target_role_id, "role")
                    graph.add_edge(p.id, target_role_id, "ASSUMES_ROLE")

            # AWS Trust Policy reverse edges (who can assume this role)
            if p.principal_type == "role":
                for stmt in p.trust_statements:
                    if stmt.get("Effect") != "Allow":
                        continue
                    principal_block = stmt.get("Principal", {})
                    aws_principals = principal_block.get("AWS", [])
                    if isinstance(aws_principals, str):
                        aws_principals = [aws_principals]
                    for trusted in aws_principals:
                        if trusted == "*":
                            ext_node = "external:AWS:*"
                            graph.add_node(ext_node, "external")
                            graph.add_edge(ext_node, p.id, "CAN_ASSUME")
                        elif trusted in principal_by_id:
                            # Avoid duplicate edge if already added via assume_roles
                            if p.id not in principal_by_id[trusted].assume_roles:
                                graph.add_edge(trusted, p.id, "ASSUMES_ROLE")

            # AWS Attached Policies
            for pol_name in p.attached_policies:
                pol_node = f"policy:{pol_name}"
                graph.add_node(pol_node, "policy")
                graph.add_edge(p.id, pol_node, "HAS_POLICY")

            # GCP Roles
            for role_name in p.roles:
                role_node = f"role:{role_name}"
                graph.add_node(role_node, "role")
                graph.add_edge(p.id, role_node, "HAS_ROLE")

        # Policy -> Permission edges
        for pol_name, policy in policies.items():
            pol_node = (
                f"role:{pol_name}" if pol_name.startswith("roles/") else f"policy:{pol_name}"
            )
            graph.add_node(pol_node, "policy")
            for stmt in policy.statements:
                if stmt.effect.lower() != "allow":
                    continue
                for action in stmt.actions:
                    perm_node = f"perm:{action}"
                    graph.add_node(perm_node, "permission")
                    graph.add_edge(pol_node, perm_node, "GRANTS_PERMISSION")

        return graph

    def reachable_permissions(self, start_node: str) -> dict[str, list[str]]:
        """Return a mapping of permission -> shortest path from start_node via BFS."""
        visited: set[str] = {start_node}
        queue: deque[tuple[str, list[str]]] = deque([(start_node, [start_node])])
        found: dict[str, list[str]] = {}

        while queue:
            current, path = queue.popleft()
            for edge in self.adj.get(current, []):
                nxt = edge.target
                if nxt.startswith("perm:"):
                    perm_name = nxt.removeprefix("perm:")
                    if perm_name not in found:
                        found[perm_name] = path + [nxt]
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, path + [nxt]))
        return found

    def to_mermaid(self) -> str:
        """Render the permission graph as a Mermaid flowchart."""
        lines = ["flowchart LR"]
        node_ids: dict[str, str] = {}
        for idx, (node_id, node_type) in enumerate(self.nodes.items()):
            safe_id = f"N{idx}"
            node_ids[node_id] = safe_id
            label = node_id.split("/")[-1] if "/" in node_id else node_id
            label = label.replace('"', "'")
            lines.append(f'    {safe_id}["{label} ({node_type})"]')

        for edge in self.edges:
            src = node_ids[edge.source]
            dst = node_ids[edge.target]
            lines.append(f"    {src} -->|{edge.relation}| {dst}")
        return "\n".join(lines)

    def to_dot(self) -> str:
        """Render the permission graph in Graphviz DOT format."""
        lines = ["digraph IAMPathfinder {", '    rankdir="LR";']
        for edge in self.edges:
            src = edge.source.replace('"', '\\"')
            dst = edge.target.replace('"', '\\"')
            lines.append(f'    "{src}" -> "{dst}" [label="{edge.relation}"];')
        lines.append("}")
        return "\n".join(lines)
