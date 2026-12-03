import unittest
from pathlib import Path

from iam_pathfinder.graph import IAMGraph
from iam_pathfinder.parsers import load_snapshot

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


class TestIAMGraph(unittest.TestCase):
    def test_aws_transitive_role_reachability(self) -> None:
        _, principals, policies = load_snapshot(EXAMPLES_DIR / "aws_iam_snapshot.json")
        graph = IAMGraph.build(principals, policies)
        perms = graph.reachable_permissions("arn:aws:iam::123456789012:user/ci-deploy-bot")
        self.assertIn("iam:PassRole", perms)
        self.assertIn("lambda:CreateFunction", perms)
        self.assertTrue(len(perms["iam:PassRole"]) >= 3)

    def test_mermaid_and_dot_export(self) -> None:
        _, principals, policies = load_snapshot(EXAMPLES_DIR / "aws_iam_snapshot.json")
        graph = IAMGraph.build(principals, policies)
        self.assertIn("flowchart LR", graph.to_mermaid())
        self.assertIn("digraph IAMPathfinder", graph.to_dot())


if __name__ == "__main__":
    unittest.main()
