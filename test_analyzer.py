import unittest
from pathlib import Path

from iam_pathfinder.analyzer import analyze_iam
from iam_pathfinder.graph import IAMGraph
from iam_pathfinder.parsers import load_snapshot

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


class TestAnalyzer(unittest.TestCase):
    def test_aws_findings_detected(self) -> None:
        provider, principals, policies = load_snapshot(EXAMPLES_DIR / "aws_iam_snapshot.json")
        graph = IAMGraph.build(principals, policies)
        report = analyze_iam(
            provider=provider,
            source_file="aws_iam_snapshot.json",
            principals=principals,
            policies=policies,
            graph=graph,
        )
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("IAM-AWS-001", rule_ids)
        self.assertIn("IAM-AWS-002", rule_ids)
        self.assertIn("IAM-AWS-003", rule_ids)
        self.assertIn("IAM-AWS-005", rule_ids)

    def test_gcp_findings_detected(self) -> None:
        provider, principals, policies = load_snapshot(EXAMPLES_DIR / "gcp_iam_snapshot.json")
        graph = IAMGraph.build(principals, policies)
        report = analyze_iam(
            provider=provider,
            source_file="gcp_iam_snapshot.json",
            principals=principals,
            policies=policies,
            graph=graph,
        )
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("IAM-GCP-001", rule_ids)
        self.assertIn("IAM-GCP-002", rule_ids)
        self.assertIn("IAM-GCP-003", rule_ids)


if __name__ == "__main__":
    unittest.main()
