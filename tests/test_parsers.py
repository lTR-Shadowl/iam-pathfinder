import unittest
from pathlib import Path

from iam_pathfinder.parsers import detect_provider, load_snapshot

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


class TestParsers(unittest.TestCase):
    def test_detect_provider(self) -> None:
        self.assertEqual(detect_provider({"Users": []}), "aws")
        self.assertEqual(detect_provider({"bindings": []}), "gcp")
        with self.assertRaises(ValueError):
            detect_provider({"unknown": []})

    def test_load_aws_snapshot(self) -> None:
        provider, principals, policies = load_snapshot(EXAMPLES_DIR / "aws_iam_snapshot.json")
        self.assertEqual(provider, "aws")
        self.assertEqual(len(principals), 5)
        self.assertIn("LegacyFullAdmin", policies)

    def test_load_gcp_snapshot(self) -> None:
        provider, principals, policies = load_snapshot(EXAMPLES_DIR / "gcp_iam_snapshot.json")
        self.assertEqual(provider, "gcp")
        self.assertEqual(len(principals), 3)
        self.assertIn("roles/owner", policies)


if __name__ == "__main__":
    unittest.main()
