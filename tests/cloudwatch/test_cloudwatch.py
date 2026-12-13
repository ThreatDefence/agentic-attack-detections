"""Unit tests for CloudWatch Logs Insights query generation."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import cloudwatch as cw  # noqa: E402
from sigma import types as T  # noqa: E402


class CloudWatchRegexEscaping(unittest.TestCase):
    def test_slash_after_escaped_backslash_is_escaped(self):
        insights = cw.Insights("access_log")
        leaves = insights.leaf("cs-uri-stem", T.SigmaRegularExpression(r"\\/admin"))
        self.assertEqual(len(leaves), 1)
        key, rx, text = leaves[0]
        self.assertIsNone(text)
        self.assertEqual(rx, r"\\\/admin")

    def test_already_escaped_slash_is_not_double_escaped(self):
        insights = cw.Insights("access_log")
        leaves = insights.leaf("cs-uri-stem", T.SigmaRegularExpression(r"\/admin"))
        self.assertEqual(len(leaves), 1)
        _, rx, _ = leaves[0]
        self.assertEqual(rx, r"\/admin")


if __name__ == "__main__":
    unittest.main()
