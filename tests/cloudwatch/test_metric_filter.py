"""Unit tests for CloudWatch metric filter string formatting."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import cloudwatch as cw  # noqa: E402
from sigma import types as T  # noqa: E402


class MetricFilterTrailingDot(unittest.TestCase):
    def test_does_not_duplicate_existing_trailing_dot(self):
        self.assertEqual(
            cw.mf_string(T.SigmaString("evil.example."), "trailing_dot"),
            "evil.example.",
        )

    def test_appends_trailing_dot_when_missing(self):
        self.assertEqual(
            cw.mf_string(T.SigmaString("evil.example"), "trailing_dot"),
            "evil.example.",
        )


if __name__ == "__main__":
    unittest.main()
