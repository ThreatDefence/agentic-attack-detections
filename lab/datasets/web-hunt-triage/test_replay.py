import json
import tempfile
import unittest
from pathlib import Path

import replay


class ReplayTest(unittest.TestCase):
    def setUp(self):
        self.samples, self.labels = replay.load()
        self.routine = self.samples["w01"]

    def test_score_only_held_out_windows(self):
        dev, _ = replay.load("dev")
        self.assertEqual(len(dev), 3)
        self.assertTrue(dev.keys().isdisjoint(self.samples))
        report = replay.compare(self.samples, self.labels)
        self.assertEqual(report["matches"], 9)
        all_matches = report["review_all"]
        self.assertEqual((all_matches["queued"], all_matches["benign_queued"]), (9, 5))
        self.assertEqual(all_matches["suspicious_missed"], [])
        rule = report["frequency_and_errors"]
        self.assertEqual((rule["queued"], rule["benign_queued"], rule["benign_set_aside"]), (6, 3, 2))
        self.assertEqual(rule["suspicious_missed"], ["w07"])
        self.assertEqual(rule["uncertain"], ["w03", "w08", "w09"])
        self.assertEqual(rule["unknown_set_aside"], [])

    def test_same_burst_different_site_context(self):
        self.assertEqual({self.samples[k]["burst_requests"] for k in ("w01", "w02", "w03")}, {4})
        self.assertEqual(self.routine["burst_errors"], 1)
        self.assertEqual(self.samples["w04"]["burst_requests"], 3)
        self.assertEqual(replay.baseline(self.routine), "set_aside")
        self.assertEqual(replay.baseline(self.samples["w02"]), "review")
        self.assertEqual(self.labels["w03"], "benign")
        self.assertEqual(replay.baseline(self.samples["w03"]), "uncertain")

    def test_identical_evidence_different_verdicts(self):
        self.assertEqual(self.routine, self.samples["w07"])
        self.assertNotEqual(self.labels["w01"], self.labels["w07"])
        for summary in self.samples.values():
            self.assertTrue(all(v is None or type(v) is int for v in summary.values()))

    def test_rise_in_percentage_points_and_inclusive_boundaries(self):
        # History is 5%. A 25% follow-up triggers review even on a recurring burst.
        self.assertEqual(replay.baseline(dict(self.routine, next_errors=5)), "review")
        self.assertEqual(replay.baseline(dict(self.routine, next_errors=4)), "uncertain")
        self.assertEqual(replay.baseline(dict(self.routine, repeats=4, next_errors=2)), "set_aside")
        self.assertEqual(replay.baseline(dict(self.routine, repeats=3)), "uncertain")

    def test_incomplete_evidence_stays_queued(self):
        for changes in ({"prior_windows": 4, "repeats": 4}, {"prior_requests": 0, "prior_errors": 0},
                        {"next_requests": None, "next_errors": None}, {"next_requests": 0, "next_errors": 0}):
            self.assertEqual(replay.baseline({**self.routine, **changes}), "uncertain")

    def test_invalid_counts(self):
        case = dict(self.routine, id="x", burst="iis")
        for changes in ({"repeats": 9}, {"prior_errors": -1}, {"next_errors": 21},
                        {"next_requests": None}, {"prior_windows": True}, {"next_errors": 1.5}):
            with self.assertRaises(ValueError):
                replay.summary({**case, **changes}, dict(replay.bursts()))

    def test_scoring_rejects_partial_or_invalid_results(self):
        for decisions in ({}, {"x": "review"}, {"w": "invalid"}):
            with self.assertRaises(ValueError):
                replay.score({"w": "unknown"}, decisions)
        self.assertEqual(replay.score({"w": "unknown"}, {"w": "set_aside"})["unknown_set_aside"], ["w"])

    def test_unknown_or_changed_fixture_does_not_silently_enter_queue(self):
        cases = [json.loads(line) for line in replay.FIXTURES.read_text(encoding="utf-8").splitlines()]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixtures.jsonl"
            path.write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                dict(replay.bursts(path))
            path.write_text("\n".join(json.dumps(dict(c, expected=False)) for c in cases), encoding="utf-8")
            with self.assertRaises(ValueError):
                dict(replay.bursts(path))

    def test_require_one_label_per_window(self):
        labels = (replay.HERE / "labels.csv").read_text(encoding="utf-8").splitlines()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "labels.csv"
            for lines in (labels[:-1], labels + labels[-1:], labels + ["extra,unknown,No record"]):
                path.write_text("\n".join(lines), encoding="utf-8")
                with self.assertRaises(ValueError):
                    replay.load(labels=path)
