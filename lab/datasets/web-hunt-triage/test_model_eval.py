"""Exercise the local file protocol with stub decisions. No inference."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import model_eval
import replay


class ModelTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.batch = Path(tmp.name) / "batch"
        self.results = Path(tmp.name) / "results.jsonl"
        model_eval.prepare(self.batch, "stub", "v1", 2, "held_out")
        self.plan = json.loads((self.batch / "private.json").read_text(encoding="utf-8"))
        self.rows = [json.loads(line) for line in (self.batch / "prompts.jsonl").read_text(encoding="utf-8").splitlines()]

    def evaluate(self, decisions):
        self.results.write_text("".join(json.dumps({"id": t, "decision": d}) + "\n"
                                        for t, d in decisions), encoding="utf-8")
        return model_eval.evaluate(self.batch, self.results)

    def test_anonymous_inputs_same_as_baselines(self):
        samples, _ = replay.load()
        self.assertEqual(len({row["id"] for row in self.rows}), 18)
        self.assertCountEqual([row["prompt"] for row in self.rows], list(model_eval.prompts(samples).values()) * 2)
        for row in self.rows:
            self.assertEqual(set(row), {"id", "prompt"})
            self.assertRegex(row["id"], r"^[0-9a-f]{32}$")
            self.assertEqual(set(json.loads(row["prompt"].splitlines()[-1])),
                             {*replay.COUNTS, "burst_requests", "burst_errors", "distinct_paths"})

    def test_reordered_answers_and_per_run_scores(self):
        samples, labels = replay.load()
        decisions = [(t, "review" if run == 1 else replay.baseline(samples[k]))
                     for t, (run, k) in self.plan["jobs"].items()]
        report = self.evaluate(reversed(decisions))
        self.assertEqual((report["model"], report["version"], report["runs"]), ("stub", "v1", 2))
        self.assertEqual(report["prompts"], model_eval.prompts(samples))
        for run, name in enumerate(("review_all", "frequency_and_errors"), 1):
            expected = replay.compare(samples, labels)[name]
            self.assertEqual(report["model_results"][run - 1], {"run": run, "invalid_replies": [], **expected})

    def test_bad_reply_never_drops_a_window(self):
        report = self.evaluate((t, "set_aside with explanation") for t in self.plan["jobs"])
        for run in report["model_results"]:
            self.assertEqual(run["queued"], 9)
            self.assertEqual(len(run["invalid_replies"]), 9)
            self.assertEqual(run["uncertain"], run["invalid_replies"])

    def test_incomplete_duplicate_or_foreign_batch(self):
        rows = [(r["id"], "review") for r in self.rows]
        for invalid in (rows[:-1], rows + rows[:1], rows + [("foreign", "review")]):
            with self.assertRaises(ValueError):
                self.evaluate(invalid)

    def test_refuse_changed_prompt_or_labels(self):
        rows = [(r["id"], "review") for r in self.rows]
        with patch.object(model_eval, "PROMPT", "changed"), self.assertRaises(ValueError):
            self.evaluate(rows)
        self.plan["verdicts"]["w01"] = "suspicious"
        (self.batch / "private.json").write_text(json.dumps(self.plan), encoding="utf-8")
        with self.assertRaises(ValueError):
            self.evaluate(rows)

    def test_refuse_edited_batch(self):
        (self.batch / "prompts.jsonl").write_text("", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "exported batch changed"):
            self.evaluate((r["id"], "review") for r in self.rows)

    def test_require_metadata_and_protect_existing_batch(self):
        for args in (("", "v1", 2), ("stub", " ", 2), ("stub", "v1", 0)):
            with self.assertRaises(ValueError):
                model_eval.prepare(self.batch, *args, "dev")
        with self.assertRaises(FileExistsError):
            model_eval.prepare(self.batch, "stub", "v1", 2, "dev")

    def test_no_ci_command(self):
        with patch.dict(os.environ, CI="true"), self.assertRaisesRegex(SystemExit, "local use only"):
            model_eval.main()
