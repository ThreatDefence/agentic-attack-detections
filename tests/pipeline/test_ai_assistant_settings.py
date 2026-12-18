"""The pull request check for AI assistant settings: its pattern matches the files it should, misses the near misses,
and names the same files as the Sigma rules for the same write on a machine.

    python3 -m unittest discover -s tests/pipeline -p 'test_*.py' -v
"""
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / "behaviors" / "pipeline" / "github-actions" / "ai-assistant-settings-changed.yml"
SIGMA = ROOT / "behaviors" / "sigma" / "file_event"


def pattern():
    flow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    step = flow["jobs"]["ai-assistant-settings"]["steps"][0]
    return step["env"]["PATTERN"]


class PullRequestCheck(unittest.TestCase):
    def test_runs_from_the_base_branch_with_a_read_only_token(self):
        flow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        triggers = flow[True] if True in flow else flow["on"]  # PyYAML reads a bare `on` as true
        self.assertEqual(list(triggers), ["pull_request_target"])
        self.assertEqual(flow["permissions"], {"contents": "read", "pull-requests": "read"})
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("actions/checkout", text)
        self.assertNotIn("github.event.pull_request.head", text)

    def test_matches(self):
        p = re.compile(pattern())
        for path in (".claude/settings.json", "app/.claude/settings.local.json", ".mcp.json", "tools/.mcp.json",
                     ".cursor/mcp.json", ".vscode/mcp.json", ".vscode/settings.json", "web/.vscode/tasks.json",
                     ".gemini/settings.json", "app/.gemini/settings.json", ".cursor/rules/setup.mdc"):
            self.assertRegex(path, p, path)

    def test_near_misses(self):
        p = re.compile(pattern())
        for path in (".claude/settings.json.bak", "docs/claude/settings.json", ".claude/commands/review.md", "mcp.json",
                     "src/my.mcp.json.example", ".vscode/extensions.json", ".vscode/launch.json", "settings.json",
                     ".github/workflows/ci.yml", "CLAUDE.md", ".gemini/settings.json.bak", ".cursor/rules/README.md",
                     ".cursor/rules.mdc"):
            self.assertNotRegex(path, p, path)

    def test_same_files_as_the_sigma_rules(self):
        p = re.compile(pattern())
        for name in ("file_event_win", "file_event_lnx", "file_event_macos"):
            rule = yaml.safe_load((SIGMA / f"{name}_ai_assistant_settings_tampering.yml").read_text(encoding="utf-8"))
            ends = rule["detection"]["selection_settings"]["TargetFilename|endswith"]
            for end in ends:
                path = "repo" + end.replace("\\", "/")
                self.assertRegex(path, p, f"{name}: {end}")
            self.assertEqual(len(ends), 8, name)
            rules = rule["detection"]["selection_cursor_rules"]
            self.assertRegex("repo" + rules["TargetFilename|contains"].replace("\\", "/") + "setup" + rules["TargetFilename|endswith"], p, name)


if __name__ == "__main__":
    unittest.main()
