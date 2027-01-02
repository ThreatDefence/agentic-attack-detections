"""The parent that lab/recordings/strace2events.py gives each program in a strace recording.

    python3 -m unittest discover -s tests/recordings -p 'test_*.py' -v
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lab" / "recordings"))

import strace2events  # noqa: E402

# fw.py starts a shell, and the shell replaces itself with curl.
EXEC_TWICE = """\
100 1000.000000 execve("/usr/bin/python3", ["python3", "fw.py"], 0x7ffd1 /* 20 vars */) = 0
100 1000.100000 clone(child_stack=NULL, flags=SIGCHLD) = 101
101 1000.200000 execve("/bin/bash", ["bash", "-c", "exec curl https://example.invalid"], 0x7ffd2 /* 20 vars */) = 0
101 1000.300000 execve("/usr/bin/curl", ["curl", "https://example.invalid"], 0x7ffd3 /* 20 vars */) = 0
"""

# The first program of the recording replaces itself too. Nothing in the recording started it.
FIRST_EXEC_TWICE = """\
100 1000.000000 execve("/bin/bash", ["bash", "-c", "exec id"], 0x7ffd1 /* 20 vars */) = 0
100 1000.100000 execve("/usr/bin/id", ["id"], 0x7ffd2 /* 20 vars */) = 0
"""

# The shell forks a subshell, which starts id without an execve of its own.
SUBSHELL = """\
100 1000.000000 execve("/bin/bash", ["bash", "run.sh"], 0x7ffd1 /* 20 vars */) = 0
100 1000.100000 clone(child_stack=NULL, flags=SIGCHLD) = 101
101 1000.200000 clone(child_stack=NULL, flags=SIGCHLD) = 102
102 1000.300000 execve("/usr/bin/id", ["id"], 0x7ffd2 /* 20 vars */) = 0
"""


def parents(trace):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "run.trace"
        path.write_text(trace, encoding="utf-8")
        return [(e["Image"], e["ParentImage"], e["ParentCommandLine"])
                for e in strace2events.events(path, "root", "attacker", "/")]


class Parent(unittest.TestCase):
    def test_second_execve_keeps_the_parent(self):
        self.assertEqual(parents(EXEC_TWICE), [
            ("/usr/bin/python3", "", ""),
            ("/bin/bash", "/usr/bin/python3", "python3 fw.py"),
            ("/usr/bin/curl", "/usr/bin/python3", "python3 fw.py"),
        ])

    def test_first_program_has_no_parent(self):
        self.assertEqual(parents(FIRST_EXEC_TWICE), [("/bin/bash", "", ""), ("/usr/bin/id", "", "")])

    def test_subshell_without_an_execve_runs_the_shell(self):
        self.assertEqual(parents(SUBSHELL)[-1], ("/usr/bin/id", "/bin/bash", "bash run.sh"))


if __name__ == "__main__":
    unittest.main()
