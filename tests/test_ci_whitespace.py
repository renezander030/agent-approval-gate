"""Exercise the CI check in a real shallow checkout of a multi-commit branch."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


CHECK = Path(__file__).resolve().parents[1] / "scripts" / "check_whitespace.sh"


class CommittedWhitespaceTests(unittest.TestCase):
    def test_first_push_checks_earlier_commits(self):
        for faulty in (False, True):
            with self.subTest(faulty=faulty), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source = root / "source"
                source.mkdir()
                env = {k: v for k, v in os.environ.items() if not k.startswith("CI_")}
                env.update(
                    GIT_AUTHOR_NAME="CI test",
                    GIT_AUTHOR_EMAIL="ci@example.invalid",
                    GIT_COMMITTER_NAME="CI test",
                    GIT_COMMITTER_EMAIL="ci@example.invalid",
                )

                def git(*args):
                    return subprocess.run(
                        ["git", *args], cwd=source, env=env, check=True,
                        capture_output=True, text=True,
                    )

                def commit(name, text):
                    (source / name).write_text(text)
                    git("add", name)
                    git("commit", "-m", name)

                git("init", "-b", "main")
                commit("base.txt", "base\n")
                git("switch", "-c", "feature")
                commit("earlier.txt", "earlier change   \n" if faulty else "earlier change\n")
                commit("later.txt", "clean final commit\n")
                clone = root / "clone"
                git("clone", "--no-local", "--depth", "1", "--branch", "feature",
                    str(source), str(clone))
                env.update(
                    CI_DEFAULT_BRANCH="main",
                    CI_COMMIT_BRANCH="feature",
                    CI_COMMIT_BEFORE_SHA="0" * 40,
                )
                result = subprocess.run(
                    ["sh", str(CHECK)], cwd=clone, env=env,
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 2 if faulty else 0,
                                 result.stdout + result.stderr)
                if faulty:
                    self.assertIn("earlier.txt:1: trailing whitespace", result.stdout)


if __name__ == "__main__":
    unittest.main()
