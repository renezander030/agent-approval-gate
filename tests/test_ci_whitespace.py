"""Exercise the CI check in a real shallow checkout of a multi-commit branch."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


CHECK = Path(__file__).resolve().parents[1] / "scripts" / "check_whitespace.sh"


class CommittedWhitespaceTests(unittest.TestCase):
    def test_first_push_checks_earlier_commits(self):
        self.check_committed_range("feature")

    def test_merge_request_checks_earlier_commits(self):
        self.check_committed_range("merge_request")

    def test_default_branch_checks_all_commits_in_push(self):
        self.check_committed_range("default")

    def test_default_branch_with_unfetchable_previous_commit(self):
        self.check_committed_range("missing_previous")

    def check_committed_range(self, mode):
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
                before = git("rev-parse", "HEAD").stdout.strip()
                if mode == "merge_request":
                    # The MR target differs from main and already contains
                    # whitespace that the feature does not introduce.
                    git("switch", "-c", "release")
                    commit("target-only.txt", "pre-existing whitespace   \n")
                branch = "main" if mode in ("default", "missing_previous") else "feature"
                if branch == "feature":
                    git("switch", "-c", branch)
                commit("earlier.txt", "earlier change   \n" if faulty else "earlier change\n")
                commit("later.txt", "clean final commit\n")
                clone = root / "clone"
                git("clone", "--no-local", "--depth", "1", "--branch", branch,
                    str(source), str(clone))
                env.update(
                    CI_DEFAULT_BRANCH="main",
                    CI_COMMIT_BRANCH=branch,
                    CI_COMMIT_BEFORE_SHA="0" * 40,
                )
                if mode == "merge_request":
                    env["CI_MERGE_REQUEST_TARGET_BRANCH_NAME"] = "release"
                elif mode == "default":
                    env["CI_COMMIT_BEFORE_SHA"] = before
                elif mode == "missing_previous":
                    # Simulate the old tip having been pruned after a force-push.
                    env["CI_COMMIT_BEFORE_SHA"] = "1" * 40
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
