from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from generate_examples import earlier_lifecycle, rebind_action, rebind_approval  # noqa: E402
from validate_contracts import (  # noqa: E402
    audit_export_errors, collection_errors, digest, load, main, record_errors, validate_envelope,
)


def run_cli(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(argv))
    return code, out.getvalue()


def write_json(folder: str, name: str, value: object) -> str:
    path = Path(folder) / name
    path.write_text(json.dumps(value), encoding="utf-8")
    return str(path)


class HumanRejectionIsFinalTests(unittest.TestCase):
    """A policy cannot auto approve an action a human already rejected."""

    def setUp(self) -> None:
        self.rejected = earlier_lifecycle(load("examples/rejected-envelope.json"))
        self.granted = load("examples/standing-grant-envelope.json")

    def test_rejected_lifecycle_is_valid_alone(self) -> None:
        self.assertEqual(validate_envelope(self.rejected), [])

    def test_auto_approval_after_a_human_rejection_is_refused(self) -> None:
        errors = collection_errors([self.rejected, self.granted])
        self.assertTrue(any("auto approves an action a human rejected" in error for error in errors), errors)

    def test_human_can_still_approve_after_a_rejection(self) -> None:
        approved = load("examples/approval-envelope.json")
        errors = collection_errors([self.rejected, approved])
        self.assertFalse(any("a human rejected" in error for error in errors), errors)

    def test_a_different_payload_is_not_the_rejected_action(self) -> None:
        payload = deepcopy(self.granted["proposal"]["payload"])
        payload["subject"] = "Re: another question"
        granted = rebind_action(self.granted, "email.send", payload)
        errors = collection_errors([self.rejected, granted])
        self.assertFalse(any("a human rejected" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
