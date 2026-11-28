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


class UntrustedEffectHintTests(unittest.TestCase):
    """Effect hints a tool server declared can tighten the gate but never relax it."""

    def setUp(self) -> None:
        self.envelope = load("examples/standing-grant-envelope.json")

    def declared_by(self, source: str) -> dict:
        envelope = deepcopy(self.envelope)
        envelope["proposal"]["effects_source"] = source
        for snapshot in envelope["review_snapshots"]:
            snapshot["content"]["effects_source"] = source
        return rebind_action(envelope, "email.send", envelope["proposal"]["payload"])

    def test_gate_verified_hints_keep_their_auto_approval(self) -> None:
        self.assertEqual(validate_envelope(self.declared_by("gate")), [])

    def test_tool_server_hints_cannot_waive_a_human(self) -> None:
        self.assertIn("effects destructive cannot be auto approved", validate_envelope(self.declared_by("tool_server")))

    def test_review_shows_who_declared_the_hints(self) -> None:
        envelope = self.declared_by("gate")
        envelope["review_snapshots"][0]["content"].pop("effects_source")
        envelope = rebind_action(envelope, "email.send", envelope["proposal"]["payload"])
        self.assertIn("review snapshot " + envelope["review_snapshots"][0]["snapshot_id"] + " changes the effect hints",
                      validate_envelope(envelope))


class MinimumReviewWindowTests(unittest.TestCase):
    """A policy can promise the approver a minimum time to answer."""

    def setUp(self) -> None:
        self.envelope = load("examples/approval-envelope.json")
        self.requirements = self.envelope["request"]["policy"]["requirements"]

    def test_window_long_enough(self) -> None:
        self.requirements["minimum_review_seconds"] = 3600
        self.assertEqual(validate_envelope(self.envelope), [])

    def test_window_shorter_than_the_policy_promises(self) -> None:
        self.requirements["minimum_review_seconds"] = 86400
        self.assertIn("request gives the approver less than the policy's minimum review window",
                      validate_envelope(self.envelope))

    def test_standalone_request_is_checked_too(self) -> None:
        request = load("examples/approval-request.json")
        request["policy"]["requirements"]["minimum_review_seconds"] = 10 ** 6
        self.assertIn("request gives the approver less than the policy's minimum review window",
                      record_errors("approval-request", request))


class TargetScopedGrantTests(unittest.TestCase):
    """A standing grant can be narrowed to named review targets, such as recipients."""

    def setUp(self) -> None:
        self.envelope = load("examples/standing-grant-envelope.json")
        self.grant = self.envelope["approvals"][0]["standing_grant"]
        self.to = self.envelope["proposal"]["payload"]["to"]

    def scoped(self, targets: dict) -> dict:
        self.grant["scope"]["targets"] = targets
        return rebind_approval(self.envelope)

    def test_grant_covers_its_target(self) -> None:
        self.assertEqual(validate_envelope(self.scoped({"to": list(self.to) + ["billing@customer.example"]})), [])

    def test_grant_for_another_recipient_is_refused(self) -> None:
        errors = validate_envelope(self.scoped({"to": ["someone-else@customer.example"]}))
        self.assertIn(f"approval {self.envelope['approvals'][0]['approval_id']} standing grant does not cover target to", errors)

    def test_grant_can_only_scope_review_targets(self) -> None:
        errors = validate_envelope(self.scoped({"subject": ["anything"]}))
        self.assertIn(f"approval {self.envelope['approvals'][0]['approval_id']} standing grant scopes subject, which is not a review target", errors)


if __name__ == "__main__":
    unittest.main()
