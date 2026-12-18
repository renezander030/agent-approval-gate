"""Local proofs agree across standalone records and complete lifecycles."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from validate_contracts import load, record_errors, validate_envelope
from generate_examples import refresh_audit


class RequestParentTests(unittest.TestCase):
    def test_reference_passes(self):
        self.assertEqual(validate_envelope(load("examples/delegated-envelope.json")), [])

    def test_request_must_preserve_parent_call(self):
        for parent in ("call_unrelated", None):
            with self.subTest(parent=parent):
                envelope = load("examples/delegated-envelope.json")
                if parent is None:
                    envelope["request"].pop("parent_call_id")
                else:
                    envelope["request"]["parent_call_id"] = parent
                self.assertIn("request parent_call_id does not match proposal", validate_envelope(envelope))

    def test_root_request_cannot_invent_parent(self):
        envelope = load("examples/approval-envelope.json")
        envelope["request"]["parent_call_id"] = "call_unrelated"
        self.assertIn("request parent_call_id does not match proposal", validate_envelope(envelope))
