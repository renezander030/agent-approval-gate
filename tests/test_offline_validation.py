"""Offline checks prove each artifact's local invariants before composition."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from generate_examples import earlier_lifecycle, rebind_action, rebind_approval, refresh_audit
from validate_contracts import collection_errors, digest, load, record_errors, validate_envelope


class ReviewPayloadProofTests(unittest.TestCase):
    def test_numeric_boolean_substitution_cannot_keep_payload_proof(self):
        envelope = rebind_action(load("examples/approval-envelope.json"), "api.call", {
            "service": "records", "operation": "update", "method": "POST",
            "body": {"enabled": True},
        })
        self.assertEqual(validate_envelope(envelope), [])
        snapshot = envelope["review_snapshots"][0]
        snapshot["content"]["arguments"]["body"]["enabled"] = 1
        snapshot["content_hash"] = digest(snapshot["content"])
        envelope["approvals"][0]["review_content_hash"] = snapshot["content_hash"]
        for event in envelope["audit_events"]:
            if "review_content_hash" in event["detail"]:
                event["detail"]["review_content_hash"] = snapshot["content_hash"]
        rebind_approval(envelope)
        self.assertIn("review snapshot payload_hash does not match the arguments it shows",
                      validate_envelope(envelope))


