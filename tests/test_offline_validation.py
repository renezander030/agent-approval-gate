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
        self.assertTrue(any("payload_hash does not match the arguments it shows" in error
                            for error in validate_envelope(envelope)))


class CollectionRecordIdentityTests(unittest.TestCase):
    def test_approval_id_cannot_identify_two_lifecycles(self):
        first = load("examples/approval-envelope.json")
        second = earlier_lifecycle(first)
        old = second["approvals"][0]["approval_id"]
        shared = first["approvals"][0]["approval_id"]
        second["approvals"][0]["approval_id"] = shared
        second["request"]["decision_record_id"] = shared
        second["resolutions"][0]["approval_id"] = shared
        second["dispatches"][0]["approval_ids"] = [shared]
        for event in second["audit_events"]:
            if event["references"].get("approval_id") == old:
                event["references"]["approval_id"] = shared
        rebind_approval(second)
        self.assertEqual(validate_envelope(second), [])
        self.assertTrue(any("reuse approval_id" in error
                            for error in collection_errors([first, second])))

    def test_other_record_identities_are_unique_too(self):
        first = load("examples/approval-envelope.json")
        for records, key in (("validations", "validation_id"), ("review_snapshots", "snapshot_id"),
                             ("resolutions", "resolution_id"), ("authority_snapshots", "authority_snapshot_id"),
                             ("audit_events", "event_id")):
            with self.subTest(key=key):
                second = earlier_lifecycle(first)
                second[records][0][key] = first[records][0][key]
                self.assertTrue(any(f"reuse {key}" in error
                                    for error in collection_errors([first, second])))

    def test_independent_lifecycles_keep_their_own_ids(self):
        first = load("examples/approval-envelope.json")
        self.assertEqual(collection_errors([first, earlier_lifecycle(first)]), [])


class CaptureBoundaryTests(unittest.TestCase):
    def test_delivery_cannot_postdate_capture(self):
        envelope = load("examples/approval-envelope.json")
        delivery = envelope["resolutions"][0]["delivery"]
        delivery.update(last_attempt_at="2026-04-29T00:00:00Z", status="delivered")
        delivery.pop("acknowledged_at", None)
        self.assertIn("envelope capture predates a contained record", validate_envelope(envelope))

    def test_acknowledgement_cannot_postdate_capture(self):
        envelope = load("examples/approval-envelope.json")
        envelope["resolutions"][0]["delivery"].update(
            status="acknowledged", acknowledged_at="2026-04-29T00:00:00Z")
        self.assertIn("envelope capture predates a contained record", validate_envelope(envelope))

    def test_terminal_state_cannot_postdate_capture(self):
        envelope = load("examples/expired-envelope.json")
        envelope["request"]["terminal_at"] = "2026-04-29T00:00:00Z"
        self.assertIn("envelope capture predates a contained record", validate_envelope(envelope))


class AuthoritySelfProofTests(unittest.TestCase):
    def setUp(self):
        self.record = load("examples/authority-snapshot.json")

    def test_reference_passes(self):
        self.assertEqual(record_errors("authority-snapshot", self.record), [])

    def test_subject_tampering_breaks_digest(self):
        self.record["subjects"][0]["revision"] = "changed"
        self.assertTrue(any("digest mismatch" in x for x in record_errors("authority-snapshot", self.record)))

    def test_expiry_precedes_check(self):
        self.record["valid_until"] = "2026-04-27T00:00:00Z"
        self.assertTrue(any("expires before its check" in x for x in record_errors("authority-snapshot", self.record)))

    def test_inactive_subject_cannot_appear_active(self):
        self.record["subjects"][0]["status"] = "unknown"
        self.record["authority_digest"] = digest(self.record["subjects"])
        self.assertTrue(any("inactive authority" in x for x in record_errors("authority-snapshot", self.record)))


class AuditEventSelfProofTests(unittest.TestCase):
    def setUp(self):
        self.record = load("examples/audit-events.json")[0]

    def test_reference_passes(self):
        self.assertEqual(record_errors("audit-event", self.record), [])

    def test_hash_tampering_is_rejected(self):
        self.record["event_hash"] = "sha256:" + "0" * 64
        self.assertTrue(any("hash mismatch" in x for x in record_errors("audit-event", self.record)))

    def test_backdated_recording_is_rejected(self):
        self.record["recorded_at"] = "2026-04-27T00:00:00Z"
        self.assertTrue(any("recorded before it occurred" in x for x in record_errors("audit-event", self.record)))

    def test_first_event_cannot_cite_predecessor(self):
        self.record["previous_event_hash"] = "sha256:" + "0" * 64
        self.assertTrue(any("previous_event_hash" in x for x in record_errors("audit-event", self.record)))


class DispatchSelfProofTests(unittest.TestCase):
    def setUp(self):
        self.record = load("examples/dispatch-record.json")

    def test_reference_passes(self):
        self.assertEqual(record_errors("dispatch-record", self.record), [])

    def test_attempt_cannot_exceed_ceiling(self):
        self.record.update(attempt=2, max_attempts=1)
        self.assertTrue(any("exceeds max_attempts" in x for x in record_errors("dispatch-record", self.record)))

    def test_completion_cannot_precede_start(self):
        self.record["completed_at"] = "2026-04-27T00:00:00Z"
        self.assertTrue(any("completed before it started" in x for x in record_errors("dispatch-record", self.record)))

    def test_recording_cannot_precede_completion(self):
        self.record["recorded_at"] = "2026-04-27T00:00:00Z"
        self.assertTrue(any("recorded too early" in x for x in record_errors("dispatch-record", self.record)))


class ResolutionSelfProofTests(unittest.TestCase):
    def setUp(self):
        self.record = load("examples/resolution-record.json")

    def test_reference_passes(self):
        self.assertEqual(record_errors("resolution-record", self.record), [])

    def test_delivery_cannot_precede_emission(self):
        self.record["emitted_at"] = "2026-04-29T00:00:00Z"
        self.assertTrue(any("delivered before it was emitted" in x for x in record_errors("resolution-record", self.record)))

    def test_acknowledgement_cannot_precede_delivery(self):
        self.record["delivery"].update(status="acknowledged", acknowledged_at="2026-04-27T00:00:00Z")
        self.assertTrue(any("acknowledged before delivery" in x for x in record_errors("resolution-record", self.record)))


class AuditBoundsSelfProofTests(unittest.TestCase):
    def setUp(self):
        self.record = load("examples/audit-snapshot.json")

    def test_reference_passes(self):
        self.assertEqual(record_errors("audit-snapshot", self.record), [])

    def test_count_must_match_sequence_range(self):
        self.record["entry_count"] = 1
        self.assertTrue(any("sequence range" in x for x in record_errors("audit-snapshot", self.record)))

    def test_reversed_range_is_rejected(self):
        self.record.update(first_sequence=3, last_sequence=2)
        self.assertTrue(any("sequence range" in x for x in record_errors("audit-snapshot", self.record)))

    def test_partial_range_is_supported(self):
        self.record.update(first_sequence=40, last_sequence=42, entry_count=3)
        self.assertEqual(record_errors("audit-snapshot", self.record), [])


class ProposalSelfProofTests(unittest.TestCase):
    def setUp(self):
        self.record = load("examples/email-reply-approval.json")

    def test_reference_passes(self):
        self.assertEqual(record_errors("proposed-action", self.record), [])

    def test_expiry_cannot_precede_creation(self):
        self.record["expires_at"] = "2026-04-27T00:00:00Z"
        self.assertTrue(any("expires_at must be after created_at" in x for x in record_errors("proposed-action", self.record)))

    def test_delegation_cannot_postdate_proposal(self):
        self.record["delegation_chain"][0]["delegated_at"] = "2026-04-29T00:00:00Z"
        self.assertIn("delegation occurred after the proposal was created", record_errors("proposed-action", self.record))
