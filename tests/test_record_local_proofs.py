"""Standalone validation rejects locally impossible evidence before composition."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from validate_contracts import digest, load, record_errors

class ValidationLocalProofTests(unittest.TestCase):
    def test_reference_passes(self):
        self.assertEqual(record_errors("validation-record", load("examples/validation-record.json")), [])

    def test_duplicate_check_cannot_replace_mandatory_evidence(self):
        record = load("examples/validation-record.json")
        record["checks"][-1] = deepcopy(record["checks"][0])
        self.assertTrue(record_errors("validation-record", record))

    def test_passed_record_cannot_include_failed_check(self):
        record = load("examples/validation-record.json")
        record["checks"][0].update(status="failed", failure={"code": "invalid_input", "message": "Rejected"})
        self.assertTrue(record_errors("validation-record", record))


class RequestLocalTimeTests(unittest.TestCase):
    def test_reference_passes(self):
        self.assertEqual(record_errors("approval-request", load("examples/approval-request.json")), [])

    def test_expiry_must_follow_request(self):
        record = load("examples/approval-request.json")
        record["expires_at"] = record["requested_at"]
        self.assertTrue(record_errors("approval-request", record))

    def test_terminal_state_cannot_precede_request(self):
        record = load("examples/approval-envelope.json")["request"]
        record["terminal_at"] = "2026-04-27T00:00:00Z"
        self.assertTrue(record_errors("approval-request", record))

    def test_consumption_must_precede_expiry(self):
        record = load("examples/approval-envelope.json")["request"]
        record["consumed_at"] = record["expires_at"]
        self.assertTrue(record_errors("approval-request", record))


class ApprovalLocalTimeTests(unittest.TestCase):
    def test_reference_and_equal_times_pass(self):
        record = load("examples/approval-envelope.json")["approvals"][0]
        record["recorded_at"] = record["decided_at"]
        self.assertEqual(record_errors("approval-record", record), [])

    def test_recording_cannot_precede_decision(self):
        record = load("examples/approval-envelope.json")["approvals"][0]
        record["recorded_at"] = "2026-04-27T00:00:00Z"
        self.assertTrue(record_errors("approval-record", record))


class StandingGrantLocalProofTests(unittest.TestCase):
    def test_reference_passes(self):
        record = load("examples/standing-grant-envelope.json")["approvals"][0]
        self.assertEqual(record_errors("approval-record", record), [])

    def test_use_number_cannot_exceed_ceiling(self):
        record = load("examples/standing-grant-envelope.json")["approvals"][0]
        record["standing_grant"]["use_number"] = record["standing_grant"]["max_uses"] + 1
        self.assertTrue(record_errors("approval-record", record))

    def test_expiry_is_exclusive(self):
        record = load("examples/standing-grant-envelope.json")["approvals"][0]
        record["standing_grant"]["expires_at"] = record["decided_at"]
        self.assertTrue(record_errors("approval-record", record))


class IssuedGrantLocalProofTests(unittest.TestCase):
    def test_reference_passes(self):
        record = load("examples/grant-issuing-envelope.json")["approvals"][0]
        self.assertEqual(record_errors("approval-record", record), [])

    def test_expiry_must_follow_issuance(self):
        record = load("examples/grant-issuing-envelope.json")["approvals"][0]
        record["issued_grant"]["expires_at"] = record["issued_grant"]["granted_at"]
        self.assertTrue(record_errors("approval-record", record))

    def test_issuance_cannot_precede_decision(self):
        record = load("examples/grant-issuing-envelope.json")["approvals"][0]
        record["issued_grant"]["granted_at"] = "2026-04-27T00:00:00Z"
        self.assertTrue(record_errors("approval-record", record))


class ReviewLocalIdentityTests(unittest.TestCase):
    def test_reference_passes(self):
        self.assertEqual(record_errors("review-snapshot", load("examples/review-snapshot.json")), [])

    def test_content_cannot_name_another_proposal(self):
        record = load("examples/review-snapshot.json")
        record["content"]["action_identity"]["proposal_id"] = "another-proposal"
        record["content_hash"] = digest(record["content"])
        self.assertTrue(record_errors("review-snapshot", record))

    def test_review_cannot_be_rendered_after_shown_expiry(self):
        record = load("examples/review-snapshot.json")
        record["rendered_at"] = "2026-04-29T00:00:00Z"
        self.assertTrue(record_errors("review-snapshot", record))


class DispatchEvidenceTimeTests(unittest.TestCase):
    def test_reference_passes(self):
        record = load("examples/recovered-envelope.json")["dispatches"][1]
        self.assertEqual(record_errors("dispatch-record", record), [])

    def test_reconciliation_cannot_postdate_record(self):
        record = load("examples/recovered-envelope.json")["dispatches"][1]
        record["reconciliation"]["checked_at"] = "2026-04-29T00:00:00Z"
        self.assertTrue(record_errors("dispatch-record", record))

    def test_grant_cannot_be_issued_after_invocation(self):
        record = load("examples/granted-envelope.json")["dispatches"][0]
        record["execution_grant"]["issued_at"] = "2026-04-29T00:00:00Z"
        self.assertTrue(record_errors("dispatch-record", record))


