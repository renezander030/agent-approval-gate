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


class IncludedValidationTests(unittest.TestCase):
    def test_all_validation_records_are_checked(self):
        envelope = load("examples/approval-envelope.json")
        record = deepcopy(envelope["validations"][0])
        record["validation_id"] = "validation_extra"
        envelope["validations"].append(record)
        witness = deepcopy(next(e for e in envelope["audit_events"] if e["event_type"] == "validation.passed"))
        witness["event_id"] = "event_extra_validation"
        witness["references"]["validation_id"] = record["validation_id"]
        envelope["audit_events"].insert(2, witness)
        refresh_audit(envelope)
        self.assertEqual(validate_envelope(envelope), [])
        record["checks"][-1] = deepcopy(record["checks"][0])
        self.assertIn("validation record repeats a check name", validate_envelope(envelope))


class PolicyChannelTests(unittest.TestCase):
    def test_signature_channels_must_be_allowed(self):
        policy = load("examples/approval-policy.json")
        policy["requirements"]["allowed_channels"] = ["email"]
        policy["requirements"]["signature_required_channels"] = ["cli"]
        self.assertIn("signature-required channels must also be allowed channels", record_errors("approval-policy", policy))

    def test_allowed_signature_channel_passes(self):
        policy = load("examples/approval-policy.json")
        policy["requirements"]["allowed_channels"] = ["email"]
        policy["requirements"]["signature_required_channels"] = ["email"]
        self.assertEqual(record_errors("approval-policy", policy), [])


class RevocationProofTests(unittest.TestCase):
    def test_reference_passes(self):
        self.assertEqual(record_errors("approval-request", load("examples/revoked-envelope.json")["request"]), [])

    def test_revocation_must_match_terminal_time(self):
        request = load("examples/revoked-envelope.json")["request"]
        request["revocation"]["revoked_at"] = request["requested_at"]
        self.assertIn("revoked request terminal_at disagrees with revocation time", record_errors("approval-request", request))

    def test_revocation_must_precede_expiry(self):
        request = load("examples/revoked-envelope.json")["request"]
        request["revocation"]["revoked_at"] = request["expires_at"]
        request["terminal_at"] = request["expires_at"]
        self.assertIn("revocation occurred at or after request expiry", record_errors("approval-request", request))


class SupersessionProofTests(unittest.TestCase):
    def test_reference_passes(self):
        self.assertEqual(record_errors("approval-request", load("examples/superseded-envelope.json")["request"]), [])

    def test_successor_cannot_be_this_request_or_proposal(self):
        for field in ("request_id", "proposal_id"):
            with self.subTest(field=field):
                request = load("examples/superseded-envelope.json")["request"]
                request["superseded_by"][field] = request[field]
                self.assertIn("superseded request names itself as its successor", record_errors("approval-request", request))


class EscalationProofTests(unittest.TestCase):
    def test_reference_passes(self):
        self.assertEqual(record_errors("approval-request", load("examples/escalated-envelope.json")["request"]), [])

    def test_local_policy_and_pending_window_are_enforced(self):
        for change in ("no_policy", "early", "late", "actor", "order"):
            with self.subTest(change=change):
                request = load("examples/escalated-envelope.json")["request"]
                escalation = request["escalations"][0]
                if change == "no_policy":
                    request["policy"]["requirements"].pop("escalation")
                elif change == "early":
                    escalation["escalated_at"] = request["requested_at"]
                elif change == "late":
                    escalation["escalated_at"] = request["terminal_at"]
                elif change == "actor":
                    escalation["notified_actor_ids"] = ["other@example.invalid"]
                else:
                    later = deepcopy(escalation)
                    later["escalated_at"] = "2026-04-28T09:14:29Z"
                    request["escalations"].insert(0, later)
                self.assertTrue(record_errors("approval-request", request))


class RelayProofTests(unittest.TestCase):
    def test_reference_passes(self):
        self.assertEqual(record_errors("approval-request", load("examples/delegated-envelope.json")["request"]), [])

    def test_relay_must_remain_in_request_window(self):
        for time in ("2026-04-27T00:00:00Z", "2026-04-29T00:00:00Z"):
            with self.subTest(time=time):
                request = load("examples/delegated-envelope.json")["request"]
                request["relay"][0]["relayed_at"] = time
                self.assertTrue(record_errors("approval-request", request))

    def test_relay_times_must_be_monotonic(self):
        request = load("examples/delegated-envelope.json")["request"]
        later = deepcopy(request["relay"][0])
        later["call_id"] = "call_other_ancestor"
        later["relayed_at"] = "2026-04-28T09:14:28Z"
        request["relay"].insert(0, later)
        self.assertIn("relay times are not monotonic", record_errors("approval-request", request))


class RejectionLiftProofTests(unittest.TestCase):
    def test_lift_must_name_an_earlier_request(self):
        approval = load("examples/approval-envelope.json")["approvals"][0]
        approval["lifted_rejection"] = {"request_id": approval["request_id"], "approval_id": "approval_previous"}
        self.assertTrue(record_errors("approval-record", approval))

    def test_distinct_earlier_request_can_be_composed(self):
        approval = load("examples/approval-envelope.json")["approvals"][0]
        approval["lifted_rejection"] = {"request_id": "request_previous", "approval_id": "approval_previous"}
        self.assertEqual(record_errors("approval-record", approval), [])


class TraceProofTests(unittest.TestCase):
    def test_reference_records_pass(self):
        envelope = load("examples/traced-envelope.json")
        self.assertEqual(record_errors("approval-request", envelope["request"]), [])
        for event in envelope["audit_events"]:
            self.assertEqual(record_errors("audit-event", event), [])

    def test_zero_identifiers_are_rejected_in_requests(self):
        for trace, parent in (("0" * 32, "1" * 16), ("1" * 32, "0" * 16)):
            with self.subTest(trace=trace, parent=parent):
                request = load("examples/traced-envelope.json")["request"]
                request["trace_context"]["traceparent"] = f"00-{trace}-{parent}-01"
                self.assertTrue(record_errors("approval-request", request))

    def test_zero_parent_is_rejected_in_audit_records_and_envelopes(self):
        envelope = load("examples/traced-envelope.json")
        event = next(e for e in envelope["audit_events"] if "trace_context" in e)
        parts = event["trace_context"]["traceparent"].split("-")
        parts[2] = "0" * 16
        event["trace_context"]["traceparent"] = "-".join(parts)
        refresh_audit(envelope)
        self.assertTrue(record_errors("audit-event", event))
        self.assertTrue(any("parent ID" in e for e in validate_envelope(envelope)))
