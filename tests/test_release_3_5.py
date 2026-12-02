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


def lift(envelope: dict, rejection: dict) -> dict:
    """The human approval of this lifecycle, naming an earlier human rejection it lifts."""
    lifting = deepcopy(envelope)
    lifting["approvals"][0]["lifted_rejection"] = {
        "request_id": rejection["request"]["request_id"],
        "approval_id": rejection["approvals"][0]["approval_id"],
    }
    return rebind_approval(lifting)


def refuses_rejected(errors: list[str]) -> bool:
    return any("auto approves an action a human rejected" in error for error in errors)


class LiftedRejectionTests(unittest.TestCase):
    """An exact human rejection stays final over standing grants until a human lifts it."""

    def setUp(self) -> None:
        self.rejected = earlier_lifecycle(load("examples/rejected-envelope.json"), days=2)
        self.lifting = lift(earlier_lifecycle(load("examples/approval-envelope.json")), self.rejected)
        self.granted = load("examples/standing-grant-envelope.json")

    def test_lifting_lifecycle_is_valid_alone(self) -> None:
        self.assertEqual(validate_envelope(self.lifting), [])

    def test_standing_grant_stays_refused_without_a_lift(self) -> None:
        self.assertTrue(refuses_rejected(collection_errors([self.rejected, self.granted])))

    def test_a_plain_human_approval_does_not_lift(self) -> None:
        approved = earlier_lifecycle(load("examples/approval-envelope.json"))
        self.assertTrue(refuses_rejected(collection_errors([self.rejected, approved, self.granted])))

    def test_lifted_rejection_lets_the_grant_apply_again(self) -> None:
        self.assertEqual(collection_errors([self.rejected, self.lifting, self.granted]), [])

    def test_auto_approval_before_the_lift_stays_refused(self) -> None:
        rejected = earlier_lifecycle(load("examples/rejected-envelope.json"))
        lifting = lift(load("examples/approval-envelope.json"), rejected)
        errors = collection_errors([rejected, lifting, self.granted])
        self.assertTrue(refuses_rejected(errors), errors)

    def test_unrelated_request_keeps_its_grant(self) -> None:
        payload = deepcopy(self.granted["proposal"]["payload"])
        payload["subject"] = "Re: another question"
        unrelated = rebind_action(self.granted, "email.send", payload)
        self.assertFalse(refuses_rejected(collection_errors([self.rejected, unrelated])))

    def test_lift_must_be_for_the_same_action(self) -> None:
        payload = deepcopy(self.lifting["proposal"]["payload"])
        payload["subject"] = "Re: another question"
        other = lift(rebind_action(earlier_lifecycle(load("examples/approval-envelope.json")), "email.send", payload), self.rejected)
        errors = collection_errors([self.rejected, other, self.granted])
        self.assertTrue(any("which rejected another action" in error for error in errors), errors)
        self.assertTrue(refuses_rejected(errors), errors)

    def test_lift_must_name_the_rejections_request(self) -> None:
        lifting = deepcopy(self.lifting)
        lifting["approvals"][0]["lifted_rejection"]["request_id"] = "req_2026-04-25_other"
        errors = collection_errors([self.rejected, rebind_approval(lifting), self.granted])
        self.assertTrue(any("which belongs to another request" in error for error in errors), errors)
        self.assertTrue(refuses_rejected(errors), errors)

    def test_lift_cannot_predate_the_rejection(self) -> None:
        rejected = earlier_lifecycle(load("examples/rejected-envelope.json"))
        lifting = lift(earlier_lifecycle(load("examples/approval-envelope.json"), days=2), rejected)
        errors = collection_errors([rejected, lifting, self.granted])
        self.assertTrue(any("no later than it was made" in error for error in errors), errors)
        self.assertTrue(refuses_rejected(errors), errors)

    def test_lift_at_the_rejections_own_instant_is_refused(self) -> None:
        lifting = deepcopy(self.lifting)
        lifting["approvals"][0]["decided_at"] = self.rejected["approvals"][0]["decided_at"]
        errors = collection_errors([self.rejected, rebind_approval(lifting), self.granted])
        self.assertTrue(any("no later than it was made" in error for error in errors), errors)
        self.assertTrue(refuses_rejected(errors), errors)

    def test_lift_naming_an_unknown_rejection_is_refused(self) -> None:
        lifting = deepcopy(self.lifting)
        lifting["approvals"][0]["lifted_rejection"]["approval_id"] = "approval_2026-04-26_misspelt"
        errors = collection_errors([self.rejected, rebind_approval(lifting), self.granted])
        self.assertTrue(any("names no human rejection in the set" in error for error in errors), errors)
        self.assertTrue(refuses_rejected(errors), errors)

    def test_lift_naming_a_non_rejection_is_refused(self) -> None:
        approved = earlier_lifecycle(load("examples/approval-envelope.json"), days=2)
        lifting = lift(earlier_lifecycle(load("examples/approval-envelope.json")), approved)
        errors = collection_errors([approved, lifting])
        self.assertTrue(any("names no human rejection in the set" in error for error in errors), errors)

    def test_lift_cannot_name_its_own_request(self) -> None:
        lifting = lift(self.lifting, self.lifting)
        self.assertTrue(any("of its own request" in error for error in validate_envelope(lifting)))

    def test_only_a_human_approval_lifts(self) -> None:
        granted = deepcopy(self.granted)
        granted["approvals"][0]["lifted_rejection"] = {
            "request_id": self.rejected["request"]["request_id"],
            "approval_id": self.rejected["approvals"][0]["approval_id"],
        }
        self.assertNotEqual(validate_envelope(rebind_approval(granted)), [])


class UntrustedEffectHintTests(unittest.TestCase):
    """Effect hints a tool server declared can tighten the gate but never relax it."""

    def setUp(self) -> None:
        self.envelope = load("examples/standing-grant-envelope.json")

    def declared_by(self, source: str | None) -> dict:
        envelope = deepcopy(self.envelope)
        for record in (envelope["proposal"], *(s["content"] for s in envelope["review_snapshots"])):
            if source is None:
                record.pop("effects_source", None)
            else:
                record["effects_source"] = source
        return rebind_action(envelope, "email.send", envelope["proposal"]["payload"])

    def test_gate_verified_hints_keep_their_auto_approval(self) -> None:
        self.assertEqual(validate_envelope(self.declared_by("gate")), [])

    def test_tool_server_hints_cannot_waive_a_human(self) -> None:
        self.assertIn("effects destructive cannot be auto approved", validate_envelope(self.declared_by("tool_server")))

    def test_harmless_untrusted_hints_cannot_waive_any_effect_requirement(self) -> None:
        for source in (None, "tool_server", "agent"):
            for required in ("destructive", "open_world", "not_idempotent", "not_read_only"):
                with self.subTest(source=source, required=required):
                    envelope = self.declared_by(source)
                    for record in (envelope["proposal"], envelope["review_snapshots"][0]["content"]):
                        record["effects"] = dict(read_only=True, destructive=False, idempotent=True, open_world=False)
                    envelope["request"]["policy"]["requirements"]["human_required_effects"] = [required]
                    envelope = rebind_action(envelope, "email.send", envelope["proposal"]["payload"])
                    errors = validate_envelope(envelope)
                    self.assertIn(f"effects {required} cannot be auto approved", errors)
                    self.assertIn(f"effects {required} require a human approval", errors)

    def test_destructive_server_hint_tightens_auto_approval(self) -> None:
        envelope = self.declared_by("tool_server")
        for record in (envelope["proposal"], envelope["review_snapshots"][0]["content"]):
            record["effects"]["destructive"] = True
        envelope = rebind_action(envelope, "email.send", envelope["proposal"]["payload"])
        self.assertIn("effects destructive cannot be auto approved", validate_envelope(envelope))

    def test_untrusted_hints_allow_a_present_human(self) -> None:
        envelope = load("examples/approval-envelope.json")
        for record in (envelope["proposal"], envelope["review_snapshots"][0]["content"]):
            record["effects_source"] = "tool_server"
        envelope["request"]["policy"]["requirements"]["human_required_effects"] = ["destructive"]
        envelope = rebind_action(envelope, "email.send", envelope["proposal"]["payload"])
        self.assertEqual(validate_envelope(envelope), [])

    def test_harmless_hints_do_not_override_policy_rules(self) -> None:
        for effect in ("require_approval", "deny"):
            with self.subTest(effect=effect):
                envelope = self.declared_by("tool_server")
                policy = envelope["request"]["policy"]
                policy["requirements"]["human_required_effects"] = []
                policy["matched_rules"].append(dict(rule_id="human-rule", effect=effect))
                self.assertIn(f"policy outcome does not follow its matched rules (expected {effect})",
                              validate_envelope(envelope))

    def test_harmless_hint_cannot_override_human_only_policy(self) -> None:
        envelope = self.declared_by("tool_server")
        requirements = envelope["request"]["policy"]["requirements"]
        requirements["human_required_effects"] = []
        self.assertEqual(validate_envelope(envelope), [])
        requirements["human_only"] = True
        self.assertEqual(validate_envelope(envelope), ["envelope fails structural validation"])

    def test_harmless_hints_do_not_expand_a_scoped_grant(self) -> None:
        envelope = self.declared_by("tool_server")
        envelope["request"]["policy"]["requirements"]["human_required_effects"] = []
        envelope["approvals"][0]["standing_grant"]["scope"]["targets"] = {"to": ["other@example.com"]}
        self.assertTrue(any("standing grant does not cover target to" in e for e in validate_envelope(envelope)))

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


class PointerNumberTests(unittest.TestCase):
    """A value ceiling reads its number through the same RFC 6901 pointer rules as patch review."""

    def test_escaped_tokens_and_indexes(self) -> None:
        from validate_contracts import pointer_number
        document = {"a/b": {"m~n": [3, 7.5]}}
        self.assertEqual(pointer_number(document, "/a~1b/m~0n/1"), 7.5)

    def test_malformed_pointers_name_no_number(self) -> None:
        from validate_contracts import pointer_number
        document = {"items": [1, 2], "~2": 4}
        for pointer in ("/items/01", "/items/-", "/items/2", "/~2", "items/0"):
            with self.subTest(pointer=pointer):
                self.assertIsNone(pointer_number(document, pointer))


class GrantValueCeilingTests(unittest.TestCase):
    """A standing grant can cap a numeric argument per use and over all its uses."""

    def setUp(self) -> None:
        base = load("examples/standing-grant-envelope.json")
        payload = {"service": "billing", "operation": "refunds.create", "method": "POST", "body": {"amount_minor": 4500, "currency": "EUR"}}
        self.envelope = rebind_action(base, "api.call", payload)
        self.approval = self.envelope["approvals"][0]
        self.approval["standing_grant"]["scope"]["action_types"] = ["api.call"]
        # In force for both lifecycles of the two-use set below.
        self.approval["standing_grant"]["granted_at"] = "2026-04-26T16:02:00Z"

    def limited(self, envelope: dict, **limit: int) -> dict:
        approval = envelope["approvals"][0]
        approval["standing_grant"]["scope"]["value_limit"] = {"pointer": "/body/amount_minor", **limit}
        return rebind_approval(envelope)

    def test_use_inside_the_ceiling(self) -> None:
        self.assertEqual(validate_envelope(self.limited(self.envelope, max_per_use=5000, max_total=20000)), [])

    def test_use_above_the_per_use_ceiling(self) -> None:
        errors = validate_envelope(self.limited(self.envelope, max_per_use=1000, max_total=20000))
        self.assertIn(f"approval {self.approval['approval_id']} exceeds its standing grant's per-use value limit", errors)

    def test_missing_value_fails_closed(self) -> None:
        envelope = self.limited(self.envelope, max_per_use=5000, max_total=20000)
        envelope["approvals"][0]["standing_grant"]["scope"]["value_limit"]["pointer"] = "/body/missing"
        rebind_approval(envelope)
        self.assertIn(f"approval {self.approval['approval_id']} standing grant value /body/missing is not a number in the action",
                      validate_envelope(envelope))

    def test_total_over_all_uses(self) -> None:
        first = self.limited(deepcopy(self.envelope), max_per_use=5000, max_total=8000)
        second = earlier_lifecycle(first)
        second["approvals"][0]["standing_grant"]["use_number"] = 13
        rebind_approval(second)
        self.assertEqual(validate_envelope(second), [])
        errors = collection_errors([second, first])
        self.assertTrue(any("exceed the value limit of standing grant" in error for error in errors), errors)
        within = self.limited(deepcopy(self.envelope), max_per_use=5000, max_total=9000)
        other = earlier_lifecycle(within)
        other["approvals"][0]["standing_grant"]["use_number"] = 13
        rebind_approval(other)
        self.assertFalse(any("value limit" in error for error in collection_errors([other, within])))


class ContinuingAuditExportTests(unittest.TestCase):
    """A second export must continue exactly where the retained previous snapshot ended."""

    def setUp(self) -> None:
        events = load("examples/audit-events.json")
        self.head, self.tail = events[:4], events[4:]
        base = load("examples/audit-snapshot.json")
        self.previous = self.snapshot(base, self.head, "audit_snapshot_2026-04-28_head")
        self.current = self.snapshot(base, self.tail, "audit_snapshot_2026-04-28_tail")

    @staticmethod
    def snapshot(base: dict, events: list, snapshot_id: str) -> dict:
        snapshot = deepcopy(base)
        snapshot.update(snapshot_id=snapshot_id, entry_count=len(events), first_sequence=events[0]["sequence"],
                        last_sequence=events[-1]["sequence"], events_digest=digest(events),
                        root_event_hash=events[-1]["event_hash"], captured_at=events[-1]["recorded_at"])
        return snapshot

    def test_export_continues_the_previous_snapshot(self) -> None:
        self.assertEqual(audit_export_errors(self.tail, self.current, previous=self.previous), [])

    def test_gap_after_the_previous_snapshot(self) -> None:
        self.previous["last_sequence"] = 3
        self.assertIn("audit export does not start right after the previous snapshot",
                      audit_export_errors(self.tail, self.current, previous=self.previous))

    def test_rewritten_history_before_the_export(self) -> None:
        self.previous["root_event_hash"] = "sha256:" + "0" * 64
        self.assertIn("audit export does not continue from the previous snapshot's terminal hash",
                      audit_export_errors(self.tail, self.current, previous=self.previous))

    def test_previous_snapshot_of_another_stream(self) -> None:
        self.previous["stream_id"] = "stream_other"
        self.assertIn("previous audit snapshot belongs to another stream",
                      audit_export_errors(self.tail, self.current, previous=self.previous))

    def test_cli_previous_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            events = write_json(folder, "tail.json", self.tail)
            current = write_json(folder, "tail-snapshot.json", self.current)
            self.previous["last_sequence"] = 3
            previous = write_json(folder, "head-snapshot.json", self.previous)
            code, out = run_cli("--audit-events", events, "--audit-snapshot", current, "--previous-snapshot", previous)
        self.assertEqual(code, 1)
        self.assertIn("does not start right after the previous snapshot", out)


class HashCommandTests(unittest.TestCase):
    """The CLI prints the hashes a gate stores, so an integration can compare its own."""

    def test_proposed_action_hashes(self) -> None:
        request = load("examples/approval-request.json")
        code, out = run_cli("--hash", str(ROOT / "examples/email-reply-approval.json"))
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["action_hash"], request["action_hash"])
        self.assertEqual(result["payload_hash"], digest(load("examples/email-reply-approval.json")["payload"]))

    def test_review_snapshot_content_hash(self) -> None:
        snapshot = load("examples/review-snapshot.json")
        code, out = run_cli("--hash", str(ROOT / "examples/review-snapshot.json"))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["content_hash"], snapshot["content_hash"])

    def test_unknown_document(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            code, out = run_cli("--json", "--hash", write_json(folder, "other.json", {"hello": "world"}))
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out)["ok"])


class StandaloneReviewSnapshotTests(unittest.TestCase):
    """A ReviewSnapshot checked alone proves its own content and payload hashes."""

    def setUp(self) -> None:
        self.snapshot = load("examples/review-snapshot.json")

    def test_reference_snapshot(self) -> None:
        self.assertEqual(record_errors("review-snapshot", self.snapshot), [])

    def test_content_hash_mismatch(self) -> None:
        self.snapshot["content"]["risk"] = "low"
        self.assertIn("review snapshot content_hash does not match its content", record_errors("review-snapshot", self.snapshot))

    def test_payload_hash_mismatch(self) -> None:
        self.snapshot["payload_hash"] = "sha256:" + "0" * 64
        self.assertIn("review snapshot payload_hash does not match the arguments it shows", record_errors("review-snapshot", self.snapshot))


class GithubAnnotationTests(unittest.TestCase):
    """--format github turns each failure into a workflow annotation on its file."""

    def test_failures_become_error_annotations(self) -> None:
        snapshot = load("examples/review-snapshot.json")
        snapshot["payload_hash"] = "sha256:" + "0" * 64
        with tempfile.TemporaryDirectory() as folder:
            path = write_json(folder, "snapshot.json", snapshot)
            code, out = run_cli("--format", "github", "--record", "review-snapshot", path)
        self.assertEqual(code, 1)
        self.assertIn(f"::error file={path},title=agent-approval-gate::review snapshot payload_hash does not match", out)

    def test_annotation_text_is_escaped(self) -> None:
        from validate_contracts import github_annotation
        self.assertEqual(github_annotation("a,b.json", "50%\nnext"), "::error file=a%2Cb.json,title=agent-approval-gate::50%25%0Anext")

    def test_success_is_a_notice(self) -> None:
        code, out = run_cli("--format", "github", "--record", "review-snapshot", str(ROOT / "examples/review-snapshot.json"))
        self.assertEqual(code, 0)
        self.assertIn("::notice title=agent-approval-gate::All 1 inputs passed.", out)

    def test_action_uses_annotations(self) -> None:
        self.assertIn("--format github", (ROOT / "action.yml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
