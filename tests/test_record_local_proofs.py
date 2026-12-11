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


