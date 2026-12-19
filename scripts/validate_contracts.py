#!/usr/bin/env python3
"""Validate schemas, examples, negative vectors, and cross-record invariants."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import math
import re
from copy import deepcopy
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import rfc8785
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource


ROOT = Path(__file__).resolve().parents[1]


def load(path: str | Path) -> Any:
    target = Path(path)
    if not target.is_absolute():
        target = ROOT / target
    return strict_json_loads(target.read_text(encoding="utf-8"))


def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def decode_base64url(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    decoded = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    if encode_base64url(decoded) != value:
        raise ValueError("non-canonical base64url encoding")
    return decoded


def encode_base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _object_without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON property: {key}")
        value[key] = item
    return value


def strict_json_loads(value: str) -> Any:
    def reject_constant(_: str) -> Any:
        raise ValueError("non-finite JSON number")

    def finite_float(value: str) -> float:
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("non-finite JSON number")
        return number

    return json.loads(
        value, object_pairs_hook=_object_without_duplicate_keys,
        parse_constant=reject_constant, parse_float=finite_float,
    )


def webauthn_signature_errors(approval: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    unsigned_approval = {
        key: value for key, value in approval.items() if key != "signatures"
    }
    signed_object_hash = digest(unsigned_approval)
    signatures = approval.get("signatures", [])
    webauthn_signatures = [
        signature
        for signature in signatures
        if signature.get("algorithm") == "webauthn-es256"
    ]
    if webauthn_signatures:
        if approval.get("channel") != "web":
            errors.append("WebAuthn approval must use the web channel")
        actor = approval.get("decided_by", {})
        authentication = actor.get("authentication", {})
        if actor.get("kind") != "human" or not authentication.get("human_present"):
            errors.append("WebAuthn approval must identify a present human")
        if authentication.get("method") != "authenticated_session":
            errors.append("WebAuthn approval must come from an authenticated session")

    for signature in webauthn_signatures:
        key_id = signature["key_id"]
        assertion = signature["webauthn"]
        prefix = f"WebAuthn signature {key_id}"
        if signature["signed_object_hash"] != signed_object_hash:
            errors.append(f"{prefix} does not bind the unsigned approval record")
        if key_id != assertion["credential_id"]:
            errors.append(f"{prefix} key_id does not match credential_id")

        registration_binding = {
            "credential_id": assertion["credential_id"],
            "credential_public_key": assertion["credential_public_key"],
            "rp_id": assertion["rp_id"],
            "actor": approval.get("decided_by", {}).get("identifier"),
            "previous_sign_count": assertion["previous_sign_count"],
        }
        if assertion["registration_evidence"]["digest"] != digest(
            registration_binding
        ):
            errors.append(
                f"{prefix} registration evidence does not bind the credential"
            )

        try:
            client_data_json = decode_base64url(assertion["client_data_json"])
            authenticator_data = decode_base64url(assertion["authenticator_data"])
            public_key_der = decode_base64url(assertion["credential_public_key"])
            signature_value = decode_base64url(signature["value"])
        except (binascii.Error, ValueError, TypeError) as error:
            errors.append(f"{prefix} contains invalid base64url: {error}")
            continue

        try:
            client_data = strict_json_loads(client_data_json.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            errors.append(f"{prefix} contains invalid clientDataJSON: {error}")
            continue
        if not isinstance(client_data, dict):
            errors.append(f"{prefix} clientDataJSON is not an object")
            continue

        expected_challenge = encode_base64url(
            bytes.fromhex(signed_object_hash.removeprefix("sha256:"))
        )
        if client_data.get("type") != "webauthn.get":
            errors.append(f"{prefix} clientDataJSON has the wrong type")
        if client_data.get("challenge") != expected_challenge:
            errors.append(f"{prefix} challenge does not bind the approval record")
        if client_data.get("origin") != assertion["origin"]:
            errors.append(f"{prefix} clientDataJSON origin mismatch")
        if client_data.get("crossOrigin", False) is not False:
            errors.append(f"{prefix} cross-origin assertion is not allowed")
        if "topOrigin" in client_data:
            errors.append(f"{prefix} topOrigin is not allowed by this profile")

        try:
            origin = urlparse(assertion["origin"])
            origin_host = (origin.hostname or "").rstrip(".").lower()
            _ = origin.port
        except ValueError as error:
            errors.append(f"{prefix} origin is invalid: {error}")
            origin = None
            origin_host = ""
        rp_id = assertion["rp_id"].rstrip(".").lower()
        if origin is None or origin.scheme != "https" or not origin_host:
            errors.append(f"{prefix} origin must be an HTTPS origin")
        elif (
            origin.path
            or origin.params
            or origin.query
            or origin.fragment
            or origin.username
            or origin.password
        ):
            errors.append(f"{prefix} origin must not contain extra URL components")
        if origin_host != rp_id and not origin_host.endswith("." + rp_id):
            errors.append(f"{prefix} origin is outside the RP ID scope")

        if len(authenticator_data) < 37:
            errors.append(f"{prefix} authenticator data is shorter than 37 bytes")
            continue
        if len(authenticator_data) != 37:
            errors.append(
                f"{prefix} authenticator data contains unsupported extension data"
            )
        if authenticator_data[:32] != hashlib.sha256(rp_id.encode("utf-8")).digest():
            errors.append(f"{prefix} RP ID hash mismatch")
        flags = authenticator_data[32]
        if not flags & 0x01:
            errors.append(f"{prefix} lacks the user-presence flag")
        if not flags & 0x04:
            errors.append(f"{prefix} lacks the user-verification flag")
        if flags & 0x40:
            errors.append(f"{prefix} assertion unexpectedly contains attested data")
        if flags & 0x80:
            errors.append(f"{prefix} assertion extensions are not supported")
        if flags & 0x22:
            errors.append(f"{prefix} sets a reserved authenticator flag")
        if flags & 0x10 and not flags & 0x08:
            errors.append(f"{prefix} backup state is set without backup eligibility")
        parsed_sign_count = int.from_bytes(authenticator_data[33:37], "big")
        if parsed_sign_count != assertion["sign_count"]:
            errors.append(f"{prefix} sign_count does not match authenticator data")
        previous_sign_count = assertion["previous_sign_count"]
        if parsed_sign_count or previous_sign_count:
            if parsed_sign_count <= previous_sign_count:
                errors.append(f"{prefix} sign counter did not advance")

        try:
            public_key = serialization.load_der_public_key(public_key_der)
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                errors.append(f"{prefix} public key is not an EC key")
                continue
            if not isinstance(public_key.curve, ec.SECP256R1):
                errors.append(f"{prefix} public key is not P-256")
                continue
            signed_data = authenticator_data + hashlib.sha256(client_data_json).digest()
            public_key.verify(
                signature_value,
                signed_data,
                ec.ECDSA(hashes.SHA256()),
            )
        except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError) as error:
            errors.append(f"{prefix} cryptographic verification failed: {error}")
    return errors


# Permission Protocol receipt format, jcs_v2 (permission-protocol/receipt-spec SPEC.md 3.1, 4).
PP_JCS_V2_FIELDS = frozenset({
    "id", "companyId", "idemKey", "agentId", "runId", "requestJson", "inputHash",
    "status", "riskTier", "policyVersion", "reasonCodes", "summary", "receiptVersion",
    "canonicalization", "signatureAlg", "signatureKeyId", "expiresAt", "createdAt",
    "deciderId", "deciderDisplay", "deciderAuthMethod", "resolutionType",
    "attributionConfidence", "scope",
})
PP_JCS_V2_REQUIRED = PP_JCS_V2_FIELDS - {
    "runId", "riskTier", "policyVersion", "reasonCodes", "summary",
    "deciderAuthMethod", "resolutionType",
}
PP_DECISIONS = {"approved": "APPROVED", "rejected": "DENIED"}


def permission_protocol_binding(request_id: str, request_revision: int, action_hash: str) -> str:
    """The idempotency key a gate sends with the request, which the receipt signs as idemKey."""
    return f"agent-approval-gate:{request_id}:{request_revision}:{action_hash}"


def permission_protocol_canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")


def permission_protocol_receipt_errors(
    payload_bytes: bytes, signed_payload_hash: str, key_id: str,
    signature_value: bytes, public_key: bytes,
) -> tuple[list[str], dict[str, Any] | None]:
    """Verify one receipt as SPEC.md 6.2 orders it: digest, key id, signature, canonical form."""
    digest_bytes = hashlib.sha256(payload_bytes).digest()
    if "sha256:" + digest_bytes.hex() != signed_payload_hash:
        return ["payload bytes do not match signed_payload_hash"], None
    try:
        payload = strict_json_loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        return [f"payload is not JSON: {error}"], None
    if not isinstance(payload, dict):
        return ["payload is not a JSON object"], None
    if payload.get("signatureKeyId") != key_id:
        return ["key_id does not match the signed signatureKeyId"], None
    if len(signature_value) != 64 or len(public_key) != 32:
        return ["signature or issuer key has the wrong length for Ed25519"], None
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature_value, digest_bytes)
    except InvalidSignature:
        return ["Ed25519 signature does not verify over the payload digest"], None
    if payload.get("canonicalization") != "jcs_v2":
        return [f"canonicalization {payload.get('canonicalization')!r} is not supported by this profile"], None
    errors: list[str] = []
    if permission_protocol_canonical_bytes(payload) != payload_bytes:
        errors.append("payload bytes are not the jcs_v2 canonical form")
    unknown = sorted(set(payload) - PP_JCS_V2_FIELDS)
    if unknown:
        errors.append("payload carries fields outside jcs_v2: " + ", ".join(unknown))
    missing = sorted(PP_JCS_V2_REQUIRED - set(payload))
    if missing:
        errors.append("payload lacks jcs_v2 fields: " + ", ".join(missing))
    if any(value is None for value in payload.values()):
        errors.append("payload carries a null field")
    if payload.get("signatureAlg") != "ed25519" or payload.get("receiptVersion") != 2:
        errors.append("payload is not an ed25519 receipt of version 2")
    return errors, payload


def permission_protocol_signature_errors(approval: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for signature in approval.get("signatures", []):
        if signature.get("algorithm") != "pp-receipt-ed25519":
            continue
        profile = signature["permission_protocol"]
        receipt_id = profile["receipt_id"]
        prefix = f"Permission Protocol receipt {receipt_id}"
        key_binding = {
            "issuer": profile["issuer"],
            "key_id": signature["key_id"],
            "public_key": profile["issuer_public_key"],
        }
        if profile["key_evidence"]["digest"] != digest(key_binding):
            errors.append(f"{prefix} key evidence does not bind the issuer key")
        try:
            payload_bytes = decode_base64url(profile["payload_bytes"])
            signature_value = decode_base64url(signature["value"])
            public_key = decode_base64url(profile["issuer_public_key"])
        except (binascii.Error, ValueError, TypeError) as error:
            errors.append(f"{prefix} contains invalid base64url: {error}")
            continue
        receipt_errors, payload = permission_protocol_receipt_errors(
            payload_bytes, profile["signed_payload_hash"], signature["key_id"],
            signature_value, public_key,
        )
        errors.extend(f"{prefix} {error}" for error in receipt_errors)
        if payload is None:
            continue

        if payload.get("id") != receipt_id:
            errors.append(f"{prefix} receipt_id does not match the signed id")
        if payload.get("status") != PP_DECISIONS.get(approval["decision"]):
            errors.append(f"{prefix} signed status does not match the {approval['decision']} decision")
        if payload.get("scope") != "production":
            errors.append(f"{prefix} is not a production receipt")
        binding = permission_protocol_binding(
            approval["request_id"], approval["request_revision"], approval["action_hash"],
        )
        if payload.get("idemKey") != binding:
            errors.append(f"{prefix} idemKey does not bind this request and action_hash")
        try:
            request_json = strict_json_loads(payload.get("requestJson", ""))
        except (TypeError, ValueError):
            request_json = None
        constraints = request_json.get("constraints") if isinstance(request_json, dict) else None
        if not isinstance(constraints, dict) or constraints.get("idempotencyKey") != binding:
            errors.append(f"{prefix} signed request does not carry the binding as its idempotency key")

        actor = approval["decided_by"]
        authentication = actor["authentication"]
        if actor["kind"] != "human" or not str(payload.get("deciderId", "")).startswith("user:"):
            errors.append(f"{prefix} does not name a human decider")
        if payload.get("attributionConfidence") not in {"credentialed", "heuristic"}:
            errors.append(f"{prefix} decider attribution is not credentialed or heuristic")
        if not str(payload.get("deciderAuthMethod", "")).startswith("session"):
            errors.append(f"{prefix} decider did not authenticate with a session")
        if authentication.get("evidence_ref") != f"permission-protocol-receipt:{receipt_id}":
            errors.append(f"{prefix} is not the approval's authentication evidence")
        if approval["channel"] != "web":
            errors.append(f"{prefix} approval must use the web channel")
        try:
            if parse_time(payload["createdAt"]) > parse_time(approval["recorded_at"]):
                errors.append(f"{prefix} was signed after the approval was recorded")
        except (KeyError, TypeError, ValueError):
            errors.append(f"{prefix} createdAt is not a timestamp")
    return errors


def approval_signature_errors(approval: dict[str, Any]) -> list[str]:
    return webauthn_signature_errors(approval) + permission_protocol_signature_errors(approval)


@lru_cache(maxsize=1)
def schema_catalog() -> tuple[dict[str, dict[str, Any]], Registry]:
    schemas: dict[str, dict[str, Any]] = {}
    resources: list[tuple[str, Resource[Any]]] = []
    for path in sorted((ROOT / "schemas").rglob("*.json")):
        schema = load(path)
        Draft202012Validator.check_schema(schema)
        identifier = schema.get("$id")
        if not identifier:
            raise ValueError(f"{path.relative_to(ROOT)} has no $id")
        schemas[str(path.relative_to(ROOT))] = schema
        resources.append((identifier, Resource.from_contents(schema)))
    return schemas, Registry().with_resources(resources)


def validator_for(
    schema_path: str, schemas: dict[str, dict[str, Any]], registry: Registry
) -> Draft202012Validator:
    return Draft202012Validator(
        schemas[schema_path], registry=registry, format_checker=FormatChecker()
    )


def _array_index(token: str, length: int, *, add: bool = False) -> int:
    if add and token == "-":
        return length
    if not re.fullmatch(r"0|[1-9][0-9]*", token):
        raise ValueError("invalid JSON Pointer array index")
    index = int(token)
    if index > length or (index == length and not add):
        raise ValueError("JSON Pointer array index is out of bounds")
    return index


def pointer_tokens(path: str) -> list[str]:
    """The unescaped reference tokens of an RFC 6901 JSON Pointer, or ValueError for a malformed one."""
    if not path.startswith("/"):
        raise ValueError(f"JSON Pointer must start with '/': {path}")
    if re.search(r"~(?![01])", path):
        raise ValueError("invalid JSON Pointer escape")
    return [token.replace("~1", "/").replace("~0", "~") for token in path[1:].split("/")]


def _pointer_parent(document: Any, path: str) -> tuple[Any, str]:
    tokens = pointer_tokens(path)
    current = document
    for token in tokens[:-1]:
        if isinstance(current, list):
            current = current[_array_index(token, len(current))]
        elif isinstance(current, dict) and token in current:
            current = current[token]
        else:
            raise ValueError("JSON Pointer parent does not exist")
    return current, tokens[-1]


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(_json_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right))
    return left == right


def apply_operations(document: Any, operations: list[dict[str, Any]]) -> Any:
    result = deepcopy(document)
    for operation in operations:
        op = operation["op"]
        if op not in {"add", "remove", "replace", "test"}:
            raise ValueError(f"unsupported operation: {op}")
        if operation["path"] == "":
            if op == "remove":
                raise ValueError("removing the document root is not supported")
            if op == "test":
                if not _json_equal(result, operation["value"]):
                    raise ValueError("test operation failed at root")
            else:
                result = deepcopy(operation["value"])
            continue
        parent, key = _pointer_parent(result, operation["path"])
        if not isinstance(parent, (dict, list)):
            raise ValueError("JSON Pointer parent is not a container")
        if isinstance(parent, list):
            index = _array_index(key, len(parent), add=op == "add")
        elif op != "add" and key not in parent:
            raise ValueError("JSON Pointer target does not exist")
        if op == "remove":
            if isinstance(parent, list):
                parent.pop(index)
            else:
                del parent[key]
        elif op in {"add", "replace"}:
            value = deepcopy(operation["value"])
            if isinstance(parent, list):
                if op == "add":
                    parent.insert(index, value)
                else:
                    parent[index] = value
            else:
                parent[key] = value
        elif op == "test":
            actual = parent[index] if isinstance(parent, list) else parent[key]
            if not _json_equal(actual, operation["value"]):
                raise ValueError(f"test operation failed at {operation['path']}")
    return result


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def canonicalization_errors() -> list[str]:
    errors: list[str] = []
    corpus = load("tests/canonicalization.json")
    for vector in corpus["vectors"]:
        canonical = rfc8785.dumps(vector["value"])
        if canonical.hex() != vector["canonical_hex"]:
            errors.append(f"canonicalization {vector['name']}: byte vector mismatch")
        if digest(vector["value"]) != vector["digest"]:
            errors.append(f"canonicalization {vector['name']}: digest mismatch")
    for vector in corpus["invalid"]:
        try:
            rfc8785.dumps(vector["value"])
        except Exception:
            pass
        else:
            errors.append(f"canonicalization {vector['name']}: invalid value was accepted")
    return errors


def payload_schema_files(schema_files: dict[str, Path] | None = None) -> dict[str, Path]:
    files = {
        load(path)["$id"]: path
        for path in (ROOT / "schemas" / "actions").glob("*.json")
    }
    files.update(schema_files or {})
    return files


def review_target_fields(
    action: dict[str, Any], schema_files: dict[str, Path] | None = None
) -> list[str] | None:
    """Payload members the approver must see as the target, from the trusted schema."""
    path = payload_schema_files(schema_files).get(action["payload_schema"]["id"])
    if path is None:
        return None
    try:
        fields = load(path).get("x-review-target")
    except (OSError, ValueError):
        return None
    if not isinstance(fields, list) or not all(isinstance(item, str) for item in fields):
        return None
    return fields


def payload_errors(action: dict[str, Any], schema_files: dict[str, Path] | None = None) -> list[str]:
    """Use locally supplied released bytes; never resolve an agent-selected URL."""
    if "payload" not in action:
        return ["effective action has no payload"]
    files = payload_schema_files(schema_files)
    binding = action["payload_schema"]
    path = files.get(binding["id"])
    if path is None:
        return ["payload schema is not available in the trusted local catalog"]
    try:
        schema = load(path)
        if schema["$id"] != binding["id"]:
            return ["payload schema ID mismatch"]
        if f"/v{binding['version']}/" not in binding["id"]:
            return ["payload schema version mismatch"]
        expected_type = schema.get("x-action-type", path.name.removesuffix(".schema.json"))
        if expected_type != action["action_type"]:
            return ["payload schema action type mismatch"]
        file_hash = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if binding["digest"] != file_hash:
            return ["payload schema digest mismatch"]
        Draft202012Validator.check_schema(schema)
        _, registry = schema_catalog()
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
        validator = Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())
        if list(validator.iter_errors(action["payload"])):
            return ["effective payload fails its action schema"]
    except Exception:
        return ["payload schema could not be validated from the trusted catalog"]
    return []


def validate_envelope(envelope: Any, schema_files: dict[str, Path] | None = None) -> list[str]:
    schemas, registry = schema_catalog()
    validator = validator_for("schemas/approval-envelope.schema.json", schemas, registry)
    if list(validator.iter_errors(envelope)):
        return ["envelope fails structural validation"]
    try:
        return semantic_errors(envelope, schema_files)
    except (ValueError, TypeError, KeyError, IndexError, rfc8785.CanonicalizationError):
        return ["envelope contains invalid semantic input"]


def execution_grant_manifest(dispatch: dict[str, Any]) -> dict[str, Any]:
    """The identities a provider or tool can check before it acts: one dispatch of one approved action."""
    return {
        "request_id": dispatch["request_id"],
        "dispatch_id": dispatch["dispatch_id"],
        "proposal_id": dispatch["proposal_id"],
        "action_hash": dispatch["action_hash"],
        "approval_ids": sorted(dispatch["approval_ids"]),
        "authority_snapshot_id": dispatch["authority_snapshot_id"],
        "idempotency_key": dispatch["idempotency_key"],
        "attempt": dispatch["attempt"],
    }


def execution_grant_errors(dispatch: dict[str, Any]) -> list[str]:
    if "execution_grant" not in dispatch:
        return []
    if dispatch["execution_grant"]["digest"] != digest(execution_grant_manifest(dispatch)):
        return [f"dispatch {dispatch['dispatch_id']} execution grant does not bind this dispatch"]
    return []


def dispatch_history_errors(dispatches: list[dict[str, Any]], request: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    previous: dict[str, Any] | None = None
    for record in dispatches:
        if record["retry_allowed"] and record["attempt"] >= record["max_attempts"]:
            errors.append("dispatch at attempt ceiling cannot allow retry")
        reconciled = record["status"].startswith("reconciled_")
        if previous is None:
            if reconciled or record["attempt"] != 1 or "previous_dispatch_id" in record:
                errors.append("dispatch history must start with an initial attempt")
            if request["status"] == "consumed" and record["dispatch_id"] != request["dispatch_id"]:
                errors.append("dispatch history does not start at the consumed dispatch")
        else:
            if record.get("previous_dispatch_id") != previous["dispatch_id"]:
                errors.append("dispatch history previous_dispatch_id linkage is broken")
            for field in ("action_hash", "idempotency_key", "max_attempts"):
                if record[field] != previous[field]:
                    errors.append(f"dispatch history changes {field}")
            if set(record["approval_ids"]) != set(previous["approval_ids"]):
                errors.append("dispatch history changes the consumed approval set")
            if parse_time(record["started_at"]) < parse_time(previous["recorded_at"]):
                errors.append("dispatch history starts before prior outcome was recorded")
            if reconciled:
                if previous["status"] != "outcome_unknown" or record["attempt"] != previous["attempt"]:
                    errors.append("reconciliation must resolve the preceding unknown attempt")
                if previous.get("reconciliation") and record["reconciliation"]["lookup_key_hash"] != previous["reconciliation"]["lookup_key_hash"]:
                    errors.append("reconciliation changed its lookup identity")
                if parse_time(record["reconciliation"]["checked_at"]) < parse_time(previous["recorded_at"]):
                    errors.append("reconciliation evidence predates the unknown outcome")
                if parse_time(record["reconciliation"]["checked_at"]) > parse_time(record["recorded_at"]):
                    errors.append("reconciliation was recorded before its evidence")
            else:
                if previous["status"] not in {"failed", "reconciled_not_applied"} or not previous["retry_allowed"]:
                    errors.append("retry requires authoritative failure or reconciled non-application")
                if record["attempt"] != previous["attempt"] + 1:
                    errors.append("retry attempt numbers must be contiguous")
        previous = record
    return errors


def audit_binding_errors(envelope: dict[str, Any]) -> list[str]:
    """Every lifecycle record has a typed audit witness, and every witness agrees with its record."""
    errors: list[str] = []
    request = envelope["request"]
    event_types = {event["event_type"] for event in envelope["audit_events"]}
    required_event_types = {
        "proposal.received",
        "validation.passed",
        "approval.requested",
        "review.presented",
        "audit.snapshotted",
    }
    for key, event_type in (("approvals", "approval.decided"), ("resolutions", "resolution.emitted"),
                            ("authority_snapshots", "authority.checked")):
        if envelope[key]:
            required_event_types.add(event_type)
    terminal_events = {"expired": "approval.expired", "cancelled": "approval.cancelled", "revoked": "approval.revoked"}
    if request["status"] in terminal_events:
        required_event_types.add(terminal_events[request["status"]])
    missing_event_types = sorted(required_event_types - event_types)
    if missing_event_types:
        errors.append("audit stream lacks required lifecycle events: " + ", ".join(missing_event_types))
    records = {
        "validation_id": {x["validation_id"]: x for x in envelope["validations"]},
        "review_snapshot_id": {x["snapshot_id"]: x for x in envelope["review_snapshots"]},
        "request_id": {request["request_id"]: request},
        "approval_id": {x["approval_id"]: x for x in envelope["approvals"]},
        "resolution_id": {x["resolution_id"]: x for x in envelope["resolutions"]},
        "authority_snapshot_id": {x["authority_snapshot_id"]: x for x in envelope["authority_snapshots"]},
        "dispatch_id": {x["dispatch_id"]: x for x in envelope["dispatches"]},
        "audit_snapshot_id": {envelope["audit_snapshot"]["snapshot_id"]: envelope["audit_snapshot"]},
        "policy_evaluation_id": {request["policy"]["evaluation_id"]: request["policy"]},
    }
    witness_types = {
        "validation_id": {"validation.passed", "validation.rejected"},
        "review_snapshot_id": {"review.presented"},
        "request_id": {"approval.requested"},
        "approval_id": {"approval.decided"},
        "resolution_id": {"resolution.emitted"},
        "authority_snapshot_id": {"authority.checked"},
        "dispatch_id": {"dispatch.not_dispatched", "dispatch.succeeded", "dispatch.failed", "dispatch.outcome_unknown", "dispatch.reconciled"},
        "audit_snapshot_id": {"audit.snapshotted"},
    }
    if envelope["dispatches"] and not event_types & witness_types["dispatch_id"]:
        errors.append("audit stream has no terminal dispatch event")
    for key in witness_types:
        referenced = {event["references"][key] for event in envelope["audit_events"] if key in event["references"]}
        if not set(records[key]).issubset(referenced):
            errors.append(f"audit stream omits a {key} lifecycle reference")
    witnessed: dict[str, set[str]] = {key: set() for key in witness_types}
    event_ids: set[str] = set()
    for event in envelope["audit_events"]:
        if event["event_id"] in event_ids:
            errors.append("audit events reuse event_id")
        event_ids.add(event["event_id"])
        refs = event["references"]
        event_type = event["event_type"]
        for key, value in refs.items():
            if value not in records[key]:
                errors.append(f"audit event references unknown {key}")
                continue
            if event_type in witness_types.get(key, set()):
                witnessed[key].add(value)
        primary_keys = [key for key, types in witness_types.items() if event_type in types]
        for key in primary_keys:
            if key not in refs:
                errors.append(f"audit {event_type} lacks its {key} witness")
        detail = event["detail"]
        primary = next((records[key].get(refs.get(key)) for key in primary_keys if records[key].get(refs.get(key))), None)
        if primary is None:
            continue
        for key in ("action_hash", "payload_hash", "decision", "attempt"):
            if key in detail and key in primary and detail[key] != primary[key]:
                errors.append(f"audit {event_type} {key} disagrees with its record")
        for key in ("approval_id", "request_id", "proposal_id"):
            if key in refs and key in primary and refs[key] != primary[key]:
                errors.append(f"audit {event_type} {key} disagrees with its record")
        if "policy_revision" in detail and detail["policy_revision"] != request["policy"]["revision"]:
            errors.append("audit policy revision mismatch")
        if event_type == "validation.passed" and primary["outcome"] != "passed":
            errors.append("audit validation outcome disagrees with validation record")
        if event_type == "validation.rejected" and primary["outcome"] == "passed":
            errors.append("audit validation outcome disagrees with validation record")
        if event_type == "resolution.emitted" and "reason_code" in detail:
            feedback = primary.get("agent_feedback")
            if not feedback or feedback["reason_code"] != detail["reason_code"]:
                errors.append("audit resolution reason disagrees with agent feedback")
        if event_type == "review.presented" and "review_content_hash" in detail and detail["review_content_hash"] != primary["content_hash"]:
            errors.append("audit review content hash disagrees with snapshot")
        if event_type == "approval.decided":
            if event["actor"]["kind"] != primary["decided_by"]["kind"] or event["actor"]["identifier"] != primary["decided_by"]["identifier"]:
                errors.append("audit decision actor disagrees with approval")
            if parse_time(event["occurred_at"]) != parse_time(primary["decided_at"]):
                errors.append("audit decision time disagrees with approval")
        if event_type.startswith("dispatch."):
            expected = {
                "succeeded": "dispatch.succeeded", "failed": "dispatch.failed",
                "not_dispatched": "dispatch.not_dispatched", "outcome_unknown": "dispatch.outcome_unknown",
                "reconciled_succeeded": "dispatch.reconciled", "reconciled_not_applied": "dispatch.reconciled",
            }[primary["status"]]
            if event_type != expected:
                errors.append("audit dispatch outcome disagrees with dispatch record")
            if "provider_result_hash" in detail and detail["provider_result_hash"] != primary.get("provider", {}).get("result_hash"):
                errors.append("audit provider result hash disagrees with dispatch record")
        witness_time = {
            "validation.passed": "validated_at", "validation.rejected": "validated_at",
            "review.presented": "rendered_at", "approval.requested": "requested_at",
            "resolution.emitted": "emitted_at", "authority.checked": "checked_at",
            "dispatch.succeeded": "completed_at", "dispatch.failed": "completed_at",
            "dispatch.outcome_unknown": "completed_at", "dispatch.not_dispatched": "completed_at",
            "dispatch.reconciled": "completed_at", "audit.snapshotted": "captured_at",
        }.get(event_type)
        if witness_time and parse_time(event["occurred_at"]) != parse_time(primary[witness_time]):
            errors.append("audit witness time disagrees with its record")
    for key, witnesses in witnessed.items():
        if set(records[key]) - witnesses:
            errors.append(f"audit stream lacks typed witnesses for {key}")
    return errors


def policy_snapshot_errors(policy: dict[str, Any]) -> list[str]:
    """The recorded outcome follows the matched rules, and an unavailable evaluator never permits."""
    errors: list[str] = []
    if "matched_rules" in policy:
        rule_ids = [rule["rule_id"] for rule in policy["matched_rules"]]
        if len(rule_ids) != len(set(rule_ids)):
            errors.append("policy matched_rules repeat a rule_id")
        effects = {rule["effect"] for rule in policy["matched_rules"]}
        expected = next((effect for effect in ("deny", "require_approval", "auto_approve") if effect in effects), "deny")
        if policy.get("outcome") != expected:
            errors.append(f"policy outcome does not follow its matched rules (expected {expected})")
    requirements = policy["requirements"]
    if not set(requirements.get("signature_required_channels", [])).issubset(requirements["allowed_channels"]):
        errors.append("signature-required channels must also be allowed channels")
    fallback = policy["requirements"].get("on_evaluator_unavailable", "deny")
    if policy.get("evaluation_status") == "evaluator_unavailable" and policy.get("outcome") != "deny" and fallback != "require_human_approval":
        errors.append("unavailable evaluator must deny unless policy escalates to a human")
    evaluator = policy.get("evaluator", {})
    if evaluator.get("kind") == "external_pdp":
        answered = {"decision_id", "responded_at"} & set(evaluator)
        if policy.get("evaluation_status") == "evaluator_unavailable":
            if answered:
                errors.append("an unavailable policy decision point cannot carry its answer")
        elif len(answered) != 2:
            errors.append("external policy decision lacks its decision_id or response time")
    if "responded_at" in evaluator and parse_time(evaluator["responded_at"]) > parse_time(policy["evaluated_at"]):
        errors.append("policy evaluator responded after the snapshot was taken")
    return errors


def policy_outcome_errors(
    request: dict[str, Any], approvals: list[dict[str, Any]], dispatches: list[dict[str, Any]]
) -> list[str]:
    """Only an explicit, closed policy outcome may select an approval path."""
    errors = policy_snapshot_errors(request["policy"])
    outcome = request["policy"].get("outcome")
    auto_approvals = [item for item in approvals if item["decision"] == "auto_approved"]
    if auto_approvals and outcome != "auto_approve":
        errors.append("auto approval requires an explicit auto_approve policy outcome")
    if outcome == "deny":
        if request["status"] != "failed" or request.get("terminal_reason") != "policy_failed":
            errors.append("denied policy outcome must end the request as policy_failed")
        if any(item["decision"] in {"approved", "auto_approved"} for item in approvals):
            errors.append("denied policy outcome cannot carry an approving decision")
        if any(item["status"] != "not_dispatched" for item in dispatches):
            errors.append("denied policy outcome cannot invoke a provider")
    return errors


# An undeclared hint takes the conservative value, as MCP tool annotations default.
EFFECT_DEFAULTS = {"read_only": False, "destructive": True, "idempotent": False, "open_world": True}
EFFECT_TRIGGERS = {
    "destructive": ("destructive", True), "open_world": ("open_world", True),
    "not_idempotent": ("idempotent", False), "not_read_only": ("read_only", False),
}


def effect_errors(
    proposal: dict[str, Any], review_snapshots: list[dict[str, Any]],
    request: dict[str, Any], approvals: list[dict[str, Any]],
) -> list[str]:
    """Effect hints are shown to the approver as proposed, and chosen effects need a human.

    Hints with tool server, agent, or absent provenance never relax a human requirement:
    each one takes its conservative value when deciding whether a human is required.
    """
    errors: list[str] = []
    declared = proposal.get("effects")
    source = proposal.get("effects_source")
    for snapshot in review_snapshots:
        if snapshot["content"].get("effects") != declared or snapshot["content"].get("effects_source") != source:
            errors.append(f"review snapshot {snapshot['snapshot_id']} changes the effect hints")
    trusted = declared if source == "gate" else None
    hints = {**EFFECT_DEFAULTS, **(trusted or {})}
    required = request["policy"]["requirements"].get("human_required_effects", [])
    fired = [name for name in required if hints[EFFECT_TRIGGERS[name][0]] == EFFECT_TRIGGERS[name][1]]
    if fired:
        if request["policy"].get("outcome") == "auto_approve":
            errors.append("effects " + ", ".join(fired) + " cannot be auto approved")
        if any(item["decision"] in {"approved", "auto_approved"} and item["decided_by"]["kind"] != "human" for item in approvals):
            errors.append("effects " + ", ".join(fired) + " require a human approval")
    return errors


def precondition_errors(
    proposal: dict[str, Any], review_snapshots: list[dict[str, Any]], dispatches: list[dict[str, Any]]
) -> list[str]:
    """The approver sees the expected target state, and only a matched check reaches the provider."""
    errors: list[str] = []
    expected = proposal.get("target_precondition")
    for snapshot in review_snapshots:
        if snapshot["content"].get("target_precondition") != expected:
            errors.append(f"review snapshot {snapshot['snapshot_id']} changes the target precondition")
    for dispatch in dispatches:
        check = dispatch.get("precondition_check")
        if expected is None:
            if check is not None:
                errors.append(f"dispatch {dispatch['dispatch_id']} checks a precondition the action does not declare")
            continue
        if dispatch["status"] in {"succeeded", "failed", "outcome_unknown"}:
            if not check or check["result"] != "matched":
                errors.append(f"dispatch {dispatch['dispatch_id']} invoked without a matched target precondition")
            elif parse_time(check["checked_at"]) > parse_time(dispatch["started_at"]):
                errors.append(f"dispatch {dispatch['dispatch_id']} checked its precondition after invocation")
        if dispatch.get("reason") == "precondition_failed" and (not check or check["result"] == "matched"):
            errors.append(f"dispatch {dispatch['dispatch_id']} refused on a precondition that matched")
    return errors


RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def delegated_agents(proposal: dict[str, Any]) -> set[str]:
    return {hop["agent"]["identity"] for hop in proposal["delegation_chain"]}


def separation_conflicts(identifier: str, request: dict[str, Any], agents: set[str]) -> set[str]:
    """Which separation-of-duties rules bar this identity from deciding the request, given its delegated agents."""
    separation = request["policy"]["requirements"]["separation_of_duties"]
    conflicts: set[str] = set()
    if separation["requester_must_not_approve"] and identifier == request["requested_by"]["identifier"]:
        conflicts.add("requester")
    if separation["agent_must_not_approve"] and identifier in agents:
        conflicts.add("agent")
    if identifier in set(separation.get("excluded_actor_ids", [])):
        conflicts.add("excluded")
    eligible = set(separation.get("eligible_approver_ids", []))
    if eligible and identifier not in eligible:
        conflicts.add("ineligible")
    return conflicts


def pointer_number(document: Any, pointer: str) -> float | None:
    """The number a JSON Pointer names in a document, or None when it names anything else."""
    value = document
    try:
        for token in pointer_tokens(pointer):
            if isinstance(value, dict) and token in value:
                value = value[token]
            elif isinstance(value, list):
                value = value[_array_index(token, len(value))]
            else:
                return None
    except ValueError:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def grant_target_errors(
    label: str, scope: dict[str, Any], proposal: dict[str, Any], schema_files: dict[str, Path] | None
) -> list[str]:
    """A target-scoped grant covers only the review target values it names."""
    targets = scope.get("targets")
    if not targets:
        return []
    errors: list[str] = []
    fields = review_target_fields(proposal, schema_files) or []
    for name, allowed in targets.items():
        if name not in fields:
            errors.append(f"{label} standing grant scopes {name}, which is not a review target")
            continue
        value = proposal["payload"].get(name, [])
        values = value if isinstance(value, list) else [value]
        if any(not isinstance(item, str) or item not in allowed for item in values):
            errors.append(f"{label} standing grant does not cover target {name}")
    return errors


def standing_grant_errors(
    proposal: dict[str, Any], request: dict[str, Any], approvals: list[dict[str, Any]],
    schema_files: dict[str, Path] | None = None,
) -> list[str]:
    """An auto approval under a standing grant stays inside what the granting human allowed."""
    errors: list[str] = []
    requirements = request["policy"]["requirements"]
    agents = delegated_agents(proposal)
    for approval in approvals:
        grant = approval.get("standing_grant")
        label = f"approval {approval['approval_id']}"
        if grant is None:
            if approval["decision"] == "auto_approved" and requirements.get("require_standing_grant"):
                errors.append(f"{label} auto approval lacks a required standing grant")
            continue
        decided_at = parse_time(approval["decided_at"])
        if not parse_time(grant["granted_at"]) <= decided_at < parse_time(grant["expires_at"]):
            errors.append(f"{label} standing grant was not in force when it was used")
        scope = grant["scope"]
        if scope["tenant"] != proposal["tenant"]:
            errors.append(f"{label} standing grant covers another tenant")
        if proposal["action_type"] not in scope["action_types"]:
            errors.append(f"{label} standing grant does not cover {proposal['action_type']}")
        if RISK_ORDER[proposal["risk"]] > RISK_ORDER[scope["max_risk"]]:
            errors.append(f"{label} standing grant does not cover {proposal['risk']} risk")
        errors.extend(grant_target_errors(label, scope, proposal, schema_files))
        limit = scope.get("value_limit")
        if limit is not None:
            value = pointer_number(proposal["payload"], limit["pointer"])
            if value is None:
                errors.append(f"{label} standing grant value {limit['pointer']} is not a number in the action")
            elif value > limit["max_per_use"]:
                errors.append(f"{label} exceeds its standing grant's per-use value limit")
        if grant["use_number"] > grant["max_uses"]:
            errors.append(f"{label} standing grant is used beyond its max_uses")
        conflicts = separation_conflicts(grant["granted_by"]["identifier"], request, agents)
        for conflict, issuer in (("agent", "the delegated agent"), ("requester", "the requester"), ("excluded", "an excluded actor")):
            if conflict in conflicts:
                errors.append(f"{label} standing grant was issued by {issuer}")
        if requirements.get("require_grant_origin") and "origin" not in grant:
            errors.append(f"{label} standing grant does not name the approval that issued it")
    return errors


def grant_issuance_errors(proposal: dict[str, Any], approvals: list[dict[str, Any]]) -> list[str]:
    """Only an approving decision, which the schema ties to a present human, issues a standing grant, from its decision onward."""
    errors: list[str] = []
    for approval in approvals:
        issued = approval.get("issued_grant")
        if issued is None:
            continue
        label = f"approval {approval['approval_id']} issues standing grant {issued['grant_id']}"
        if approval["decision"] != "approved":
            errors.append(f"{label} without approving")
        granted_at = parse_time(issued["granted_at"])
        if granted_at < parse_time(approval["decided_at"]):
            errors.append(f"{label} before its decision")
        if parse_time(issued["expires_at"]) <= granted_at:
            errors.append(f"{label} that expires before it starts")
        if issued["scope"]["tenant"] != proposal["tenant"]:
            errors.append(f"{label} for another tenant")
    return errors


def lifted_rejection_errors(request: dict[str, Any], approvals: list[dict[str, Any]]) -> list[str]:
    """A lift names a human rejection from an earlier lifecycle, never one of its own request."""
    return [
        f"approval {approval['approval_id']} lifts rejection {approval['lifted_rejection']['approval_id']} of its own request"
        for approval in approvals
        if approval.get("lifted_rejection", {}).get("request_id") == request["request_id"]
    ]


def revocation_record_errors(request: dict[str, Any]) -> list[str]:
    """The request alone proves revocation expiry and its terminal timestamp."""
    if request["status"] != "revoked":
        return []
    errors: list[str] = []
    revoked_at = parse_time(request["revocation"]["revoked_at"])
    if revoked_at >= parse_time(request["expires_at"]):
        errors.append("revocation occurred at or after request expiry")
    if parse_time(request["terminal_at"]) != revoked_at:
        errors.append("revoked request terminal_at disagrees with revocation time")
    return errors


def revocation_errors(
    request: dict[str, Any], decision: dict[str, Any] | None, events: list[dict[str, Any]]
) -> list[str]:
    """A revocation withdraws a recorded approval before consumption, never after."""
    errors: list[str] = []
    revocation = request["revocation"]
    revoked_at = parse_time(revocation["revoked_at"])
    if not decision or decision["decision"] not in {"approved", "auto_approved"}:
        errors.append("revoked request lacks an approving decision")
    else:
        if revoked_at < parse_time(decision["recorded_at"]):
            errors.append("revocation predates the approval it withdraws")
        if request["revision"] < decision["request_revision"] + 2:
            errors.append("revoked request lacks decision and revocation revisions")
    errors.extend(revocation_record_errors(request))
    witnesses = [event for event in events if event["event_type"] == "approval.revoked"]
    if len(witnesses) > 1:
        errors.append("audit stream records more than one revocation")
    for event in witnesses:
        if event["references"].get("request_id") != request["request_id"]:
            errors.append("audit approval.revoked lacks its request_id witness")
        if parse_time(event["occurred_at"]) != revoked_at:
            errors.append("audit revocation time disagrees with request")
        actor = revocation["revoked_by"]
        if (event["actor"]["kind"], event["actor"]["identifier"]) != (actor["kind"], actor["identifier"]):
            errors.append("audit revocation actor disagrees with request")
        if event["detail"].get("reason_code", revocation["reason_code"]) != revocation["reason_code"]:
            errors.append("audit revocation reason disagrees with request")
    return errors


def relay_record_errors(request: dict[str, Any]) -> list[str]:
    """A relay's own timestamps stay in the request window and never go backward."""
    errors: list[str] = []
    previous_at: datetime | None = None
    for hop in request.get("relay", []):
        label = f"relay hop {hop['call_id']}"
        relayed_at = parse_time(hop["relayed_at"])
        if not parse_time(request["requested_at"]) <= relayed_at < parse_time(request["expires_at"]):
            errors.append(f"{label} was relayed outside the request window")
        if previous_at is not None and relayed_at < previous_at:
            errors.append("relay times are not monotonic")
        previous_at = relayed_at
    return errors


def relay_errors(
    proposal: dict[str, Any], request: dict[str, Any], approvals: list[dict[str, Any]], events: list[dict[str, Any]]
) -> list[str]:
    """A review climbs the delegation chain through ancestor calls; the relaying agents never decide."""
    errors = relay_record_errors(request)
    relay = request.get("relay", [])
    ancestors = {hop["call_id"]: (index, hop["agent"]["identity"]) for index, hop in enumerate(proposal["delegation_chain"][:-1])}
    previous_index: int | None = None
    for hop in relay:
        label = f"relay hop {hop['call_id']}"
        if hop["call_id"] not in ancestors:
            errors.append(f"{label} is not an ancestor of the proposing call")
        else:
            index, identity = ancestors[hop["call_id"]]
            if hop["agent_identity"] != identity:
                errors.append(f"{label} names another agent than its delegation hop")
            if previous_index is not None and index >= previous_index:
                errors.append("relay hops do not climb the delegation chain nearest first")
            previous_index = index
    relaying_agents = {hop["agent_identity"] for hop in relay}
    for approval in approvals:
        if approval["decided_by"]["identifier"] in relaying_agents:
            errors.append(f"approval {approval['approval_id']} was decided by a relaying agent")
    witnesses = [event for event in events if event["event_type"] == "approval.relayed"]
    expected = {(hop["call_id"], parse_time(hop["relayed_at"]), hop["agent_identity"]) for hop in relay}
    observed = {(event["detail"].get("metadata", {}).get("call_id"), parse_time(event["occurred_at"]), event["actor"]["identifier"])
                for event in witnesses if event["references"].get("request_id") == request["request_id"]}
    if len(witnesses) != len(relay) or observed != expected:
        errors.append("audit approval.relayed witnesses disagree with the request relay")
    return errors


def review_window_errors(request: dict[str, Any]) -> list[str]:
    """A request leaves its approver at least the review time its policy promises."""
    minimum = request["policy"]["requirements"].get("minimum_review_seconds")
    if minimum is None:
        return []
    window = (parse_time(request["expires_at"]) - parse_time(request["requested_at"])).total_seconds()
    if window < minimum:
        return ["request gives the approver less than the policy's minimum review window"]
    return []


def policy_refusal_errors(request: dict[str, Any]) -> list[str]:
    """A policy refusal names the evaluation and the rules that actually denied, so it can be traced."""
    refusal = request.get("policy_refusal")
    if refusal is None:
        return []
    policy = request["policy"]
    errors: list[str] = []
    if policy.get("outcome") != "deny":
        errors.append("policy refusal on a request the policy did not deny")
    if refusal["evaluation_id"] != policy["evaluation_id"]:
        errors.append("policy refusal cites another policy evaluation")
    denying = {rule["rule_id"] for rule in policy.get("matched_rules", []) if rule["effect"] == "deny"}
    for rule_id in refusal.get("rule_ids", []):
        if rule_id not in denying:
            errors.append(f"policy refusal names rule {rule_id} that did not deny")
    reason = refusal["reason_code"]
    unavailable = policy.get("evaluation_status") == "evaluator_unavailable"
    consistent = {
        "denied_by_rule": bool(denying) and bool(refusal.get("rule_ids")),
        "no_matching_rule": policy.get("matched_rules") == [] and "rule_ids" not in refusal,
        "evaluator_unavailable": unavailable and "rule_ids" not in refusal,
    }[reason]
    if not consistent or (unavailable and reason != "evaluator_unavailable"):
        errors.append("policy refusal reason disagrees with the policy snapshot")
    return errors


def supersession_record_errors(request: dict[str, Any]) -> list[str]:
    """A successor must have a distinct request and proposal identity."""
    if request.get("terminal_reason") != "superseded":
        return []
    successor = request["superseded_by"]
    if successor["request_id"] == request["request_id"] or successor["proposal_id"] == request["proposal_id"]:
        return ["superseded request names itself as its successor"]
    return []


def supersession_errors(request: dict[str, Any], approvals: list[dict[str, Any]], events: list[dict[str, Any]]) -> list[str]:
    """A superseded request points at its successor, and nothing decides it after it was replaced."""
    if request.get("terminal_reason") != "superseded":
        return []
    errors: list[str] = []
    errors.extend(supersession_record_errors(request))
    superseded_at = parse_time(request["terminal_at"])
    for approval in approvals:
        if parse_time(approval["decided_at"]) >= superseded_at:
            errors.append(f"approval {approval['approval_id']} answers a request that was superseded")
    for event in events:
        if event["event_type"] == "approval.cancelled" and event["detail"].get("reason_code", "superseded") != "superseded":
            errors.append("audit cancellation reason disagrees with the supersession")
    return errors


def trace_id(context: dict[str, Any]) -> str:
    return context["traceparent"].split("-")[1]


def trace_context_record_errors(record: dict[str, Any]) -> list[str]:
    """W3C correlation identifiers cannot be all zeroes, even on one record."""
    if "trace_context" not in record:
        return []
    _, trace, parent, _ = record["trace_context"]["traceparent"].split("-")
    errors: list[str] = []
    if set(trace) == {"0"}:
        errors.append("trace context has an invalid trace ID")
    if set(parent) == {"0"}:
        errors.append("trace context has an invalid parent ID")
    return errors


def trace_context_errors(request: dict[str, Any], events: list[dict[str, Any]]) -> list[str]:
    """Trace context correlates one lifecycle with one agent run; it never mixes traces."""
    errors: list[str] = []
    expected = trace_id(request["trace_context"]) if "trace_context" in request else None
    errors.extend(f"request {error}" for error in trace_context_record_errors(request))
    for event in events:
        if "trace_context" not in event:
            continue
        errors.extend(trace_context_record_errors(event))
        if expected is None:
            errors.append(f"audit event {event['event_id']} carries a trace context the request does not")
        elif trace_id(event["trace_context"]) != expected:
            errors.append(f"audit event {event['event_id']} belongs to another trace")
    return errors


def escalation_record_errors(request: dict[str, Any]) -> list[str]:
    """Check escalation timing and recipients without requiring audit witnesses."""
    errors: list[str] = []
    escalations = request.get("escalations", [])
    policy = request["policy"]["requirements"].get("escalation")
    if escalations and policy is None:
        return ["request escalated without a policy escalation"]
    earliest = parse_time(request["requested_at"]) + timedelta(seconds=policy["after_seconds"]) if policy else None
    pending_until = parse_time(request.get("terminal_at", request["expires_at"]))
    previous: datetime | None = None
    for item in escalations:
        escalated_at = parse_time(item["escalated_at"])
        label = f"escalation at {item['escalated_at']}"
        if earliest and escalated_at < earliest:
            errors.append(f"{label} came before the policy's escalation delay")
        if escalated_at >= pending_until:
            errors.append(f"{label} happened after the request left pending")
        if previous is not None and escalated_at < previous:
            errors.append("escalation times are not monotonic")
        previous = escalated_at
        if not set(item["notified_actor_ids"]) <= set(policy["notify_actor_ids"]):
            errors.append(f"{label} notified an actor the policy does not name")
    return errors


def escalation_errors(request: dict[str, Any], events: list[dict[str, Any]]) -> list[str]:
    """Escalation notifies the actors the policy names after its delay, while the request is pending, and nothing more."""
    errors = escalation_record_errors(request)
    escalations = request.get("escalations", [])
    witnesses = [event for event in events if event["event_type"] == "approval.escalated"]
    expected = sorted((parse_time(item["escalated_at"]), item["channel"]) for item in escalations)
    observed = sorted((parse_time(event["occurred_at"]), event["detail"].get("channel")) for event in witnesses
                      if event["references"].get("request_id") == request["request_id"])
    if len(witnesses) != len(escalations) or observed != expected:
        errors.append("audit approval.escalated witnesses disagree with the request escalations")
    return errors


def pending_notice_errors(notice: dict[str, Any]) -> list[str]:
    """A pending notice points forward in time: it is issued before the deadline and asks for a check before it."""
    errors: list[str] = []
    label = f"pending notice {notice['notice_id']}"
    issued_at, expires_at = parse_time(notice["issued_at"]), parse_time(notice["expires_at"])
    if issued_at >= expires_at:
        errors.append(f"{label} was issued at or after its deadline")
    if "next_check_at" in notice and not issued_at < parse_time(notice["next_check_at"]) <= expires_at:
        errors.append(f"{label} next_check_at is outside its pending window")
    return errors


def lifecycle_notice_errors(envelope: dict[str, Any]) -> list[str]:
    """Every pending notice describes this request while it was pending, to a call in its delegation chain."""
    errors: list[str] = []
    proposal, request = envelope["proposal"], envelope["request"]
    chain_calls = {hop["call_id"] for hop in proposal["delegation_chain"]}
    used_channels = {item["channel"] for item in request["channels"]}
    pending_until = parse_time(request.get("terminal_at", request["expires_at"]))
    notice_ids: set[str] = set()
    for notice in envelope.get("pending_notices", []):
        label = f"pending notice {notice['notice_id']}"
        if notice["notice_id"] in notice_ids:
            errors.append("pending notices reuse notice_id")
        notice_ids.add(notice["notice_id"])
        errors.extend(pending_notice_errors(notice))
        for field in ("request_id", "proposal_id", "call_id", "tenant", "action_hash"):
            if notice[field] != request[field]:
                errors.append(f"{label} {field} does not match the request")
        if notice["recipient_call_id"] not in chain_calls:
            errors.append(f"{label} is addressed outside the delegation chain")
        if notice["expires_at"] != request["expires_at"]:
            errors.append(f"{label} misstates the request deadline")
        issued_at = parse_time(notice["issued_at"])
        if not parse_time(request["requested_at"]) <= issued_at < pending_until:
            errors.append(f"{label} was issued while the request was not pending")
        if issued_at > parse_time(envelope["captured_at"]):
            errors.append("envelope capture predates a contained record")
        if notice["request_revision"] >= request["revision"]:
            errors.append(f"{label} cites a revision after the request left pending")
        if not set(notice.get("channels", [])) <= used_channels:
            errors.append(f"{label} names a channel the request did not use")
    return errors


def audit_event_hash(event: dict[str, Any]) -> str:
    """The hash an audit event commits to: the digest of every field except event_hash itself."""
    return digest({key: value for key, value in event.items() if key != "event_hash"})


def audit_link_errors(
    event: dict[str, Any], sequence: int, previous_hash: str | None, previous_recorded_at: datetime | None,
) -> list[str]:
    """One link of an audit hash chain: its place in the sequence, its hashes and its recording time."""
    errors: list[str] = []
    if event["sequence"] != sequence:
        errors.append("audit sequence is not contiguous")
    if event["previous_event_hash"] != previous_hash:
        errors.append(f"audit event {event['event_id']} has a broken previous hash")
    if event["event_hash"] != audit_event_hash(event):
        errors.append(f"audit event {event['event_id']} hash mismatch")
    recorded_at = parse_time(event["recorded_at"])
    if recorded_at < parse_time(event["occurred_at"]):
        errors.append(f"audit event {event['event_id']} was recorded before it occurred")
    if previous_recorded_at and recorded_at < previous_recorded_at:
        errors.append("audit event recording times are not monotonic")
    return errors


def audit_snapshot_errors(events: list[dict[str, Any]], snapshot: dict[str, Any]) -> list[str]:
    """Whether an AuditSnapshot manifest describes exactly this non-empty event range."""
    errors: list[str] = []
    if snapshot["entry_count"] != len(events):
        errors.append("audit snapshot entry_count is incomplete")
    if snapshot["first_sequence"] != events[0]["sequence"]:
        errors.append("audit snapshot first_sequence mismatch")
    if snapshot["last_sequence"] != events[-1]["sequence"]:
        errors.append("audit snapshot last_sequence mismatch")
    if snapshot["events_digest"] != digest(events):
        errors.append("audit snapshot events_digest mismatch")
    if snapshot["root_event_hash"] != events[-1]["event_hash"]:
        errors.append("audit snapshot root_event_hash mismatch")
    if parse_time(snapshot["captured_at"]) < parse_time(events[-1]["recorded_at"]):
        errors.append("audit snapshot predates its final event")
    return errors


# Interactive channels where the approver answers a prompt the gate delivered.
PROMPT_CHANNELS = {"mcp_elicitation": "an elicitation", "teams": "a Teams card", "cli": "a terminal prompt"}


def semantic_errors(envelope: dict[str, Any], schema_files: dict[str, Path] | None = None) -> list[str]:
    errors: list[str] = []
    proposal = envelope["proposal"]
    validations = envelope["validations"]
    review_snapshots = envelope["review_snapshots"]
    request = envelope["request"]
    approvals = envelope["approvals"]
    resolutions = envelope["resolutions"]
    authority_snapshots = envelope["authority_snapshots"]
    dispatches = envelope["dispatches"]
    events = envelope["audit_events"]
    audit_snapshot = envelope["audit_snapshot"]

    errors.extend(payload_errors(proposal, schema_files))
    for records in (validations, review_snapshots, approvals, resolutions, authority_snapshots, dispatches):
        if any(record["proposal_id"] != proposal["proposal_id"] for record in records):
            errors.append("lifecycle record points at another proposal")
    if request["status"] == "pending":
        errors.append("complete envelope cannot contain a pending request")
    invocation_statuses = {"succeeded", "failed", "outcome_unknown"}
    invokes_provider = any(item["status"] in invocation_statuses for item in dispatches)
    if invokes_provider and request["status"] != "consumed":
        errors.append("provider invocation requires a consumed request")
    if request["status"] in {"rejected", "expired", "cancelled", "failed", "revoked"} and invokes_provider:
        errors.append("refused request cannot invoke a provider")

    initial_action_hash = digest(proposal)
    if request["action_hash"] != initial_action_hash:
        errors.append("request action_hash does not match the proposed action")
    if request["policy"]["material_input_hash"] != initial_action_hash:
        errors.append("policy material_input_hash does not match the proposed action")

    for field in ("proposal_id", "call_id", "tenant"):
        if request[field] != proposal[field]:
            errors.append(f"request {field} does not match proposal")

    if request.get("parent_call_id") != proposal.get("parent_call_id"):
        errors.append("request parent_call_id does not match proposal")

    created_at = parse_time(proposal["created_at"])
    proposal_expires_at = parse_time(proposal["expires_at"])
    requested_at = parse_time(request["requested_at"])
    request_expires_at = parse_time(request["expires_at"])
    if requested_at < created_at:
        errors.append("request predates the proposed action")
    if not requested_at < request_expires_at:
        errors.append("request expires_at must be after requested_at")
    if request_expires_at > proposal_expires_at:
        errors.append("request expiry cannot outlive proposal expiry")
    if parse_time(request["policy"]["evaluated_at"]) > requested_at:
        errors.append("policy evaluation occurred after the approval request")
    errors.extend(review_window_errors(request))

    errors.extend(proposal_record_errors(proposal))

    validation_by_id = {item["validation_id"]: item for item in validations}
    if len(validation_by_id) != len(validations):
        errors.append("validation records reuse validation_id")
    for record in validations:
        errors.extend(validation_record_errors(record))
    validation = validation_by_id.get(request["validation_id"])
    if validation is None:
        errors.append("request names an unknown validation record")
    else:
        if validation["proposal_id"] != proposal["proposal_id"]:
            errors.append("validation record points at another proposal")
        if validation["action_hash"] != initial_action_hash:
            errors.append("validation record action_hash mismatch")
        if validation["outcome"] != "passed":
            errors.append("approval request was admitted without passed validation")
        if parse_time(validation["validated_at"]) > requested_at:
            errors.append("approval request predates validation")

    snapshot_by_id = {item["snapshot_id"]: item for item in review_snapshots}
    if len(snapshot_by_id) != len(review_snapshots):
        errors.append("review snapshots reuse snapshot_id")
    for snapshot in review_snapshots:
        errors.extend(review_snapshot_errors(snapshot))
        identity = snapshot["content"]["action_identity"]
        if identity["proposal_id"] != proposal["proposal_id"]:
            errors.append(f"review snapshot {snapshot['snapshot_id']} points at another proposal")
        if identity["call_id"] != proposal["call_id"]:
            errors.append(f"review snapshot {snapshot['snapshot_id']} points at another call")
        if identity["agent_identity"] != proposal["agent"]["identity"]:
            errors.append(f"review snapshot {snapshot['snapshot_id']} points at another agent")
        if snapshot["content"]["action_type"] != proposal["action_type"]:
            errors.append(f"review snapshot {snapshot['snapshot_id']} changes action_type")
        if snapshot["content"]["risk"] != proposal["risk"]:
            errors.append(f"review snapshot {snapshot['snapshot_id']} changes risk")
        if snapshot["content"]["expires_at"] != proposal["expires_at"]:
            errors.append(f"review snapshot {snapshot['snapshot_id']} changes expiry")
        rendered_at = parse_time(snapshot["rendered_at"])
        if rendered_at < created_at:
            errors.append(f"review snapshot {snapshot['snapshot_id']} predates proposal")
        if rendered_at > request_expires_at:
            errors.append(f"review snapshot {snapshot['snapshot_id']} was rendered after expiry")
        target_fields = review_target_fields(proposal, schema_files)
        arguments = snapshot["content"]["arguments"]
        if target_fields is not None and isinstance(arguments, dict):
            expected_target = {
                key: arguments[key] for key in target_fields if key in arguments
            }
            if snapshot["content"]["target"] != expected_target:
                errors.append(
                    f"review snapshot {snapshot['snapshot_id']} changes the {proposal['action_type']} target"
                )

    initial_snapshot = snapshot_by_id.get(request["review_snapshot_id"])
    if initial_snapshot is None:
        errors.append("request names an unknown review snapshot")
    else:
        if initial_snapshot["action_hash"] != initial_action_hash:
            errors.append("initial review snapshot action_hash mismatch")
        if initial_snapshot["payload_hash"] != digest(proposal["payload"]):
            errors.append("initial review snapshot payload_hash mismatch")
        if initial_snapshot["content"]["arguments"] != proposal["payload"]:
            errors.append("initial review snapshot omits or changes action arguments")

    approved_records = [
        approval
        for approval in approvals
        if approval["decision"] in {"approved", "auto_approved"}
    ]
    effective_hashes: dict[str, str] = {}
    for approval in approvals:
        errors.extend(approval_signature_errors(approval))
        if approval["proposal_id"] != proposal["proposal_id"]:
            errors.append(f"approval {approval['approval_id']} points at another proposal")
        if approval["request_id"] != request["request_id"]:
            errors.append(f"approval {approval['approval_id']} points at another request")
        operations = approval.get("modifications", [])
        if any(op["path"] != "/payload" and not op["path"].startswith("/payload/") for op in operations):
            errors.append("approval modifications must remain inside payload")
            continue
        try:
            effective_action = apply_operations(proposal, operations)
        except (ValueError, TypeError, KeyError, IndexError):
            errors.append(f"approval {approval['approval_id']} has invalid JSON Patch")
            continue
        schemas, registry = schema_catalog()
        effective_validator = validator_for("schemas/proposed-action.schema.json", schemas, registry)
        if list(effective_validator.iter_errors(effective_action)):
            errors.append(f"approval {approval['approval_id']} effective action fails proposal schema")
            errors.extend(payload_errors(effective_action, schema_files))
            continue
        errors.extend(payload_errors(effective_action, schema_files))
        if approval["policy_evaluation_id"] != request["policy"]["evaluation_id"]:
            errors.append(f"approval {approval['approval_id']} policy evaluation mismatch")
        expected_action_hash = digest(effective_action)
        expected_payload_hash = digest(effective_action["payload"])
        effective_hashes[approval["approval_id"]] = expected_action_hash
        if approval["action_hash"] != expected_action_hash:
            errors.append(f"approval {approval['approval_id']} action_hash mismatch")
        if approval["payload_hash"] != expected_payload_hash:
            errors.append(f"approval {approval['approval_id']} payload_hash mismatch")
        review_snapshot = snapshot_by_id.get(approval["review_snapshot_id"])
        if review_snapshot is None:
            errors.append(
                f"approval {approval['approval_id']} names an unknown review snapshot"
            )
        else:
            if parse_time(review_snapshot["rendered_at"]) > parse_time(
                approval["decided_at"]
            ):
                errors.append(
                    f"approval {approval['approval_id']} predates its review snapshot"
                )
            if review_snapshot["action_hash"] != expected_action_hash:
                errors.append(
                    f"approval {approval['approval_id']} review action_hash mismatch"
                )
            if review_snapshot["payload_hash"] != expected_payload_hash:
                errors.append(
                    f"approval {approval['approval_id']} review payload_hash mismatch"
                )
            if review_snapshot["content_hash"] != approval["review_content_hash"]:
                errors.append(
                    f"approval {approval['approval_id']} review content_hash mismatch"
                )
            if review_snapshot["content"]["arguments"] != effective_action["payload"]:
                errors.append(
                    f"approval {approval['approval_id']} review omitted effective arguments"
                )
        if approval["request_revision"] >= request["revision"]:
            errors.append(
                f"approval {approval['approval_id']} did not observe a pending request revision"
            )
        decided_at = parse_time(approval["decided_at"])
        recorded_at = parse_time(approval["recorded_at"])
        if recorded_at < decided_at:
            errors.append(f"approval {approval['approval_id']} was recorded before its decision")
        if approval["decision"] in {"approved", "auto_approved", "rejected"}:
            if decided_at < requested_at:
                errors.append(f"approval {approval['approval_id']} predates its request")
            if parse_time(approval["decided_at"]) >= request_expires_at:
                errors.append(f"approval {approval['approval_id']} was decided after expiry")

    requirements = request["policy"]["requirements"]
    errors.extend(policy_outcome_errors(request, approvals, dispatches))
    errors.extend(effect_errors(proposal, review_snapshots, request, approvals))
    errors.extend(precondition_errors(proposal, review_snapshots, dispatches))
    errors.extend(standing_grant_errors(proposal, request, approvals, schema_files))
    errors.extend(grant_issuance_errors(proposal, approvals))
    errors.extend(lifted_rejection_errors(request, approvals))
    errors.extend(relay_errors(proposal, request, approvals, events))
    errors.extend(lifecycle_notice_errors(envelope))
    errors.extend(escalation_errors(request, events))
    errors.extend(policy_refusal_errors(request))
    errors.extend(supersession_errors(request, approvals, events))
    errors.extend(trace_context_errors(request, events))
    if request["status"] in {"approved", "consumed"} and len(approved_records) < requirements["minimum_approvals"]:
        errors.append("approval quorum is not satisfied")
    if requirements["distinct_approvers"]:
        actors = {
            (approval["decided_by"]["kind"], approval["decided_by"]["identifier"])
            for approval in approved_records
        }
        if len(actors) != len(approved_records):
            errors.append("approval policy requires distinct approvers")
    allowed_channels = set(requirements["allowed_channels"])
    signature_channels = set(requirements.get("signature_required_channels", []))
    required_roles = set(requirements.get("required_roles", []))
    separation = requirements["separation_of_duties"]
    excluded_keys = set(separation.get("excluded_key_ids", []))
    agents = delegated_agents(proposal)
    observed_signing_keys: set[str] = set()
    delivered_channels = {
        item["channel"] for item in request["channels"] if item["delivery_status"] == "delivered"
    }
    for approval in approvals:
        if approval["channel"] in PROMPT_CHANNELS and approval["channel"] not in delivered_channels:
            errors.append(f"approval {approval['approval_id']} answers {PROMPT_CHANNELS[approval['channel']]} that was never delivered")
    for approval in approved_records:
        approver_id = approval["decided_by"]["identifier"]
        if approval["channel"] not in allowed_channels:
            errors.append(f"approval channel {approval['channel']} is not allowed by policy")
        if requirements["human_only"] and approval["decided_by"]["kind"] != "human":
            errors.append("human-only policy contains a non-human approval")
        if not requirements["allow_auto_approval"] and approval["decision"] == "auto_approved":
            errors.append("policy forbids auto approval")
        actor_roles = set(approval["decided_by"].get("roles", []))
        missing_roles = sorted(required_roles - actor_roles)
        if missing_roles:
            errors.append(
                f"approval {approval['approval_id']} lacks required roles: "
                + ", ".join(missing_roles)
            )
        if approval["channel"] in signature_channels:
            if not approval.get("signatures"):
                errors.append(f"approval {approval['approval_id']} lacks a required signature")
        conflicts = separation_conflicts(approver_id, request, agents)
        if "requester" in conflicts:
            errors.append("requester cannot approve its own request")
        if "agent" in conflicts:
            errors.append("delegated agent cannot approve its own action")
        if "excluded" in conflicts:
            errors.append(f"approval actor {approver_id} is excluded by policy")
        if "ineligible" in conflicts:
            errors.append(f"approval actor {approver_id} is not eligible under policy")
        for signature in approval.get("signatures", []):
            key_id = signature["key_id"]
            if key_id in excluded_keys:
                errors.append(f"approval signing key {key_id} is excluded by policy")
            if separation["distinct_signing_keys"] and key_id in observed_signing_keys:
                errors.append("approval policy requires distinct signing keys")
            observed_signing_keys.add(key_id)

    approval_by_id = {approval["approval_id"]: approval for approval in approvals}
    if len(approval_by_id) != len(approvals):
        errors.append("approval records reuse approval_id")
    resolved_approval_ids: set[str] = set()
    resolution_ids: set[str] = set()
    for resolution in resolutions:
        resolution_id = resolution["resolution_id"]
        if resolution_id in resolution_ids:
            errors.append("resolution records reuse resolution_id")
        resolution_ids.add(resolution_id)
        approval = approval_by_id.get(resolution["approval_id"])
        if approval is None:
            errors.append(f"resolution {resolution_id} names an unknown approval")
            continue
        if approval["approval_id"] in resolved_approval_ids:
            errors.append("approval has more than one terminal resolution receipt")
        resolved_approval_ids.add(approval["approval_id"])
        if resolution["approval_record_hash"] != digest(approval):
            errors.append(f"resolution {resolution_id} approval_record_hash mismatch")
        for field in ("request_id", "proposal_id", "action_hash", "decision"):
            if resolution[field] != approval[field]:
                errors.append(f"resolution {resolution_id} {field} mismatch")
        if resolution["call_id"] != proposal["call_id"]:
            errors.append(f"resolution {resolution_id} call_id mismatch")
        emitted_at = parse_time(resolution["emitted_at"])
        if emitted_at < parse_time(approval["recorded_at"]):
            errors.append(f"resolution {resolution_id} predates its approval record")
        errors.extend(resolution_record_errors(resolution))
    missing_resolutions = set(approval_by_id) - resolved_approval_ids
    if missing_resolutions:
        errors.append("approval records lack durable resolution receipts")

    authority_by_id = {
        item["authority_snapshot_id"]: item for item in authority_snapshots
    }
    if len(authority_by_id) != len(authority_snapshots):
        errors.append("authority snapshots reuse authority_snapshot_id")
    for authority in authority_snapshots:
        authority_id = authority["authority_snapshot_id"]
        errors.extend(authority_record_errors(authority))
        if authority["proposal_id"] != proposal["proposal_id"]:
            errors.append(f"authority snapshot {authority_id} points at another proposal")
        if authority["request_id"] != request["request_id"]:
            errors.append(f"authority snapshot {authority_id} points at another request")
        active_approvers = {
            subject["identifier"]
            for subject in authority["subjects"]
            if subject["kind"] == "approver" and subject["status"] == "active"
        }
        expected_approvers = {
            approval["decided_by"]["identifier"] for approval in approved_records
        }
        if authority["status"] == "active" and not expected_approvers.issubset(
            active_approvers
        ):
            errors.append(
                f"authority snapshot {authority_id} omits an approving identity"
            )
        matching_policy = [
            subject
            for subject in authority["subjects"]
            if subject["kind"] == "policy"
            and subject["identifier"] == request["policy"]["policy_id"]
            and subject["revision"] == request["policy"]["revision"]
        ]
        if not matching_policy:
            errors.append(
                f"authority snapshot {authority_id} does not bind the approved policy"
            )
        tenant_scope = f"tenant:{proposal['tenant']}"
        if not any(
            subject["kind"] == "workspace"
            and tenant_scope in subject.get("scopes", [])
            for subject in authority["subjects"]
        ):
            errors.append(
                f"authority snapshot {authority_id} does not bind the proposal tenant"
            )
        if not any(
            subject["kind"] == "dispatcher"
            and proposal["action_type"] in subject.get("scopes", [])
            for subject in authority["subjects"]
        ):
            errors.append(
                f"authority snapshot {authority_id} does not authorize the action type"
            )

    approval_ids = {approval["approval_id"] for approval in approved_records}
    dispatch_by_id = {item["dispatch_id"]: item for item in dispatches}
    if len(dispatch_by_id) != len(dispatches):
        errors.append("dispatch records reuse dispatch_id")
    for dispatch in dispatches:
        if dispatch["proposal_id"] != proposal["proposal_id"]:
            errors.append(f"dispatch {dispatch['dispatch_id']} points at another proposal")
        if dispatch["request_id"] != request["request_id"]:
            errors.append(f"dispatch {dispatch['dispatch_id']} points at another request")
        if not set(dispatch["approval_ids"]).issubset(approval_ids):
            errors.append(f"dispatch {dispatch['dispatch_id']} cites a non-approving record")
        expected_hashes = {
            effective_hashes[item]
            for item in dispatch["approval_ids"]
            if item in effective_hashes
        }
        if dispatch["status"] == "not_dispatched":
            if dispatch["action_hash"] not in set(effective_hashes.values()) | {initial_action_hash}:
                errors.append("refusal dispatch action_hash does not match lifecycle")
        else:
            if expected_hashes != {dispatch["action_hash"]}:
                errors.append(f"dispatch {dispatch['dispatch_id']} mixes or lacks approved action hashes")
            cited = [approval_by_id[item] for item in dispatch["approval_ids"] if item in approval_ids]
            if len(cited) < requirements["minimum_approvals"]:
                errors.append(f"dispatch {dispatch['dispatch_id']} approval quorum is not satisfied")
        if dispatch["idempotency_key"] != proposal["idempotency_key"]:
            errors.append(f"dispatch {dispatch['dispatch_id']} changed the idempotency key")
        started_at = parse_time(dispatch["started_at"])
        errors.extend(dispatch_record_errors(dispatch))
        if requirements.get("require_execution_grant") and dispatch["status"] in invocation_statuses and "execution_grant" not in dispatch:
            errors.append(f"dispatch {dispatch['dispatch_id']} lacks a required execution grant")
        authority = authority_by_id.get(dispatch.get("authority_snapshot_id"))
        if authority is None:
            if dispatch["status"] in invocation_statuses or "authority_snapshot_id" in dispatch:
                errors.append(f"dispatch {dispatch['dispatch_id']} names an unknown authority snapshot")
        else:
            checked_at = parse_time(authority["checked_at"])
            if authority["action_hash"] != dispatch["action_hash"]:
                errors.append(
                    f"dispatch {dispatch['dispatch_id']} authority action_hash mismatch"
                )
            if checked_at > started_at:
                errors.append(
                    f"dispatch {dispatch['dispatch_id']} started before authority check"
                )
            if "consumed_at" in request and checked_at < parse_time(request["consumed_at"]):
                errors.append(
                    f"dispatch {dispatch['dispatch_id']} authority check predates consumption"
                )
            if dispatch["status"] in invocation_statuses and started_at >= parse_time(authority["valid_until"]):
                errors.append(
                    f"dispatch {dispatch['dispatch_id']} used expired authority evidence"
                )
            if dispatch["status"] in invocation_statuses and authority["status"] != "active":
                errors.append(
                    f"dispatch {dispatch['dispatch_id']} used inactive authority"
                )
            if "execution_grant" in dispatch:
                issued_at = parse_time(dispatch["execution_grant"]["issued_at"])
                if issued_at < checked_at or issued_at > started_at:
                    errors.append(f"dispatch {dispatch['dispatch_id']} execution grant was issued outside its authority check and invocation")
            cited_approval_times = [
                parse_time(approval_by_id[item]["recorded_at"])
                for item in dispatch["approval_ids"]
                if item in approval_by_id
            ]
            if cited_approval_times and checked_at < max(cited_approval_times):
                errors.append(
                    f"dispatch {dispatch['dispatch_id']} authority check predates approval"
                )
        if dispatch["status"] in invocation_statuses and started_at >= min(proposal_expires_at, request_expires_at):
            errors.append(f"dispatch {dispatch['dispatch_id']} started after proposal expiry")

    terminal_at = parse_time(request["terminal_at"]) if "terminal_at" in request else None
    decision_record = approval_by_id.get(request.get("decision_record_id"))
    if terminal_at is not None:
        if terminal_at < requested_at:
            errors.append("request terminal state predates its request")
        if decision_record and terminal_at < parse_time(decision_record["recorded_at"]):
            errors.append("request terminal state predates its decision record")
    if request["status"] == "approved" and (not decision_record or decision_record["decision"] not in {"approved", "auto_approved"}):
        errors.append("approved request lacks an approving decision")
    if request["status"] == "rejected" and (not decision_record or decision_record["decision"] != "rejected"):
        errors.append("rejected request lacks a rejecting decision")
    if request["status"] == "expired" and terminal_at and terminal_at < request_expires_at:
        errors.append("expired request terminated before its expiry")
    if request["status"] == "revoked":
        errors.extend(revocation_errors(request, decision_record, events))
    if request["status"] == "consumed":
        if request["decision_record_id"] not in approval_ids:
            errors.append("consumed request does not name an approving decision")
        if request["dispatch_id"] not in {item["dispatch_id"] for item in dispatches}:
            errors.append("consumed request does not name a known dispatch")
        consumed_at = parse_time(request["consumed_at"])
        if consumed_at < requested_at:
            errors.append("request was consumed before it was created")
        if consumed_at >= request_expires_at:
            errors.append("request was consumed at or after expiry")
        if terminal_at and consumed_at < terminal_at:
            errors.append("request was consumed before its terminal decision")
        if decision_record and consumed_at < parse_time(decision_record["recorded_at"]):
            errors.append("request was consumed before its decision was recorded")
        if decision_record and request["revision"] < decision_record["request_revision"] + 2:
            errors.append("consumed request lacks decision and consumption revisions")
        matching_dispatches = [
            item for item in dispatches if item["dispatch_id"] == request["dispatch_id"]
        ]
        if matching_dispatches and parse_time(matching_dispatches[0]["started_at"]) < consumed_at:
            errors.append("dispatch started before the request was consumed")
        if matching_dispatches and request["decision_record_id"] not in matching_dispatches[0]["approval_ids"]:
            errors.append("consumption decision is not in the initial dispatch approval set")
    errors.extend(dispatch_history_errors(dispatches, request))
    captured_at = parse_time(envelope["captured_at"])
    request_times = ("requested_at", "terminal_at", "consumed_at")
    delivery_times = ("last_attempt_at", "acknowledged_at")
    observed_times = [request[field] for field in request_times if field in request]
    observed_times.extend(resolution["delivery"][field]
                          for resolution in resolutions for field in delivery_times
                          if field in resolution["delivery"])
    if any(parse_time(value) > captured_at for value in observed_times):
        errors.append("envelope capture predates a contained record")
    for records, fields in ((validations, ("validated_at",)), (review_snapshots, ("rendered_at",)),
                           (approvals, ("recorded_at",)), (resolutions, ("emitted_at",)),
                           (authority_snapshots, ("checked_at",)), (dispatches, ("recorded_at",)),
                           (events, ("recorded_at",)), ([audit_snapshot], ("captured_at",))):
        if any(parse_time(record[field]) > captured_at for record in records for field in fields):
            errors.append("envelope capture predates a contained record")

    expected_previous: str | None = None
    previous_recorded_at: datetime | None = None
    stream_ids: set[str] = set()
    for expected_sequence, event in enumerate(events, start=1):
        stream_ids.add(event["stream_id"])
        errors.extend(audit_link_errors(event, expected_sequence, expected_previous, previous_recorded_at))
        if event["proposal_id"] != proposal["proposal_id"]:
            errors.append(f"audit event {event['event_id']} points at another proposal")
        if event["tenant"] != proposal["tenant"]:
            errors.append(f"audit event {event['event_id']} points at another tenant")
        expected_previous = event["event_hash"]
        previous_recorded_at = parse_time(event["recorded_at"])
    if len(stream_ids) != 1:
        errors.append("audit events span more than one stream")

    if audit_snapshot["stream_id"] not in stream_ids:
        errors.append("audit snapshot points at another stream")
    errors.extend(audit_snapshot_errors(events, audit_snapshot))

    errors.extend(audit_binding_errors(envelope))
    return errors


def n8n_reference_errors() -> list[str]:
    errors: list[str] = []
    workflow = load("examples/n8n-approval-workflow.json")
    nodes = workflow.get("nodes", [])
    names = [node.get("name") for node in nodes]
    if len(names) != len(set(names)):
        errors.append("n8n workflow has duplicate node names")
    by_name = {node["name"]: node for node in nodes}
    required_nodes = {
        "Validate full JSON Schema",
        "Persist validation record",
        "Append validation passed event",
        "Create durable approval request",
        "Append approval requested event",
        "Persist review snapshot",
        "Append review presented event",
        "Wait for signed callback",
        "Resolve callback atomically",
        "Deliver durable resolution",
        "Append resolution audit event",
        "Consume approval once",
        "Revalidate dispatch authority",
        "Append authority audit event",
        "Authority active?",
        "Dispatch exactly once",
        "Append dispatch audit event",
        "Append terminal refusal event",
        "Export complete audit snapshot",
    }
    missing = sorted(required_nodes - set(by_name))
    if missing:
        errors.append(f"n8n workflow is missing required nodes: {', '.join(missing)}")
    for node in nodes:
        if node.get("type") in {"n8n-nodes-base.code", "n8n-nodes-base.function"}:
            errors.append("n8n workflow must not implement trust-boundary logic in a Code node")
    wait = by_name.get("Wait for signed callback", {})
    parameters = wait.get("parameters", {})
    if parameters.get("resume") != "webhook" or parameters.get("limitWaitTime") is not True:
        errors.append("n8n wait node must use a bounded webhook resume")
    connections = workflow.get("connections", {})
    adjacency: dict[str, set[str]] = {name: set() for name in by_name}
    for source, outputs in connections.items():
        if source not in by_name:
            errors.append(f"n8n connection has unknown source node {source}")
        for channel in outputs.values():
            for branch in channel:
                for edge in branch:
                    if edge.get("node") not in by_name:
                        errors.append(f"n8n connection has unknown target node {edge.get('node')}")
                    elif source in adjacency:
                        adjacency[source].add(edge["node"])
    reachable: set[str] = set()
    pending = ["Webhook: ProposedAction in"]
    while pending:
        current = pending.pop()
        if current in reachable or current not in adjacency:
            continue
        reachable.add(current)
        pending.extend(adjacency[current] - reachable)
    unreachable = sorted(required_nodes - reachable)
    if unreachable:
        errors.append(f"n8n required nodes are unreachable: {', '.join(unreachable)}")
    rendered = json.dumps(workflow, sort_keys=True)
    if re.search(r"/v[12]/", rendered):
        errors.append("n8n workflow still references an older contract endpoint")
    for endpoint in (
        "/v3/validate",
        "/v3/validations",
        "/v3/requests",
        "/v3/review-snapshots",
        "/v3/resolutions",
        "/v3/authority-snapshots",
        "/v3/events",
        "/v3/snapshots",
    ):
        if endpoint not in rendered:
            errors.append(f"n8n workflow does not reference {endpoint}")
    for variable in (
        "APPROVAL_VALIDATOR_URL",
        "APPROVAL_GATE_URL",
        "APPROVAL_AUDIT_URL",
        "APPROVAL_DISPATCH_URL",
        "APPROVAL_POLICY_ID",
        "TG_APPROVER_CHAT_ID",
    ):
        if variable not in rendered:
            errors.append(f"n8n workflow does not reference {variable}")
    return errors


def vector_corpora() -> list[str]:
    """Every test corpus of positive and negative vectors under tests/, so a new release corpus is never skipped."""
    found = []
    for path in sorted((ROOT / "tests").glob("*.json")):
        corpus = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(corpus, dict) and "positive" in corpus and "negative" in corpus:
            found.append(str(path.relative_to(ROOT)))
    return found


def validate_repository() -> list[str]:
    failures: list[str] = []
    schemas, registry = schema_catalog()
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    for path, schema in schemas.items():
        identifier = schema["$id"]
        if f"/v{version}/" not in identifier:
            failures.append(f"{path}: $id is not pinned to v{version}")
        if "/main/" in identifier:
            failures.append(f"{path}: $id points at mutable main")
    # Copy-paste install lines name the action release; they must name this one.
    for doc in ("README.md", "docs/contracts.md"):
        for pinned in sorted(set(re.findall(r"agent-approval-gate@v([0-9][0-9A-Za-z.+-]*)", (ROOT / doc).read_text(encoding="utf-8")))):
            if pinned != version:
                failures.append(f"{doc}: uses agent-approval-gate@v{pinned}, not v{version}")
    # Records carry schema_version as this const; it must be the release VERSION names, like every $id.
    common = schemas.get("schemas/common.schema.json", {})
    const = common.get("$defs", {}).get("schema_version", {}).get("const")
    if const != version:
        failures.append(f"schemas/common.schema.json: schema_version const {const!r} is not VERSION {version}")

    for corpus_path in vector_corpora():
        corpus = load(corpus_path)
        for vector in corpus["positive"]:
            validator = validator_for(vector["schema"], schemas, registry)
            instance = load(vector["instance"])
            instances = instance if vector.get("items") else [instance]
            vector_has_schema_errors = False
            for index, item in enumerate(instances):
                item_errors = sorted(
                    validator.iter_errors(item), key=lambda error: list(error.path)
                )
                vector_has_schema_errors = vector_has_schema_errors or bool(item_errors)
                for error in item_errors:
                    location = "/".join(str(part) for part in error.path) or "<root>"
                    failures.append(
                        f"{corpus_path} positive {vector['name']}[{index}] "
                        f"{location}: {error.message}"
                    )
            if vector.get("semantic") and not vector_has_schema_errors:
                failures.extend(
                    f"{corpus_path} positive {vector['name']}: {error}"
                    for error in semantic_errors(instance)
                )
            if (vector.get("webauthn") or vector.get("signature")) and not vector_has_schema_errors:
                failures.extend(
                    f"{corpus_path} positive {vector['name']}: {error}"
                    for error in approval_signature_errors(instance)
                )

        for vector in corpus["negative"]:
            validator = validator_for(vector["schema"], schemas, registry)
            instance = apply_operations(load(vector["instance"]), vector["operations"])
            schema_errors = list(validator.iter_errors(instance))
            if vector["expect"] == "schema":
                if not schema_errors:
                    failures.append(
                        f"{corpus_path} negative {vector['name']}: "
                        "unexpectedly passed schema validation"
                    )
                continue
            if schema_errors:
                failures.append(
                    f"{corpus_path} negative {vector['name']}: "
                    "failed schema before semantic check"
                )
                continue
            vector_errors = (
                approval_signature_errors(instance)
                if vector.get("webauthn") or vector.get("signature")
                else semantic_errors(instance)
            )
            if not vector_errors:
                failures.append(
                    f"{corpus_path} negative {vector['name']}: "
                    "unexpectedly passed semantic validation"
                )
            if vector.get("expect_error") and not any(vector["expect_error"] in error for error in vector_errors):
                failures.append(f"{corpus_path} negative {vector['name']}: expected refusal reason was not reported")
    failures.extend(canonicalization_errors())
    failures.extend(f"n8n reference: {error}" for error in n8n_reference_errors())
    return failures


RECORD_SCHEMAS = {
    path.name.removesuffix(".schema.json"): f"schemas/{path.name}"
    for path in sorted((ROOT / "schemas").glob("*.schema.json"))
    if path.name not in {"common.schema.json", "approval-envelope.schema.json"}
}


def review_snapshot_errors(snapshot: dict[str, Any]) -> list[str]:
    """A standalone ReviewSnapshot proves the hashes of what it showed the approver."""
    errors: list[str] = []
    if snapshot["content_hash"] != digest(snapshot["content"]):
        errors.append("review snapshot content_hash does not match its content")
    if snapshot["payload_hash"] != digest(snapshot["content"]["arguments"]):
        errors.append("review snapshot payload_hash does not match the arguments it shows")
    if snapshot["content"]["action_identity"]["proposal_id"] != snapshot["proposal_id"]:
        errors.append("presentation content names another proposal")
    if parse_time(snapshot["rendered_at"]) > parse_time(snapshot["content"]["expires_at"]):
        errors.append("presentation was rendered after its displayed expiry")
    return errors


def authority_record_errors(authority: dict[str, Any]) -> list[str]:
    """The digest, validity window and subjects a standalone authority snapshot can prove."""
    errors: list[str] = []
    authority_id = authority["authority_snapshot_id"]
    if authority["authority_digest"] != digest(authority["subjects"]):
        errors.append(f"authority snapshot {authority_id} digest mismatch")
    checked_at = parse_time(authority["checked_at"])
    if "valid_until" in authority:
        if parse_time(authority["valid_until"]) < checked_at:
            errors.append(f"authority snapshot {authority_id} expires before its check")
    if authority["status"] == "active":
        if any(subject["status"] != "active" for subject in authority["subjects"]):
            errors.append(
                f"authority snapshot {authority_id} is active but contains inactive authority"
            )
    elif not any(
        subject["status"] == authority["status"]
        for subject in authority["subjects"]
    ):
        errors.append(
            f"authority snapshot {authority_id} status lacks a matching subject"
        )
    required_subjects = {"approver", "policy", "workspace", "dispatcher"}
    present_subjects = {subject["kind"] for subject in authority["subjects"]}
    if not required_subjects.issubset(present_subjects):
        errors.append(f"authority snapshot {authority_id} is incomplete")
    return errors


def audit_event_record_errors(event: dict[str, Any]) -> list[str]:
    """One event can prove its hash and recording time; its schema checks predecessor shape."""
    return audit_link_errors(event, event["sequence"], event["previous_event_hash"], None) + trace_context_record_errors(event)


def dispatch_record_errors(dispatch: dict[str, Any]) -> list[str]:
    """One attempt's local chronology, ceiling and execution-grant binding."""
    errors = execution_grant_errors(dispatch)
    label = f"dispatch {dispatch['dispatch_id']}"
    if dispatch["attempt"] > dispatch["max_attempts"]:
        errors.append(f"{label} exceeds max_attempts")
    if dispatch["retry_allowed"] and dispatch["attempt"] >= dispatch["max_attempts"]:
        errors.append("dispatch at attempt ceiling cannot allow retry")
    started_at = parse_time(dispatch["started_at"])
    completed_at = parse_time(dispatch["completed_at"]) if dispatch.get("completed_at") else None
    if completed_at and completed_at < started_at:
        errors.append(f"{label} completed before it started")
    if parse_time(dispatch["recorded_at"]) < (completed_at or started_at):
        errors.append(f"{label} was recorded too early")
    reconciliation = dispatch.get("reconciliation", {})
    if "checked_at" in reconciliation and parse_time(reconciliation["checked_at"]) > parse_time(dispatch["recorded_at"]):
        errors.append("dispatch reconciliation was recorded before its evidence")
    grant = dispatch.get("execution_grant")
    if grant is not None and parse_time(grant["issued_at"]) > started_at:
        errors.append("dispatch execution grant was issued after invocation")
    precondition = dispatch.get("precondition_check")
    if precondition is not None and parse_time(precondition["checked_at"]) > started_at:
        errors.append("dispatch precondition was checked after invocation")
    return errors


def resolution_record_errors(resolution: dict[str, Any]) -> list[str]:
    """A durable receipt's delivery cannot precede emission or acknowledgement."""
    errors: list[str] = []
    label = f"resolution {resolution['resolution_id']}"
    delivery = resolution["delivery"]
    last_attempt_at = parse_time(delivery["last_attempt_at"])
    if last_attempt_at < parse_time(resolution["emitted_at"]):
        errors.append(f"{label} was delivered before it was emitted")
    if "acknowledged_at" in delivery and parse_time(delivery["acknowledged_at"]) < last_attempt_at:
        errors.append(f"{label} was acknowledged before delivery")
    return errors


def audit_snapshot_record_errors(snapshot: dict[str, Any]) -> list[str]:
    """The count must describe a nonempty contiguous sequence range."""
    if snapshot["entry_count"] != snapshot["last_sequence"] - snapshot["first_sequence"] + 1:
        return ["audit snapshot entry_count does not match its sequence range"]
    return []


def proposal_record_errors(proposal: dict[str, Any]) -> list[str]:
    """A proposal's validity window and delegation provenance without later records."""
    errors: list[str] = []
    created_at = parse_time(proposal["created_at"])
    if not created_at < parse_time(proposal["expires_at"]):
        errors.append("proposal expires_at must be after created_at")
    delegation_chain = proposal["delegation_chain"]
    delegation_call_ids = [hop["call_id"] for hop in delegation_chain]
    if len(delegation_call_ids) != len(set(delegation_call_ids)):
        errors.append("delegation chain reuses a call_id")
    for index, hop in enumerate(delegation_chain):
        if index == 0 and "parent_call_id" in hop:
            errors.append("root delegation hop cannot have parent_call_id")
        if index > 0 and hop.get("parent_call_id") != delegation_chain[index - 1]["call_id"]:
            errors.append("delegation chain parent_call_id linkage is broken")
        if index > 0 and parse_time(hop["delegated_at"]) < parse_time(
            delegation_chain[index - 1]["delegated_at"]
        ):
            errors.append("delegation chain times are not monotonic")
        if parse_time(hop["delegated_at"]) > created_at:
            errors.append("delegation occurred after the proposal was created")
    terminal_hop = delegation_chain[-1]
    if terminal_hop["call_id"] != proposal["call_id"]:
        errors.append("terminal delegation hop does not match proposal call_id")
    if terminal_hop["agent"] != proposal["agent"]:
        errors.append("terminal delegation hop does not match proposal agent")
    expected_parent = terminal_hop.get("parent_call_id")
    if proposal.get("parent_call_id") != expected_parent:
        errors.append("proposal parent_call_id does not match delegation chain")

    return errors


def validation_record_errors(record: dict[str, Any]) -> list[str]:
    """A passed validation proves every mandatory check exactly once."""
    errors: list[str] = []
    names = [item["name"] for item in record["checks"]]
    if len(names) != len(set(names)):
        errors.append("validation record repeats a check name")
    if record["outcome"] == "passed":
        required = {"proposal_schema", "payload_schema", "semantic_preconditions", "policy_inputs", "authorization_inputs"}
        passed = {item["name"] for item in record["checks"] if item["status"] == "passed"}
        if not required.issubset(passed):
            errors.append("validation record lacks all mandatory passed checks")
        if any(item["status"] == "failed" for item in record["checks"]):
            errors.append("passed validation record contains a failed check")
    return errors


def request_record_errors(request: dict[str, Any]) -> list[str]:
    """Local request transitions obey the request's own clock and policy."""
    errors = policy_snapshot_errors(request["policy"]) + policy_refusal_errors(request) + review_window_errors(request)
    errors.extend(revocation_record_errors(request))
    errors.extend(supersession_record_errors(request))
    errors.extend(escalation_record_errors(request))
    errors.extend(relay_record_errors(request))
    errors.extend(trace_context_record_errors(request))
    requested_at, expires_at = parse_time(request["requested_at"]), parse_time(request["expires_at"])
    if requested_at >= expires_at:
        errors.append("request expires_at must be after requested_at")
    if parse_time(request["policy"]["evaluated_at"]) > requested_at:
        errors.append("policy evaluation occurred after the approval request")
    terminal_at = parse_time(request["terminal_at"]) if "terminal_at" in request else None
    if terminal_at is not None and terminal_at < requested_at:
        errors.append("request terminal state predates its request")
    if request["status"] == "expired" and terminal_at is not None and terminal_at < expires_at:
        errors.append("expired request terminated before its expiry")
    if "consumed_at" in request:
        consumed_at = parse_time(request["consumed_at"])
        if consumed_at < requested_at or (terminal_at is not None and consumed_at < terminal_at):
            errors.append("request was consumed before its request or terminal decision")
        if consumed_at >= expires_at:
            errors.append("request was consumed at or after expiry")
    return errors


def approval_record_errors(approval: dict[str, Any]) -> list[str]:
    """An approval proves its local chronology in addition to signature evidence."""
    errors = approval_signature_errors(approval)
    if parse_time(approval["recorded_at"]) < parse_time(approval["decided_at"]):
        errors.append(f"approval {approval['approval_id']} was recorded before its decision")
    if approval.get("lifted_rejection", {}).get("request_id") == approval["request_id"]:
        errors.append("approval lifts a rejection of its own request")
    grant = approval.get("standing_grant")
    if grant is not None:
        if grant["use_number"] > grant["max_uses"]:
            errors.append("standing grant is used beyond its max_uses")
        if not parse_time(grant["granted_at"]) <= parse_time(approval["decided_at"]) < parse_time(grant["expires_at"]):
            errors.append("standing grant was not in force when it was used")
    issued = approval.get("issued_grant")
    if issued is not None:
        granted_at = parse_time(issued["granted_at"])
        if granted_at < parse_time(approval["decided_at"]):
            errors.append("standing grant was issued before its decision")
        if parse_time(issued["expires_at"]) <= granted_at:
            errors.append("issued standing grant expires before it starts")
    return errors


# Rules a standalone record can prove without the rest of its lifecycle.
RECORD_SELF_CHECKS = {
    "validation-record": validation_record_errors,
    "proposed-action": proposal_record_errors,
    "audit-snapshot": audit_snapshot_record_errors,
    "resolution-record": resolution_record_errors,
    "dispatch-record": dispatch_record_errors,
    "audit-event": audit_event_record_errors,
    "authority-snapshot": authority_record_errors,
    "review-snapshot": review_snapshot_errors,
    "approval-record": approval_record_errors,
    "approval-policy": policy_snapshot_errors,
    "approval-request": request_record_errors,
    "approval-pending-notice": pending_notice_errors,
}


def record_errors(kind: str, record: Any, *, self_check: bool = True) -> list[str]:
    """Structural validation of one standalone record, plus its own proof when present."""
    schemas, registry = schema_catalog()
    validator = validator_for(RECORD_SCHEMAS[kind], schemas, registry)
    errors = []
    for error in sorted(validator.iter_errors(record), key=lambda item: list(item.path)):
        location = "/".join(str(part) for part in error.path) or "<root>"
        errors.append(f"{location}: {error.message}")
    if not errors and self_check and kind in RECORD_SELF_CHECKS:
        errors.extend(RECORD_SELF_CHECKS[kind](record))
    return errors


def audit_export_errors(
    events: Any, snapshot: Any, anchor: str | None = None, previous: Any = None
) -> list[str]:
    """Verify an exported event range against its AuditSnapshot without the lifecycle records.

    With the previous export's retained AuditSnapshot, the range must continue it exactly:
    same stream, the next sequence number, and the previous snapshot's terminal hash.
    """
    schemas, registry = schema_catalog()
    if not isinstance(events, list) or not events:
        return ["audit export must be a non-empty event array"]
    errors = [
        f"audit snapshot: {error.message}"
        for error in validator_for("schemas/audit-snapshot.schema.json", schemas, registry).iter_errors(snapshot)
    ]
    if previous is not None:
        errors.extend(
            f"previous audit snapshot: {error.message}"
            for error in validator_for("schemas/audit-snapshot.schema.json", schemas, registry).iter_errors(previous)
        )
    event_validator = validator_for("schemas/audit-event.schema.json", schemas, registry)
    for index, event in enumerate(events):
        if list(event_validator.iter_errors(event)):
            errors.append(f"audit event {index} fails structural validation")
    if errors:
        return errors
    first = events[0]
    if first["sequence"] == 1:
        if first["previous_event_hash"] is not None:
            errors.append("first audit event of a stream cannot have a previous hash")
    elif first["previous_event_hash"] is None:
        errors.append("partial audit export does not name the preceding event hash")
    if anchor is not None and first["previous_event_hash"] != anchor:
        errors.append("audit export does not continue from the retained checkpoint")
    if previous is not None:
        if previous["stream_id"] != snapshot["stream_id"]:
            errors.append("previous audit snapshot belongs to another stream")
        if first["sequence"] != previous["last_sequence"] + 1:
            errors.append("audit export does not start right after the previous snapshot")
        if first["previous_event_hash"] != previous["root_event_hash"]:
            errors.append("audit export does not continue from the previous snapshot's terminal hash")
    expected_previous = first["previous_event_hash"]
    previous_recorded_at: datetime | None = None
    event_ids: set[str] = set()
    for offset, event in enumerate(events):
        if event["event_id"] in event_ids:
            errors.append("audit events reuse event_id")
        event_ids.add(event["event_id"])
        if event["stream_id"] != snapshot["stream_id"]:
            errors.append(f"audit event {event['event_id']} belongs to another stream")
        errors.extend(audit_link_errors(event, first["sequence"] + offset, expected_previous, previous_recorded_at))
        expected_previous = event["event_hash"]
        previous_recorded_at = parse_time(event["recorded_at"])
    errors.extend(audit_snapshot_errors(events, snapshot))
    return errors


def exact_action(proposal: dict[str, Any]) -> tuple[str, str, str]:
    """The tenant, action type and payload a human decision about an action is about."""
    return (proposal["tenant"], proposal["action_type"], digest(proposal["payload"]))


def rejected_action_errors(envelopes: list[dict[str, Any]]) -> list[str]:
    """A human rejection of an exact action stays final over every auto approval until a human lifts it.

    Every auto approval, under a standing grant or a bare auto_approve policy outcome, is
    refused for a tenant, action type and payload a human rejected earlier in another
    lifecycle. A strictly later human approval of that same action that names a human
    rejection in the set in `lifted_rejection` lifts it from its own decision onward;
    nothing else does.
    """
    errors: list[str] = []
    rejections: dict[str, tuple[int, tuple[str, str, str], datetime]] = {}
    for index, envelope in enumerate(envelopes):
        action = exact_action(envelope["proposal"])
        for approval in envelope["approvals"]:
            if approval["decision"] == "rejected" and approval["decided_by"]["kind"] == "human":
                rejections.setdefault(approval["approval_id"], (index, action, parse_time(approval["decided_at"])))
    lifts: dict[str, list[datetime]] = {}
    for index, envelope in enumerate(envelopes):
        action = exact_action(envelope["proposal"])
        for approval in envelope["approvals"]:
            lifted = approval.get("lifted_rejection")
            if lifted is None:
                continue
            label = f"approval {approval['approval_id']} lifts rejection {lifted['approval_id']}"
            if lifted["approval_id"] not in rejections:
                errors.append(f"envelope {index}: {label}, which names no human rejection in the set")
                continue
            source, rejected_action, rejected_at = rejections[lifted["approval_id"]]
            prefix = f"envelopes {source} and {index}: {label}"
            if envelopes[source]["request"]["request_id"] != lifted["request_id"]:
                errors.append(f"{prefix}, which belongs to another request")
            elif rejected_action != action:
                errors.append(f"{prefix}, which rejected another action")
            elif parse_time(approval["decided_at"]) <= rejected_at:
                errors.append(f"{prefix} no later than it was made")
            elif approval["decision"] == "approved" and approval["decided_by"]["kind"] == "human":
                lifts.setdefault(lifted["approval_id"], []).append(parse_time(approval["decided_at"]))
    for index, envelope in enumerate(envelopes):
        action = exact_action(envelope["proposal"])
        for approval in envelope["approvals"]:
            if approval["decision"] != "auto_approved":
                continue
            decided_at = parse_time(approval["decided_at"])
            for rejection_id, (source, rejected_action, rejected_at) in rejections.items():
                if source == index or rejected_action != action or decided_at < rejected_at:
                    continue
                if any(rejected_at < lifted_at <= decided_at for lifted_at in lifts.get(rejection_id, [])):
                    continue
                errors.append(
                    f"envelopes {source} and {index}: request {envelope['request']['request_id']} auto approves an action a human rejected"
                )
    return errors


def successor_errors(envelopes: list[dict[str, Any]]) -> list[str]:
    """A superseded request names a successor for its own proposal and tenant, proposed after it."""
    errors: list[str] = []
    requests = {envelope["request"]["request_id"]: (index, envelope) for index, envelope in enumerate(envelopes)}
    for index, envelope in enumerate(envelopes):
        successor = envelope["request"].get("superseded_by")
        if successor is None or successor["request_id"] not in requests:
            continue
        later, replacement = requests[successor["request_id"]]
        prefix = f"envelopes {index} and {later}: request {envelope['request']['request_id']}"
        if replacement["proposal"]["proposal_id"] != successor["proposal_id"] or replacement["proposal"]["tenant"] != envelope["proposal"]["tenant"]:
            errors.append(f"{prefix} names a successor for another proposal or tenant")
        elif parse_time(replacement["proposal"]["created_at"]) < parse_time(envelope["request"]["requested_at"]):
            errors.append(f"{prefix} names a successor proposed before it")
    return errors


def grant_origin_errors(cited: list[tuple[int, dict[str, Any]]], approvals_by_id: dict[str, tuple[int, dict[str, Any]]]) -> list[str]:
    """A standing grant that names its issuing approval carries exactly the terms that approval issued."""
    errors: list[str] = []
    for index, grant in cited:
        origin = grant["origin"]
        if origin["approval_id"] not in approvals_by_id:
            continue
        source, approval = approvals_by_id[origin["approval_id"]]
        issued = approval.get("issued_grant")
        prefix = f"envelopes {source} and {index}: standing grant {grant['grant_id']}"
        if issued is None or issued["grant_id"] != grant["grant_id"] or approval["request_id"] != origin["request_id"]:
            errors.append(f"{prefix} names approval {origin['approval_id']}, which did not issue it")
        elif grant["granted_by"] != approval["decided_by"] or any(grant[key] != issued[key] for key in ("granted_at", "expires_at", "scope", "max_uses")):
            errors.append(f"{prefix} changes the terms its approval issued")
    return errors


def collection_errors(envelopes: list[dict[str, Any]]) -> list[str]:
    """Rules across every lifecycle a deployment admitted: unique identities, standing grant uses, terms and origins, idempotency, successors, and final human rejections."""
    errors: list[str] = []
    seen: dict[str, dict[Any, int]] = {
        "proposal_id": {}, "request_id": {}, "call": {}, "dispatch_id": {}, "audit_stream": {}, "grant_use": {}, "grant_issue": {},
        "validation_id": {}, "snapshot_id": {}, "approval_id": {}, "resolution_id": {},
        "authority_snapshot_id": {}, "event_id": {},
    }
    grants: dict[str, tuple[int, str]] = {}
    cited: list[tuple[int, dict[str, Any]]] = []
    approvals_by_id: dict[str, tuple[int, dict[str, Any]]] = {}
    idempotency: dict[tuple[str, str], tuple[int, str]] = {}
    grant_values: dict[str, tuple[float, list[int]]] = {}

    def claim(kind: str, key: Any, index: int, message: str) -> None:
        if key in seen[kind] and seen[kind][key] != index:
            errors.append(f"envelopes {seen[kind][key]} and {index}: {message}")
        seen[kind].setdefault(key, index)

    for index, envelope in enumerate(envelopes):
        proposal, request = envelope["proposal"], envelope["request"]
        claim("proposal_id", proposal["proposal_id"], index, "reuse proposal_id")
        claim("request_id", request["request_id"], index, "reuse request_id")
        claim("call", (proposal["tenant"], proposal["call_id"]), index, "admit more than one approval request for one call")
        claim("audit_stream", envelope["audit_snapshot"]["stream_id"], index, "share one audit stream")
        for records, identity in (
            ("validations", "validation_id"), ("review_snapshots", "snapshot_id"),
            ("approvals", "approval_id"), ("resolutions", "resolution_id"),
            ("authority_snapshots", "authority_snapshot_id"), ("audit_events", "event_id"),
        ):
            for record in envelope[records]:
                claim(identity, record[identity], index, f"reuse {identity}")
        for dispatch in envelope["dispatches"]:
            claim("dispatch_id", dispatch["dispatch_id"], index, "reuse dispatch_id")
        for approval in envelope["approvals"]:
            grant = approval.get("standing_grant")
            if grant is None:
                continue
            terms = digest({key: value for key, value in grant.items() if key != "use_number"})
            if grants.setdefault(grant["grant_id"], (index, terms))[1] != terms:
                errors.append(f"envelopes {grants[grant['grant_id']][0]} and {index}: standing grant {grant['grant_id']} changes its terms")
            claim("grant_use", (grant["grant_id"], grant["use_number"]), index, f"use standing grant {grant['grant_id']} number {grant['use_number']} twice")
            if "origin" in grant:
                cited.append((index, grant))
            limit = grant["scope"].get("value_limit")
            value = pointer_number(proposal["payload"], limit["pointer"]) if limit else None
            if limit and "max_total" in limit and value is not None:
                total, users = grant_values.get(grant["grant_id"], (0, []))
                grant_values[grant["grant_id"]] = (total + value, users + [index])
                if total + value > limit["max_total"] and total <= limit["max_total"]:
                    listed = ", ".join(str(item) for item in users + [index])
                    errors.append(f"envelopes {listed}: uses exceed the value limit of standing grant {grant['grant_id']}")
        for approval in envelope["approvals"]:
            approvals_by_id.setdefault(approval["approval_id"], (index, approval))
            if "issued_grant" in approval:
                claim("grant_issue", approval["issued_grant"]["grant_id"], index, f"issue standing grant {approval['issued_grant']['grant_id']} twice")
        key = (proposal["tenant"], proposal["idempotency_key"])
        action_hash = digest(proposal)
        if key in idempotency and idempotency[key][1] != action_hash:
            errors.append(f"envelopes {idempotency[key][0]} and {index}: idempotency_key binds two different actions")
        idempotency.setdefault(key, (index, action_hash))
    errors.extend(rejected_action_errors(envelopes))
    errors.extend(successor_errors(envelopes))
    errors.extend(grant_origin_errors(cited, approvals_by_id))
    return errors


def read_json_input(path: str) -> Any:
    text = Path(path).read_text(encoding="utf-8")
    if path.endswith(".jsonl"):
        return [strict_json_loads(line) for line in text.splitlines() if line.strip()]
    return strict_json_loads(text)


def trusted_schema_files(paths: list[str]) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for path in paths:
        schema = read_json_input(path)
        if not isinstance(schema, dict) or not isinstance(schema.get("$id"), str):
            raise ValueError(f"{path}: payload schema has no $id")
        files[schema["$id"]] = Path(path).resolve()
    return files


def validate_inputs(args: argparse.Namespace) -> list[tuple[str, list[str]]]:
    results: list[tuple[str, list[str]]] = []
    schema_files = trusted_schema_files(args.schema_file)
    envelopes: list[dict[str, Any]] = []
    for path in args.envelope:
        envelope = read_json_input(path)
        errors = validate_envelope(envelope, schema_files)
        results.append((path, errors))
        if not errors:
            envelopes.append(envelope)
    if len(args.envelope) > 1:
        results.append(("<envelope set>", collection_errors(envelopes)))
    for kind, path in args.record:
        if kind not in RECORD_SCHEMAS:
            raise ValueError(f"unknown record kind {kind}; expected one of: {', '.join(RECORD_SCHEMAS)}")
        results.append((path, record_errors(kind, read_json_input(path))))
    if args.audit_events or args.audit_snapshot:
        if not (args.audit_events and args.audit_snapshot):
            raise ValueError("--audit-events and --audit-snapshot must be given together")
        results.append((
            args.audit_events,
            audit_export_errors(
                read_json_input(args.audit_events), read_json_input(args.audit_snapshot), args.anchor,
                read_json_input(args.previous_snapshot) if args.previous_snapshot else None,
            ),
        ))
    elif args.previous_snapshot:
        raise ValueError("--previous-snapshot needs --audit-events and --audit-snapshot")
    return results


def document_hashes(document: Any) -> dict[str, str]:
    """The hashes a gate stores for a ProposedAction or a ReviewSnapshot, after it passes its schema."""
    if not record_errors("proposed-action", document, self_check=False):
        return {"kind": "proposed-action", "action_hash": digest(document), "payload_hash": digest(document["payload"])}
    if not record_errors("review-snapshot", document, self_check=False):
        return {
            "kind": "review-snapshot", "content_hash": digest(document["content"]),
            "payload_hash": digest(document["content"]["arguments"]),
        }
    raise ValueError("--hash takes a valid proposed-action or review-snapshot")


ANNOTATION_TITLE = "agent-approval-gate"


def _annotation_escape(value: str, *, prop: bool = False) -> str:
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if prop else value


def github_annotation(file: str | None, message: str, level: str = "error") -> str:
    """One GitHub Actions workflow command, escaped as the runner expects."""
    where = f"file={_annotation_escape(file, prop=True)}," if file else ""
    return f"::{level} {where}title={ANNOTATION_TITLE}::{_annotation_escape(message)}"


def report_lines(
    results: list[tuple[str, list[str]]], ok: bool, args: argparse.Namespace, user_mode: bool,
) -> list[str]:
    """What the CLI prints for a finished validation: one JSON object, text lines, or workflow commands."""
    if args.json:
        return [json.dumps({"ok": ok, "results": [{"input": name, "errors": errors} for name, errors in results]}, indent=2)]
    github = args.format == "github"
    lines: list[str] = []
    for name, errors in results:
        for error in errors:
            if github:
                lines.append(github_annotation(None if name.startswith("<") or name == "repository" else name, error))
            else:
                lines.append(f"FAIL: {error}" if name == "repository" else f"FAIL: {name}: {error}")
    if ok and not args.quiet:
        summary = (
            "All schemas, examples, negative vectors, and lifecycle invariants passed."
            if not user_mode else f"All {len(results)} inputs passed."
        )
        lines.append(f"::notice title={ANNOTATION_TITLE}::{summary}" if github else summary)
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate this repository's contracts, or your own approval records against them.",
    )
    parser.add_argument("--quiet", action="store_true", help="print nothing on success")
    parser.add_argument("--json", action="store_true", help="print one JSON result object")
    parser.add_argument("--format", choices=["text", "github"], default="text",
                        help="github prints each failure as a GitHub Actions error annotation on its file")
    parser.add_argument("--envelope", action="append", default=[], metavar="FILE",
                        help="complete approval envelope; repeat to also check identities across envelopes")
    parser.add_argument("--record", action="append", nargs=2, default=[], metavar=("KIND", "FILE"),
                        help="one standalone record, e.g. approval-record path.json")
    parser.add_argument("--schema-file", action="append", default=[], metavar="FILE",
                        help="trusted local payload schema for a custom action type")
    parser.add_argument("--audit-events", metavar="FILE", help="exported audit events (.json array or .jsonl)")
    parser.add_argument("--audit-snapshot", metavar="FILE", help="AuditSnapshot manifest for the exported events")
    parser.add_argument("--anchor", metavar="SHA256", help="retained hash of the event preceding a partial export")
    parser.add_argument("--previous-snapshot", metavar="FILE",
                        help="retained AuditSnapshot of the previous export, which this export must continue")
    parser.add_argument("--hash", metavar="FILE",
                        help="print the action, payload, or review content hashes of a proposed-action or review-snapshot")
    args = parser.parse_args(argv)
    if args.hash:
        try:
            print(json.dumps(document_hashes(read_json_input(args.hash)), indent=2))
        except (OSError, ValueError) as error:
            print(json.dumps({"ok": False, "error": str(error)}))
            return 2
        return 0
    user_mode = bool(args.envelope or args.record or args.audit_events or args.audit_snapshot or args.previous_snapshot)
    try:
        results = validate_inputs(args) if user_mode else [("repository", validate_repository())]
    except (OSError, ValueError, TypeError, KeyError, IndexError) as error:
        # Only file and parse failures in your own inputs are specific enough to echo back.
        readable = user_mode and isinstance(error, (OSError, ValueError))
        message = str(error) if readable else "contract input could not be validated"
        if args.json:
            print(json.dumps({"ok": False, "error": message}))
        else:
            print(github_annotation(None, message) if args.format == "github" else f"ERROR: {message}")
        return 2
    ok = not any(errors for _, errors in results)
    for line in report_lines(results, ok, args, user_mode):
        print(line)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
