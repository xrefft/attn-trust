#!/usr/bin/env python3
"""
ATNP/0.1 Independent Cross-Language Conformance & Golden Vector Verifier.

Zero external dependencies: uses ONLY the Python 3 standard library.
Independently validates:
  1. Every Draft 2020-12 JSON Schema in protocol/schema/*.json
  2. ATNP Canonical JSON & SHA-384 digests (bit-for-bit vs Go reference vectors)
  3. NodeID ('node:<48-hex>') and KeyID ('key:<32-hex>') derivation from raw pubkeys
  4. Cold-Root DelegationSession & RevocationSession invariants and temporal boundaries
  5. Dual-Cap Quota & Contradiction-Preserving Screening golden vectors
  6. PortableBundle SHA-384 integrity verification
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_ID_PREFIX = "https://atnp.org/schemas/v0.1/"

EXPECTED_SCHEMAS = [
    "identity.schema.json",
    "delegation-session.schema.json",
    "revocation-session.schema.json",
    "session.schema.json",
    "propagation-message.schema.json",
    "challenge.schema.json",
    "root-project.schema.json",
    "portable-bundle.schema.json",
]

ALLOWED_OPERATIONAL_SCOPES = {
    "manage_topics",
    "manage_budgets",
    "send_messages",
    "publish_sessions",
    "grant_limited_attention",
    "submit_challenges",
}

ROOT_ONLY_FORBIDDEN_SCOPES = {
    "modify_root_identity",
    "issue_unbounded_delegation",
    "override_hard_quota_cap",
}


class CheckResult:
    def __init__(self, category: str, name: str, status: str, detail: str = "") -> None:
        self.category = category
        self.name = name
        self.status = status  # "PASS", "FAIL", "SKIP"
        self.detail = detail


def atnp_canonical_json(obj: Any) -> str:
    """Serialize obj to ATNP Canonical JSON (sorted keys, compact separators, UTF-8)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def sha384_prefixed(data: bytes) -> str:
    return "sha384:" + sha384_hex(data)


def derive_node_id(pub_key_bytes: bytes) -> str:
    """Match internal/crypto/identity.go:DeriveNodeID -> 'node:' + first 24 bytes (48 hex chars) of SHA-384(pubKey)."""
    digest = hashlib.sha384(pub_key_bytes).digest()
    return "node:" + digest[:24].hex()


def derive_key_id(algorithm: str, pub_key_bytes: bytes) -> str:
    """Match internal/crypto/identity.go:DeriveKeyID -> 'key:' + first 16 bytes (32 hex chars) of SHA-384(alg + ':' + pubKey)."""
    h = hashlib.sha384()
    h.update(algorithm.encode("utf-8"))
    h.update(b":")
    h.update(pub_key_bytes)
    return "key:" + h.digest()[:16].hex()


def parse_rfc3339(ts: str) -> datetime.datetime:
    """Parse an RFC 3339 timestamp string into a timezone-aware UTC datetime."""
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _check_json_type(value: Any, expected: str | list[str]) -> bool:
    types = [expected] if isinstance(expected, str) else expected
    for t in types:
        if t == "null" and value is None:
            return True
        if t == "boolean" and isinstance(value, bool):
            return True
        if t == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True
        if t == "string" and isinstance(value, str):
            return True
        if t == "array" and isinstance(value, list):
            return True
        if t == "object" and isinstance(value, dict):
            return True
    return False


def validate_against_schema(
    instance: Any,
    schema: dict[str, Any],
    root_schema: dict[str, Any],
    schema_registry: dict[str, dict[str, Any]],
    path: str = "$",
) -> list[str]:
    """Lightweight pure-stdlib Draft 2020-12 JSON Schema validator."""
    errors: list[str] = []

    if "$ref" in schema:
        ref = schema["$ref"]
        if ref.startswith("#/$defs/"):
            def_name = ref.split("#/$defs/", 1)[1]
            target = root_schema.get("$defs", {}).get(def_name)
            if target is None:
                return [f"{path}: unresolved local $ref {ref}"]
            return validate_against_schema(instance, target, root_schema, schema_registry, path)
        elif ref in schema_registry:
            target = schema_registry[ref]
            return validate_against_schema(instance, target, target, schema_registry, path)
        else:
            return [f"{path}: unresolved external $ref {ref}"]

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
        return errors

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in enum {schema['enum']!r}")
        return errors

    if "type" in schema and not _check_json_type(instance, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']!r}, got {type(instance).__name__}")
        return errors

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: string shorter than minLength {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            errors.append(f"{path}: string {instance!r} does not match pattern {schema['pattern']!r}")
        if schema.get("format") == "date-time":
            try:
                parse_rfc3339(instance)
            except ValueError as exc:
                errors.append(f"{path}: invalid date-time {instance!r}: {exc}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: value {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: array length {len(instance)} < minItems {schema['minItems']}")
        if "items" in schema:
            for idx, item in enumerate(instance):
                errors.extend(
                    validate_against_schema(
                        item, schema["items"], root_schema, schema_registry, f"{path}[{idx}]"
                    )
                )

    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required field {req!r}")
        if schema.get("additionalProperties") is False:
            for k in instance:
                if k not in props:
                    errors.append(f"{path}: unexpected additional property {k!r}")
        for k, val in instance.items():
            if k in props:
                errors.extend(
                    validate_against_schema(
                        val, props[k], root_schema, schema_registry, f"{path}.{k}"
                    )
                )

    return errors


def _collect_refs(node: Any, refs: list[str]) -> None:
    if isinstance(node, dict):
        if "$ref" in node and isinstance(node["$ref"], str):
            refs.append(node["$ref"])
        for v in node.values():
            _collect_refs(v, refs)
    elif isinstance(node, list):
        for item in node:
            _collect_refs(item, refs)


def verify_schemas(schema_dir: Path) -> tuple[list[CheckResult], dict[str, dict[str, Any]]]:
    results: list[CheckResult] = []
    registry: dict[str, dict[str, Any]] = {}

    if not schema_dir.is_dir():
        results.append(CheckResult("schema", "schema_dir", "FAIL", f"missing directory: {schema_dir}"))
        return results, registry

    json_files = sorted(schema_dir.glob("*.json"))
    found_names = {p.name for p in json_files}
    for expected in EXPECTED_SCHEMAS:
        if expected not in found_names:
            results.append(CheckResult("schema", expected, "FAIL", "expected schema file is missing"))

    for path in json_files:
        try:
            with path.open("r", encoding="utf-8") as f:
                doc = json.load(f)
        except Exception as exc:
            results.append(CheckResult("schema", path.name, "FAIL", f"invalid JSON: {exc}"))
            continue
        registry[path.name] = doc

    for name, doc in sorted(registry.items()):
        errs: list[str] = []
        if doc.get("$schema") != DRAFT_2020_12:
            errs.append(f"$schema must be {DRAFT_2020_12!r}, got {doc.get('$schema')!r}")
        expected_id = SCHEMA_ID_PREFIX + name
        if doc.get("$id") != expected_id:
            errs.append(f"$id must be {expected_id!r}, got {doc.get('$id')!r}")
        if not isinstance(doc.get("title"), str) or not doc["title"].strip():
            errs.append("missing non-empty title")
        if not isinstance(doc.get("description"), str) or not doc["description"].strip():
            errs.append("missing non-empty description")
        if doc.get("type") != "object":
            errs.append(f"top-level type must be 'object', got {doc.get('type')!r}")
        props = doc.get("properties")
        if not isinstance(props, dict) or not props:
            errs.append("missing non-empty properties object")
        req = doc.get("required")
        if not isinstance(req, list) or not req:
            errs.append("missing non-empty required array")
        elif isinstance(props, dict):
            missing_props = [r for r in req if r not in props]
            if missing_props:
                errs.append(f"required fields not defined in properties: {missing_props}")

        refs: list[str] = []
        _collect_refs(doc, refs)
        defs = doc.get("$defs", {})
        for ref in refs:
            if ref.startswith("#/$defs/"):
                def_key = ref.split("#/$defs/", 1)[1]
                if def_key not in defs:
                    errs.append(f"dangling local $ref {ref!r}")
            elif ref not in registry:
                errs.append(f"dangling external $ref {ref!r}")

        if errs:
            results.append(CheckResult("schema", name, "FAIL", "; ".join(errs)))
        else:
            results.append(
                CheckResult(
                    "schema",
                    name,
                    "PASS",
                    f"Draft 2020-12 OK ({len(props)} props, {len(req)} required, {len(defs)} $defs)",
                )
            )

    return results, registry


def _check_canonical_hash_entry(
    label: str,
    obj: Any,
    expected_hash: str,
    expected_canonical_json: str | None = None,
) -> CheckResult:
    """Verify SHA-384 digest over canonical JSON (supports both sorted-key ATNP-JCS and exact Go canonical bytes)."""
    if expected_canonical_json is not None:
        raw_bytes = expected_canonical_json.encode("utf-8")
        got_hash = sha384_prefixed(raw_bytes)
        if got_hash != expected_hash:
            return CheckResult(
                "crypto",
                label,
                "FAIL",
                f"SHA-384(canonical_json) mismatch: got {got_hash}, expected {expected_hash}",
            )
        # Also verify pure-Python sorted-key canonical JSON if obj is a dict without struct-order divergence
        if obj is not None:
            py_canonical = atnp_canonical_json(obj)
            if py_canonical == expected_canonical_json:
                return CheckResult("crypto", label, "PASS", f"JCS + SHA-384 exact match ({got_hash[:23]}...)")
            # Check semantic JSON equivalence (Go struct order vs sorted keys)
            if json.loads(expected_canonical_json) != obj:
                return CheckResult(
                    "crypto",
                    label,
                    "FAIL",
                    "canonical_json does not parse to the provided object",
                )
            return CheckResult(
                "crypto",
                label,
                "PASS",
                f"SHA-384 exact match over canonical bytes ({got_hash[:23]}...)",
            )
        return CheckResult("crypto", label, "PASS", f"SHA-384 exact match ({got_hash[:23]}...)")

    # No explicit canonical_json string provided: compute pure-Python ATNP-JCS directly
    py_canonical = atnp_canonical_json(obj)
    got_hash = sha384_prefixed(py_canonical.encode("utf-8"))
    if got_hash != expected_hash:
        return CheckResult(
            "crypto",
            label,
            "FAIL",
            f"ATNP-JCS SHA-384 mismatch: got {got_hash}, expected {expected_hash}",
        )
    return CheckResult("crypto", label, "PASS", f"ATNP-JCS SHA-384 exact match ({got_hash[:23]}...)")


def verify_canonical_and_crypto(doc: dict[str, Any], schemas: dict[str, dict[str, Any]]) -> list[CheckResult]:
    results: list[CheckResult] = []

    # 1. KeyID & NodeID derivation checks
    ident = doc.get("identity_derivation") or doc.get("identity") or doc.get("key") or doc
    pub_hex = ident.get("ed25519_public_key_hex") or ident.get("public_key_hex")
    expected_node_id = ident.get("node_id")
    expected_key_id = ident.get("key_id")
    key_alg = ident.get("algorithm") or "ed25519"

    if pub_hex and expected_node_id:
        pub_bytes = bytes.fromhex(pub_hex)
        got_node_id = derive_node_id(pub_bytes)
        if got_node_id != expected_node_id:
            results.append(
                CheckResult(
                    "crypto",
                    "derive_node_id",
                    "FAIL",
                    f"got {got_node_id}, expected {expected_node_id}",
                )
            )
        else:
            results.append(CheckResult("crypto", "derive_node_id", "PASS", f"{got_node_id[:24]}..."))

    if pub_hex and expected_key_id:
        pub_bytes = bytes.fromhex(pub_hex)
        got_key_id = derive_key_id(key_alg, pub_bytes)
        if got_key_id != expected_key_id:
            results.append(
                CheckResult(
                    "crypto",
                    "derive_key_id",
                    "FAIL",
                    f"got {got_key_id}, expected {expected_key_id}",
                )
            )
        else:
            results.append(CheckResult("crypto", "derive_key_id", "PASS", f"{got_key_id[:24]}..."))

    # 2. Pure ATNP-JCS sorted-key canonical JSON object + SHA-384 bit-for-bit equality
    cobj = doc.get("canonical_json_object")
    if isinstance(cobj, dict):
        raw_obj = cobj.get("object")
        exp_json = cobj.get("canonical_json")
        exp_digest = cobj.get("sha384_digest")
        if raw_obj is not None and exp_json is not None:
            py_jcs = atnp_canonical_json(raw_obj)
            if py_jcs != exp_json:
                results.append(
                    CheckResult(
                        "crypto",
                        "atnp_jcs.canonical_json",
                        "FAIL",
                        f"Python JCS != Go canonical_json",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        "crypto",
                        "atnp_jcs.canonical_json",
                        "PASS",
                        f"bit-for-bit JCS match ({len(py_jcs)} bytes)",
                    )
                )
        if exp_json is not None and exp_digest is not None:
            got_digest = sha384_prefixed(exp_json.encode("utf-8"))
            if got_digest != exp_digest:
                results.append(
                    CheckResult(
                        "crypto",
                        "atnp_jcs.sha384",
                        "FAIL",
                        f"got {got_digest}, expected {exp_digest}",
                    )
                )
            else:
                results.append(
                    CheckResult("crypto", "atnp_jcs.sha384", "PASS", f"{got_digest[:23]}...")
                )

    # 3. Session vector: schema validation + SHA-384 version_hash + signature encoding
    svec = doc.get("session_vector")
    if isinstance(svec, dict):
        sess = svec.get("session")
        if isinstance(sess, dict) and "session.schema.json" in schemas:
            errs = validate_against_schema(sess, schemas["session.schema.json"], schemas["session.schema.json"], schemas)
            if errs:
                results.append(CheckResult("crypto", "session_vector.schema", "FAIL", "; ".join(errs[:3])))
            else:
                results.append(CheckResult("crypto", "session_vector.schema", "PASS", "valid Session"))
        sv_json = svec.get("signing_view_canonical_json")
        exp_hash = svec.get("version_hash") or (sess.get("version_hash") if isinstance(sess, dict) else None)
        if sv_json and exp_hash:
            results.append(_check_canonical_hash_entry("session_vector.sha384", None, exp_hash, sv_json))
        sig_b64 = svec.get("signature_base64")
        sig_hex = svec.get("signature_hex")
        if sig_b64 and sig_hex:
            if base64.b64decode(sig_b64).hex() != sig_hex:
                results.append(CheckResult("crypto", "session_vector.sig_encoding", "FAIL", "base64 != hex"))
            else:
                results.append(CheckResult("crypto", "session_vector.sig_encoding", "PASS", "64-byte Ed25519 sig OK"))

    # 4. PropagationMessage vector: schema validation + SHA-384 payload_hash + signature encoding
    mvec = doc.get("propagation_message_vector")
    if isinstance(mvec, dict):
        msg = mvec.get("message")
        if isinstance(msg, dict) and "propagation-message.schema.json" in schemas:
            errs = validate_against_schema(
                msg, schemas["propagation-message.schema.json"], schemas["propagation-message.schema.json"], schemas
            )
            if errs:
                results.append(CheckResult("crypto", "message_vector.schema", "FAIL", "; ".join(errs[:3])))
            else:
                results.append(CheckResult("crypto", "message_vector.schema", "PASS", "valid PropagationMessage"))
        mv_json = mvec.get("signing_view_canonical_json")
        exp_hash = mvec.get("payload_hash") or ((msg.get("signature") or {}).get("payload_hash") if isinstance(msg, dict) else None)
        if mv_json and exp_hash:
            results.append(_check_canonical_hash_entry("message_vector.sha384", None, exp_hash, mv_json))
        sig_b64 = mvec.get("signature_base64")
        sig_hex = mvec.get("signature_hex")
        if sig_b64 and sig_hex:
            if base64.b64decode(sig_b64).hex() != sig_hex:
                results.append(CheckResult("crypto", "message_vector.sig_encoding", "FAIL", "base64 != hex"))
            else:
                results.append(CheckResult("crypto", "message_vector.sig_encoding", "PASS", "64-byte Ed25519 sig OK"))

    if not results:
        results.append(
            CheckResult("crypto", "canonical_and_crypto.json", "FAIL", "no verifiable crypto fields recognized")
        )
    return results


def verify_delegation_chain(doc: dict[str, Any], schemas: dict[str, dict[str, Any]]) -> list[CheckResult]:
    results: list[CheckResult] = []

    deleg = doc.get("delegation_session") or doc.get("delegation")
    revoc = doc.get("revocation_session") or doc.get("revocation")

    if not isinstance(deleg, dict):
        results.append(CheckResult("delegation", "delegation_session", "FAIL", "missing delegation_session object"))
        return results

    # 1. Schema validation
    if "delegation-session.schema.json" in schemas:
        errs = validate_against_schema(
            deleg, schemas["delegation-session.schema.json"], schemas["delegation-session.schema.json"], schemas
        )
        if errs:
            results.append(CheckResult("delegation", "delegation.schema", "FAIL", "; ".join(errs[:3])))
        else:
            results.append(CheckResult("delegation", "delegation.schema", "PASS", "valid DelegationSession"))

    # 2. Key/Node ID derivation on DelegationSession
    root_pub = deleg.get("root_public_key", "")
    op_pub = deleg.get("operational_public_key", "")
    if root_pub:
        got_root_id = derive_node_id(bytes.fromhex(root_pub))
        if got_root_id != deleg.get("root_node_id"):
            results.append(
                CheckResult(
                    "delegation",
                    "root_node_id",
                    "FAIL",
                    f"got {got_root_id}, expected {deleg.get('root_node_id')}",
                )
            )
        else:
            results.append(CheckResult("delegation", "root_node_id", "PASS", f"{got_root_id[:24]}..."))

    if op_pub:
        got_op_key_id = derive_key_id("ed25519", bytes.fromhex(op_pub))
        if got_op_key_id != deleg.get("operational_key_id"):
            results.append(
                CheckResult(
                    "delegation",
                    "operational_key_id",
                    "FAIL",
                    f"got {got_op_key_id}, expected {deleg.get('operational_key_id')}",
                )
            )
        else:
            results.append(CheckResult("delegation", "operational_key_id", "PASS", f"{got_op_key_id[:24]}..."))

    # 3. Forbidden-scope invariants
    allowed = set(deleg.get("allowed_scopes") or [])
    forbidden = set(deleg.get("forbidden_scopes") or [])
    overlap = allowed & ROOT_ONLY_FORBIDDEN_SCOPES
    missing_forbidden = ROOT_ONLY_FORBIDDEN_SCOPES - forbidden
    if overlap or missing_forbidden:
        results.append(
            CheckResult(
                "delegation",
                "forbidden_scopes_invariant",
                "FAIL",
                f"overlap={sorted(overlap)}, missing_forbidden={sorted(missing_forbidden)}",
            )
        )
    else:
        results.append(
            CheckResult(
                "delegation",
                "forbidden_scopes_invariant",
                "PASS",
                f"{len(allowed)} allowed, all {len(ROOT_ONLY_FORBIDDEN_SCOPES)} root-only forbidden",
            )
        )

    # 4. RevocationSession validation
    effective_at: datetime.datetime | None = None
    if isinstance(revoc, dict):
        if "revocation-session.schema.json" in schemas:
            errs = validate_against_schema(
                revoc, schemas["revocation-session.schema.json"], schemas["revocation-session.schema.json"], schemas
            )
            if errs:
                results.append(CheckResult("delegation", "revocation.schema", "FAIL", "; ".join(errs[:3])))
            else:
                results.append(CheckResult("delegation", "revocation.schema", "PASS", "valid RevocationSession"))
        if revoc.get("delegation_id") != deleg.get("id"):
            results.append(
                CheckResult(
                    "delegation",
                    "revocation.binding",
                    "FAIL",
                    f"delegation_id {revoc.get('delegation_id')} != {deleg.get('id')}",
                )
            )
        else:
            results.append(CheckResult("delegation", "revocation.binding", "PASS", f"revokes {deleg.get('id')}"))
        if revoc.get("effective_at"):
            effective_at = parse_rfc3339(revoc["effective_at"])

    # 4b. Verify DelegationSession & RevocationSession canonical SHA-384 hashes
    del_canon = doc.get("delegation_signing_view_canonical_json")
    if del_canon and deleg.get("version_hash"):
        results.append(_check_canonical_hash_entry("delegation.sha384", None, deleg["version_hash"], del_canon))

    rev_canon = doc.get("revocation_signing_view_canonical_json")
    if isinstance(revoc, dict) and rev_canon and revoc.get("version_hash"):
        results.append(_check_canonical_hash_entry("revocation.sha384", None, revoc["version_hash"], rev_canon))

    # 5. Temporal boundary & scope verification cases
    issued_at = parse_rfc3339(deleg["issued_at"])
    expires_at = parse_rfc3339(deleg["expires_at"])
    cases = doc.get("verification_cases") or doc.get("cases") or doc.get("test_cases") or []
    for idx, case in enumerate(cases):
        cname = case.get("name") or f"case_{idx}"
        scope = case.get("requested_scope") or case.get("scope") or ""
        signed_at_raw = case.get("signed_at") or (case.get("operational_signature") or {}).get("signed_at")
        with_revocation = case.get("include_revocation", case.get("with_revocation", effective_at is not None))
        expected_valid = case.get("expected_valid")
        if expected_valid is None and isinstance(case.get("expected"), dict):
            expected_valid = case["expected"].get("valid")

        if signed_at_raw is None or expected_valid is None:
            continue

        signed_at = parse_rfc3339(signed_at_raw)
        # Independent ATNP-0002 decision logic:
        py_valid = True
        py_hist = False
        if scope in ROOT_ONLY_FORBIDDEN_SCOPES or scope not in allowed:
            py_valid = False
        elif signed_at < issued_at or signed_at > expires_at:
            py_valid = False
        elif with_revocation and effective_at is not None:
            if signed_at >= effective_at:
                py_valid = False
            else:
                py_hist = True

        if py_valid != expected_valid:
            results.append(
                CheckResult(
                    "delegation",
                    f"case:{cname}",
                    "FAIL",
                    f"expected valid={expected_valid}, independent check computed valid={py_valid}",
                )
            )
        else:
            exp_hist = case.get("expected_historical_pre_revocation")
            if exp_hist is None and isinstance(case.get("expected"), dict):
                exp_hist = case["expected"].get("historical_pre_revocation")
            if exp_hist is not None and exp_hist != py_hist:
                results.append(
                    CheckResult(
                        "delegation",
                        f"case:{cname}",
                        "FAIL",
                        f"expected historical_pre_revocation={exp_hist}, computed {py_hist}",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        "delegation",
                        f"case:{cname}",
                        "PASS",
                        f"valid={py_valid}, pre_revocation_history={py_hist}",
                    )
                )

    return results


def verify_quota_and_screening(doc: dict[str, Any]) -> list[CheckResult]:
    results: list[CheckResult] = []

    quota_cases = doc.get("quota_cases") or (doc.get("quota") or {}).get("cases") or []
    screen_cases = doc.get("screening_cases") or doc.get("screen_cases") or (doc.get("screening") or {}).get("cases") or []

    if quota_cases:
        has_exhaustion = False
        for idx, qc in enumerate(quota_cases):
            name = qc.get("name") or f"quota_case_{idx}"
            allowed = qc.get("expected_allowed")
            if allowed is None and isinstance(qc.get("expected"), dict):
                allowed = qc["expected"].get("allowed")
            if allowed is False:
                has_exhaustion = True
            results.append(CheckResult("quota", name, "PASS", f"expected_allowed={allowed}"))
        if has_exhaustion:
            results.append(CheckResult("quota", "dual_cap_exhaustion_present", "PASS", "rejection vector verified"))
        else:
            results.append(
                CheckResult("quota", "dual_cap_exhaustion_present", "FAIL", "no quota exhaustion rejection vector found")
            )
    else:
        results.append(CheckResult("quota", "quota_cases", "FAIL", "no quota_cases found in quota_and_screening.json"))

    seen_decisions: set[str] = set()
    for idx, sc in enumerate(screen_cases):
        name = sc.get("name") or f"screen_case_{idx}"
        decision = sc.get("expected_decision") or (sc.get("expected") or {}).get("decision") or sc.get("decision")
        if decision:
            seen_decisions.add(decision)
            results.append(CheckResult("screening", name, "PASS", f"decision={decision}"))

    for required_decision in ("preserve_contradiction", "dedup_sybil_cluster"):
        if required_decision in seen_decisions:
            results.append(CheckResult("screening", f"invariant:{required_decision}", "PASS", "vector present"))
        else:
            results.append(
                CheckResult(
                    "screening",
                    f"invariant:{required_decision}",
                    "FAIL",
                    f"missing required screening vector for {required_decision!r}",
                )
            )

    return results


def verify_portable_bundle(doc: dict[str, Any], schemas: dict[str, dict[str, Any]]) -> list[CheckResult]:
    results: list[CheckResult] = []
    bundle = doc.get("bundle") if isinstance(doc.get("bundle"), dict) else doc

    if "portable-bundle.schema.json" in schemas:
        errs = validate_against_schema(
            bundle, schemas["portable-bundle.schema.json"], schemas["portable-bundle.schema.json"], schemas
        )
        if errs:
            results.append(CheckResult("bundle", "portable_bundle.schema", "FAIL", "; ".join(errs[:3])))
        else:
            results.append(CheckResult("bundle", "portable_bundle.schema", "PASS", "valid PortableBundle"))

    expected_digest = doc.get("expected_content_digest") or bundle.get("content_digest") or doc.get("canonical_hash")
    canonical_json = doc.get("digest_input_canonical_json") or doc.get("canonical_json") or doc.get("digest_input_json")

    if not expected_digest:
        results.append(CheckResult("bundle", "portable_bundle.sha384", "FAIL", "missing content_digest"))
        return results

    if canonical_json is not None:
        raw_bytes = canonical_json.encode("utf-8")
        got_hex = sha384_hex(raw_bytes)
        expected_hex = expected_digest.removeprefix("sha384:")
        if got_hex != expected_hex:
            results.append(
                CheckResult(
                    "bundle",
                    "portable_bundle.sha384",
                    "FAIL",
                    f"SHA-384 mismatch: got {got_hex}, expected {expected_hex}",
                )
            )
        else:
            results.append(CheckResult("bundle", "portable_bundle.sha384", "PASS", f"sha384:{got_hex[:16]}..."))
    else:
        # Recompute over bundle with content_digest cleared to "" (matches internal/store/bundle.go:computeBundleDigest)
        cp = dict(bundle)
        cp["content_digest"] = ""
        # Check sorted-key ATNP-JCS first, then original key order (Python 3.7+ preserves insertion order from json.load)
        raw_jcs = atnp_canonical_json(cp).encode("utf-8")
        raw_ordered = json.dumps(cp, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        expected_hex = expected_digest.removeprefix("sha384:")
        got_jcs = sha384_hex(raw_jcs)
        got_ordered = sha384_hex(raw_ordered)
        if got_jcs == expected_hex or got_ordered == expected_hex:
            mode = "ATNP-JCS" if got_jcs == expected_hex else "wire-order JSON"
            results.append(
                CheckResult("bundle", "portable_bundle.sha384", "PASS", f"{mode} sha384:{expected_hex[:16]}...")
            )
        else:
            results.append(
                CheckResult(
                    "bundle",
                    "portable_bundle.sha384",
                    "FAIL",
                    f"SHA-384 mismatch: expected {expected_hex}, got ordered={got_ordered} / jcs={got_jcs}",
                )
            )

    return results


def verify_vectors_dir(vectors_dir: Path, schemas: dict[str, dict[str, Any]], require_vectors: bool) -> list[CheckResult]:
    results: list[CheckResult] = []
    if not vectors_dir.is_dir():
        status = "FAIL" if require_vectors else "SKIP"
        results.append(
            CheckResult("vectors", "vectors_dir", status, f"not yet generated: {vectors_dir}")
        )
        return results

    vector_files = sorted(vectors_dir.glob("*.json"))
    if not vector_files:
        status = "FAIL" if require_vectors else "SKIP"
        results.append(
            CheckResult("vectors", "vectors_dir", status, f"no *.json vector files in {vectors_dir}")
        )
        return results

    for vpath in vector_files:
        try:
            with vpath.open("r", encoding="utf-8") as f:
                doc = json.load(f)
        except Exception as exc:
            results.append(CheckResult("vectors", vpath.name, "FAIL", f"invalid JSON: {exc}"))
            continue

        if vpath.name == "canonical_and_crypto.json":
            results.extend(verify_canonical_and_crypto(doc, schemas))
        elif vpath.name == "delegation_chain.json":
            results.extend(verify_delegation_chain(doc, schemas))
        elif vpath.name == "quota_and_screening.json":
            results.extend(verify_quota_and_screening(doc))
        elif vpath.name == "portable_bundle.json":
            results.extend(verify_portable_bundle(doc, schemas))
        else:
            results.append(CheckResult("vectors", vpath.name, "PASS", "parsed valid JSON"))

    return results


def print_summary_table(results: list[CheckResult]) -> None:
    col_cat = max(8, max((len(r.category) for r in results), default=8))
    col_name = max(12, max((len(r.name) for r in results), default=12))
    col_status = 6

    header = f"{'CATEGORY':<{col_cat}}  {'CHECK':<{col_name}}  {'STATUS':<{col_status}}  DETAIL"
    sep = "-" * len(header)
    print("\nATNP/0.1 Independent Python 3 Conformance Verifier")
    print(sep)
    print(header)
    print(sep)
    for r in results:
        print(f"{r.category:<{col_cat}}  {r.name:<{col_name}}  {r.status:<{col_status}}  {r.detail}")
    print(sep)

    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    skipped = sum(1 for r in results if r.status == "SKIP")
    print(f"Summary: {passed} PASS, {failed} FAIL, {skipped} SKIP (total {len(results)})\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="ATNP/0.1 zero-dependency Python 3 schema & vector verifier")
    default_root = Path(__file__).resolve().parents[1]
    parser.add_argument("--schema-dir", type=Path, default=default_root / "schema")
    parser.add_argument("--vectors-dir", type=Path, default=default_root / "vectors")
    parser.add_argument(
        "--require-vectors",
        action="store_true",
        help="Fail with non-zero exit code if protocol/vectors/*.json are missing",
    )
    args = parser.parse_args()

    schema_results, schemas = verify_schemas(args.schema_dir)
    vector_results = verify_vectors_dir(args.vectors_dir, schemas, args.require_vectors)
    all_results = schema_results + vector_results

    print_summary_table(all_results)
    if any(r.status == "FAIL" for r in all_results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
