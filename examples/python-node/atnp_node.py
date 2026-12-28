#!/usr/bin/env python3
"""
ATNP/0.1 Zero-Dependency Python 3 Sovereign P2P Node.

Uses ONLY the Python 3 standard library (Python 3.10+): zero pip packages,
zero native extensions. Includes a self-contained RFC 8032 Ed25519
implementation, ATNP canonical JSON & SHA-384 hashing, live anti-replay
challenge-response handshakes, message signature verification, and
permissionless zero-trust challenge storage.

Run:
    python examples/python-node/atnp_node.py --host 127.0.0.1 --port 19090 --name py-atnp-node

Verify live interoperability against the Go ATNP/0.1 conformance suite:
    go run ./cmd/attn-trust conformance --target http://127.0.0.1:19090
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import http.server
import json
import os
import secrets
import signal
import sys
import threading
import urllib.parse
from typing import Any

PROTOCOL_VERSION = "atnp/0.1"
SCOPE_IDENTITY_CHALLENGE = "identity_challenge:v1"
SCOPE_MESSAGE = "propagation_message:v1"
SCOPE_CHALLENGE = "challenge:v1"

# ============================================================================
# 1. Pure-Python RFC 8032 Ed25519 (Extended Twisted Edwards Coordinates)
# ============================================================================

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_recover_x(y: int, sign: int) -> int:
    if y >= _P:
        raise ValueError("ed25519: y coordinate out of range")
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    a = (u * pow(v, _P - 2, _P)) % _P
    x = pow(a, (_P + 3) // 8, _P)
    if (x * x - a) % _P != 0:
        x = (x * _I) % _P
    if (x * x - a) % _P != 0:
        raise ValueError("ed25519: point not on curve")
    if x == 0 and sign == 1:
        raise ValueError("ed25519: invalid zero sign bit")
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_recover_x(_BY, 0)
_BASE = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENT = (0, 1, 1, 0)


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mul(p: tuple[int, int, int, int], n: int) -> tuple[int, int, int, int]:
    res = _IDENT
    addend = p
    while n > 0:
        if n & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        n >>= 1
    return res


def _point_encode(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _point_decode(data: bytes) -> tuple[int, int, int, int]:
    if len(data) != 32:
        raise ValueError("ed25519: invalid encoded point length")
    bits = int.from_bytes(data, "little")
    y = bits & ((1 << 255) - 1)
    x = _ed_recover_x(y, bits >> 255)
    return (x, y, 1, (x * y) % _P)


def _point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _clamp_scalar(digest_low32: bytes) -> int:
    a = int.from_bytes(digest_low32, "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def ed25519_keypair_from_seed(seed: bytes) -> tuple[bytes, bytes]:
    """Derive (public_key_32, seed_32) from a 32-byte RFC 8032 Ed25519 seed."""
    if len(seed) != 32:
        raise ValueError("ed25519: seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    pub = _point_encode(_scalar_mul(_BASE, a))
    return pub, seed


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Produce a 64-byte RFC 8032 Ed25519 signature over message."""
    if len(seed) != 32:
        raise ValueError("ed25519: seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _point_encode(_scalar_mul(_BASE, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _point_encode(_scalar_mul(_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_bytes, s_bytes = signature[:32], signature[32:]
    s = int.from_bytes(s_bytes, "little")
    if s >= _L:
        return False
    try:
        a_pt = _point_decode(public_key)
        r_pt = _point_decode(r_bytes)
    except ValueError:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % _L
    lhs = _scalar_mul(_BASE, s)
    rhs = _point_add(r_pt, _scalar_mul(a_pt, k))
    return _point_equal(lhs, rhs)


# ============================================================================
# 2. ATNP/0.1 Canonical JSON, SHA-384 Hashing & Identifiers
# ============================================================================

def _normalize_go_numbers(obj: Any) -> Any:
    """Match Go's json.Marshal formatting where whole-number floats (e.g. 0.0) serialize as 0."""
    if isinstance(obj, bool) or obj is None:
        return obj
    if isinstance(obj, float) and obj.is_integer():
        return int(obj)
    if isinstance(obj, dict):
        return {k: _normalize_go_numbers(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize_go_numbers(v) for v in obj]
    return obj


def _escape_go_html(raw: str) -> str:
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def go_canonical_json(obj: Any) -> bytes:
    """Serialize obj matching Go's encoding/json.Marshal (insertion order, compact, HTML-escaped)."""
    norm = _normalize_go_numbers(obj)
    s = json.dumps(norm, separators=(",", ":"), ensure_ascii=False)
    return _escape_go_html(s).encode("utf-8")


def atnp_canonical_json(obj: Any) -> bytes:
    """Serialize obj to ATNP-JCS canonical JSON (sorted keys, compact separators, UTF-8)."""
    norm = _normalize_go_numbers(obj)
    s = json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return s.encode("utf-8")


def canonical_hash_go(obj: Any) -> str:
    return "sha384:" + hashlib.sha384(go_canonical_json(obj)).hexdigest()


def canonical_hash_jcs(obj: Any) -> str:
    return "sha384:" + hashlib.sha384(atnp_canonical_json(obj)).hexdigest()


def derive_node_id(pub_key: bytes) -> str:
    return "node:" + hashlib.sha384(pub_key).digest()[:24].hex()


def derive_key_id(algorithm: str, pub_key: bytes) -> str:
    h = hashlib.sha384()
    h.update(algorithm.encode("utf-8"))
    h.update(b":")
    h.update(pub_key)
    return "key:" + h.digest()[:16].hex()


def signing_input(scope: str, payload_hash: str) -> bytes:
    return f"attn-trust:sig:v1\nscope:{scope}\nhash:{payload_hash}".encode("utf-8")


def parse_rfc3339(ts: str) -> datetime.datetime:
    """Parse an RFC 3339 / RFC 3339 Nano timestamp into a UTC datetime."""
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Truncate nanoseconds (>6 fractional digits) to microseconds for Python 3.10 compatibility.
    dot = s.find(".")
    if dot != -1:
        tz_idx = max(s.find("+", dot), s.find("-", dot))
        if tz_idx == -1:
            tz_idx = len(s)
        frac = s[dot + 1 : tz_idx]
        if len(frac) > 6:
            s = s[: dot + 1] + frac[:6] + s[tz_idx:]
    dt = datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def format_rfc3339_utc(dt: datetime.datetime) -> str:
    """Format UTC datetime in Go-compatible RFC3339Nano ('Z' suffix, trailing frac zeros stripped)."""
    u = dt.astimezone(datetime.timezone.utc)
    base = u.strftime("%Y-%m-%dT%H:%M:%S")
    if u.microsecond:
        frac = f"{u.microsecond:06d}".rstrip("0")
        return f"{base}.{frac}Z"
    return base + "Z"


# ============================================================================
# 3. ATNP/0.1 Verification Helpers
# ============================================================================

def verify_public_identity(identity: dict[str, Any], expected_node_id: str) -> tuple[bool, str]:
    """Verify NodeIdentity structure and NodeID == DeriveNodeID(signing_pubkey)."""
    if not isinstance(identity, dict):
        return False, "identity must be a JSON object"
    node_id = identity.get("node_id")
    if not node_id or node_id != expected_node_id:
        return False, f"identity node_id mismatch ({node_id!r} != {expected_node_id!r})"
    keys = identity.get("keys")
    if not isinstance(keys, list) or not keys:
        return False, "identity has no keys"
    for k in keys:
        if k.get("purpose") == "signing" and k.get("algorithm") == "ed25519":
            try:
                pub = bytes.fromhex(k.get("public_key", ""))
            except ValueError:
                continue
            if derive_node_id(pub) == node_id:
                return True, ""
    return False, "no signing key matches DeriveNodeID(public_key)"


def find_signing_pubkey(identity: dict[str, Any], key_id: str) -> bytes | None:
    for k in identity.get("keys") or []:
        if k.get("key_id") == key_id and k.get("algorithm") == "ed25519":
            if k.get("revoked"):
                return None
            try:
                return bytes.fromhex(k.get("public_key", ""))
            except ValueError:
                return None
    return None


def verify_signature_object(
    identity: dict[str, Any],
    sig: dict[str, Any],
    expected_scope: str,
    candidate_hashes: list[str],
) -> tuple[bool, str]:
    if not isinstance(sig, dict):
        return False, "missing signature object"
    if sig.get("scope") != expected_scope:
        return False, f"scope mismatch: expected {expected_scope!r}, got {sig.get('scope')!r}"
    if sig.get("algorithm") != "ed25519":
        return False, f"unsupported algorithm: {sig.get('algorithm')!r}"
    if sig.get("signer_node_id") != identity.get("node_id"):
        return False, "signer_node_id does not match identity"
    payload_hash = sig.get("payload_hash", "")
    if payload_hash not in candidate_hashes:
        return False, "payload_hash mismatch (tampered payload)"
    pub = find_signing_pubkey(identity, sig.get("key_id", ""))
    if pub is None:
        return False, f"signing key {sig.get('key_id')!r} not found or revoked"
    try:
        sig_bytes = base64.b64decode(sig.get("value", ""), validate=True)
    except Exception:
        return False, "invalid base64 signature encoding"
    msg = signing_input(expected_scope, payload_hash)
    if not ed25519_verify(pub, msg, sig_bytes):
        return False, "ed25519 signature verification failed"
    return True, ""


def message_signing_view(msg: dict[str, Any]) -> dict[str, Any]:
    """Build PropagationMessage signing view (excludes 'signature', preserves Go struct order)."""
    return {k: v for k, v in msg.items() if k != "signature"}


def challenge_signing_view(ch: dict[str, Any]) -> dict[str, Any]:
    """Build Challenge signing view matching internal/crypto/envelope.go:challengeSigningView."""
    # Go struct fields excluded or reset:
    #   status -> ""
    #   replies -> nil (omitempty -> omitted)
    #   counter_challenges -> nil (omitempty -> omitted)
    #   updated_at -> time.Time{} ("0001-01-01T00:00:00Z")
    #   signature -> nil (omitempty -> omitted)
    view: dict[str, Any] = {}
    for k, v in ch.items():
        if k in ("replies", "counter_challenges", "signature"):
            continue
        if k == "status":
            view[k] = ""
        elif k == "updated_at":
            view[k] = "0001-01-01T00:00:00Z"
        else:
            view[k] = v
    if "status" not in view:
        view["status"] = ""
    if "updated_at" not in view:
        view["updated_at"] = "0001-01-01T00:00:00Z"
    return view


# ============================================================================
# 4. Sovereign Python ATNP/0.1 Node State
# ============================================================================

class ATNPNode:
    def __init__(self, name: str = "py-atnp-node", seed: bytes | None = None) -> None:
        self.name = name
        self._seed = seed if seed is not None else secrets.token_bytes(32)
        self.public_key, _ = ed25519_keypair_from_seed(self._seed)
        self.node_id = derive_node_id(self.public_key)
        self.key_id = derive_key_id("ed25519", self.public_key)
        self.created_at = datetime.datetime.now(datetime.timezone.utc)
        self.created_at_str = format_rfc3339_utc(self.created_at)

        self._lock = threading.Lock()
        self._nonces: dict[str, datetime.datetime] = {}
        self._nonce_max_age = datetime.timedelta(minutes=5)
        self._identities: dict[str, dict[str, Any]] = {}
        self._messages: list[dict[str, Any]] = []
        self._challenges_by_target: dict[str, list[dict[str, Any]]] = {}
        self._all_challenges: list[dict[str, Any]] = []

    def public_identity(self) -> dict[str, Any]:
        """Return strictly public NodeIdentity (zero private keys, zero mnemonics)."""
        return {
            "node_id": self.node_id,
            "principal_id": f"principal:{self.name}",
            "pseudonym": self.name,
            "created_at": self.created_at_str,
            "active_key_id": self.key_id,
            "keys": [
                {
                    "key_id": self.key_id,
                    "algorithm": "ed25519",
                    "purpose": "signing",
                    "public_key": self.public_key.hex(),
                    "created_at": self.created_at_str,
                    "revoked": False,
                }
            ],
            "taste": {
                "purpose": "ATNP/0.1 zero-dependency Python 3 interoperability node",
                "style_bias_guard": True,
                "updated_at": self.created_at_str,
            },
        }

    def protocol_descriptor(self) -> dict[str, Any]:
        return {
            "protocol": PROTOCOL_VERSION,
            "node_id": self.node_id,
            "algorithms": {
                "signing": ["ed25519"],
                "kem": [],
                "hash": ["sha-384"],
                "aead": [],
                "planned_pqc_signing": ["ml-dsa-65", "slh-dsa"],
            },
            "features": [
                "live_ed25519_handshake",
                "anti_replay_nonces",
                "permissionless_challenges",
                "zero_dependency_python3",
            ],
            "endpoints": [
                "/p2p/protocol",
                "/p2p/identity",
                "/p2p/handshake",
                "/p2p/message",
                "/p2p/challenge",
                "/p2p/challenges",
                "/p2p/snapshot",
            ],
        }

    def consume_nonce(self, nonce: str, now: datetime.datetime) -> bool:
        with self._lock:
            expired = [k for k, ts in self._nonces.items() if now - ts > self._nonce_max_age]
            for k in expired:
                del self._nonces[k]
            if nonce in self._nonces:
                return False
            self._nonces[nonce] = now
            return True

    def sign_handshake(self, challenge_id: str, nonce: str, challenger_id: str, issued_at_raw: str | None) -> tuple[int, dict[str, Any]]:
        now = datetime.datetime.now(datetime.timezone.utc)
        if issued_at_raw:
            try:
                issued_dt = parse_rfc3339(issued_at_raw)
            except ValueError as exc:
                return 400, {"error": f"invalid issued_at timestamp: {exc}"}
            if issued_dt - now > datetime.timedelta(minutes=1):
                return 400, {"error": "handshake issued_at is in the future"}
            if now - issued_dt > self._nonce_max_age:
                return 401, {"error": "handshake nonce expired"}
        else:
            issued_dt = now

        if not self.consume_nonce(nonce, now):
            return 401, {"error": "handshake nonce replay rejected"}

        # Ensure signed_at >= issued_at even under sub-millisecond clock skew.
        signed_dt = now if now >= issued_dt else issued_dt
        issued_str = format_rfc3339_utc(issued_dt)
        signed_str = format_rfc3339_utc(signed_dt)

        # Field order MUST match internal/crypto/identity.go:challengeTranscript
        transcript = {
            "challenge_id": challenge_id,
            "nonce": nonce,
            "challenger_id": challenger_id,
            "responder_id": self.node_id,
            "key_id": self.key_id,
            "algorithm": "ed25519",
            "issued_at": issued_str,
            "signed_at": signed_str,
        }
        payload_hash = canonical_hash_go(transcript)
        sig_bytes = ed25519_sign(self._seed, signing_input(SCOPE_IDENTITY_CHALLENGE, payload_hash))
        proof = dict(transcript)
        proof["signature"] = base64.b64encode(sig_bytes).decode("ascii")
        return 200, proof

    def handle_message(self, env: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        msg = env.get("message")
        sender_id_obj = env.get("sender_identity")
        if not isinstance(msg, dict) or not msg.get("sender_node_id"):
            return 400, {"error": "message missing sender_node_id"}

        sender_node_id = msg["sender_node_id"]
        if isinstance(sender_id_obj, dict) and sender_id_obj.get("node_id"):
            identity = sender_id_obj
        else:
            with self._lock:
                identity = self._identities.get(sender_node_id)

        ok, reason = verify_public_identity(identity, sender_node_id)
        if not ok:
            return 401, {"error": f"unverified sender identity: {reason}"}

        view = message_signing_view(msg)
        hashes = [canonical_hash_go(view), canonical_hash_jcs(view)]
        ok, reason = verify_signature_object(identity, msg.get("signature"), SCOPE_MESSAGE, hashes)
        if not ok:
            return 401, {"error": f"message signature verification failed: {reason}"}

        with self._lock:
            self._identities[sender_node_id] = identity
            self._messages.append(msg)

        return 200, {
            "message_id": msg.get("message_id", ""),
            "decision": "accept_novel",
            "novelty_score": 1.0,
            "independence_score": 1.0,
            "similarity_score": 0.0,
            "escalated_to_deep_model": False,
            "rationale": "Accepted by Python ATNP/0.1 node after Ed25519 + SHA-384 verification",
            "screened_at": format_rfc3339_utc(datetime.datetime.now(datetime.timezone.utc)),
        }

    def handle_challenge(self, env: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        ch = env.get("challenge")
        challenger_id_obj = env.get("challenger_identity")
        if not isinstance(ch, dict):
            return 400, {"error": "missing challenge object"}
        for req in ("challenge_id", "challenger_node_id", "target_id"):
            if not ch.get(req):
                return 400, {"error": f"challenge missing required field {req}"}

        challenger_node_id = ch["challenger_node_id"]
        if isinstance(challenger_id_obj, dict) and challenger_id_obj.get("node_id"):
            identity = challenger_id_obj
        else:
            with self._lock:
                identity = self._identities.get(challenger_node_id)

        ok, reason = verify_public_identity(identity, challenger_node_id)
        if not ok:
            return 401, {"error": f"unverified challenger identity: {reason}"}

        view = challenge_signing_view(ch)
        hashes = [canonical_hash_go(view), canonical_hash_jcs(view)]
        ok, reason = verify_signature_object(identity, ch.get("signature"), SCOPE_CHALLENGE, hashes)
        if not ok:
            return 401, {"error": f"challenge signature verification failed: {reason}"}

        target_id = ch["target_id"]
        with self._lock:
            self._identities[challenger_node_id] = identity
            self._challenges_by_target.setdefault(target_id, []).append(ch)
            self._all_challenges.append(ch)

        return 200, {
            "stored": True,
            "challenge_id": ch["challenge_id"],
        }

    def list_challenges(self, target_id: str) -> dict[str, Any]:
        with self._lock:
            if target_id:
                items = list(self._challenges_by_target.get(target_id, []))
            else:
                items = list(self._all_challenges)
            identities: dict[str, Any] = {}
            for ch in items:
                cid = ch.get("challenger_node_id")
                if cid and cid in self._identities:
                    identities[cid] = self._identities[cid]
        return {
            "challenges": items,
            "identities": identities,
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "protocol": PROTOCOL_VERSION,
                "implementation": "python3-stdlib",
                "name": self.name,
                "node_id": self.node_id,
                "active_key_id": self.key_id,
                "started_at": self.created_at_str,
                "messages_received": len(self._messages),
                "challenges_stored": len(self._all_challenges),
                "identities_known": len(self._identities),
                "nonces_tracked": len(self._nonces),
            }


# ============================================================================
# 5. ThreadingHTTPServer Handler
# ============================================================================

def make_handler(node: ATNPNode) -> type[http.server.BaseHTTPRequestHandler]:
    class ATNPHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[atnp-py] {self.address_string()} - {fmt % args}\n")

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("X-ATNP-Protocol", PROTOCOL_VERSION)
            self.send_header("X-ATNP-Node-ID", node.node_id)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> tuple[dict[str, Any] | None, str | None]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None, "invalid Content-Length header"
            if length <= 0 or length > 4 * 1024 * 1024:
                return None, "request body empty or exceeds 4 MiB limit"
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                return None, f"invalid JSON payload: {exc}"
            if not isinstance(data, dict):
                return None, "JSON payload must be an object"
            return data, None

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path == "/p2p/protocol":
                self._send_json(200, node.protocol_descriptor())
            elif path == "/p2p/identity":
                self._send_json(200, node.public_identity())
            elif path == "/p2p/challenges":
                qs = urllib.parse.parse_qs(parsed.query)
                target_id = qs.get("target_id", [""])[0]
                self._send_json(200, node.list_challenges(target_id))
            elif path == "/p2p/snapshot":
                self._send_json(200, node.snapshot())
            elif path in ("/p2p/handshake", "/p2p/message", "/p2p/challenge"):
                self._send_json(405, {"error": "method not allowed"})
            else:
                self._send_json(404, {"error": f"unknown endpoint: {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path in ("/p2p/protocol", "/p2p/identity", "/p2p/challenges", "/p2p/snapshot"):
                self._send_json(405, {"error": "method not allowed"})
                return
            if path not in ("/p2p/handshake", "/p2p/message", "/p2p/challenge"):
                self._send_json(404, {"error": f"unknown endpoint: {path}"})
                return

            body, err = self._read_json()
            if err is not None or body is None:
                self._send_json(400, {"error": err or "invalid request"})
                return

            if path == "/p2p/handshake":
                cid = body.get("challenge_id")
                nonce = body.get("nonce")
                if not cid or not nonce:
                    self._send_json(400, {"error": "handshake requires challenge_id and nonce"})
                    return
                status, resp = node.sign_handshake(
                    challenge_id=str(cid),
                    nonce=str(nonce),
                    challenger_id=str(body.get("challenger_id", "")),
                    issued_at_raw=body.get("issued_at"),
                )
                self._send_json(status, resp)
            elif path == "/p2p/message":
                status, resp = node.handle_message(body)
                self._send_json(status, resp)
            elif path == "/p2p/challenge":
                status, resp = node.handle_challenge(body)
                self._send_json(status, resp)

    return ATNPHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-dependency Python 3 ATNP/0.1 sovereign P2P node")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=19090, help="Bind port (default: 19090)")
    parser.add_argument("--name", default="py-atnp-node", help="Node pseudonym (default: py-atnp-node)")
    parser.add_argument("--seed-hex", default="", help="Optional 32-byte hex Ed25519 seed for deterministic identity")
    args = parser.parse_args()

    seed = bytes.fromhex(args.seed_hex) if args.seed_hex else None
    node = ATNPNode(name=args.name, seed=seed)
    server = http.server.ThreadingHTTPServer((args.host, args.port), make_handler(node))

    def _shutdown_handler(signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown_handler)

    print(f"ATNP/0.1 Python 3 node listening on http://{args.host}:{args.port}", flush=True)
    print(f"  node_id: {node.node_id}", flush=True)
    print(f"  key_id:  {node.key_id}", flush=True)
    print(f"  name:    {node.name}", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
