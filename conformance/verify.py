"""Independent verification helpers for the OAAP restricted JCS profile."""
import base64
import hashlib
import json
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_SAFE = (1 << 53) - 1
HEX = re.compile(r"^[0-9a-f]{64}$")
B64URL = re.compile(r"^[A-Za-z0-9_-]+$")

def jcs(value):
    """RFC 8785 JSON serialization for Unicode scalar strings and safe integers.

    Floats are intentionally outside the OAAP reference profile.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int) and abs(value) <= MAX_SAFE:
        return str(value)
    if isinstance(value, str):
        value.encode("utf-8", errors="strict")
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict) and all(isinstance(k, str) for k in value):
        return "{" + ",".join(jcs(k) + ":" + jcs(value[k]) for k in sorted(value, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise ValueError("value outside OAAP canonical JSON profile")

def digest(value):
    return hashlib.sha256(jcs(value).encode("utf-8")).hexdigest()

def decode_b64url(value):
    if not isinstance(value, str) or not B64URL.fullmatch(value):
        raise ValueError("invalid unpadded base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise ValueError("noncanonical base64url")
    return raw

def verify_receipt(receipt, trusted_keys):
    """Verify hash and signature, never select trust solely from receipt contents."""
    if set(receipt) != {"body", "receipt_id", "signature", "kid"}:
        raise ValueError("invalid envelope")
    body = receipt["body"]
    if body.get("version") != "oaap/0.1":
        raise ValueError("unknown receipt version")
    if not HEX.fullmatch(receipt["receipt_id"]) or digest(body) != receipt["receipt_id"]:
        raise ValueError("receipt hash mismatch")
    key = trusted_keys.get(receipt["kid"])
    if not key or key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
        raise ValueError("untrusted or incompatible receipt signing key")
    Ed25519PublicKey.from_public_bytes(decode_b64url(key["x"])).verify(
        decode_b64url(receipt["signature"]), jcs(body).encode("utf-8"))
    return body

def verify_chain(receipts, trusted_keys, *, principal, trusted_head=None, trusted_sequence=None):
    """Verify a complete chain from genesis; require an externally retained head to detect missing tail."""
    previous = None
    for sequence, receipt in enumerate(receipts, 1):
        body = verify_receipt(receipt, trusted_keys)
        if body.get("principal") != principal or body.get("sequence") != sequence or body.get("previous_receipt_id") != previous:
            raise ValueError("chain discontinuity")
        previous = receipt["receipt_id"]
    if trusted_head is not None:
        if not isinstance(trusted_sequence, int) or trusted_sequence < 1 or trusted_sequence > len(receipts):
            raise ValueError("missing trusted checkpoint")
        if receipts[trusted_sequence - 1]["receipt_id"] != trusted_head:
            raise ValueError("checkpoint mismatch")
    return previous

def verify_checkpoint(checkpoint, trusted_keys, *, principal):
    if set(checkpoint)!={"body","checkpoint_id","signature","kid"}:
        raise ValueError("invalid checkpoint envelope")
    body=checkpoint["body"]
    if set(body)!={"version","principal","sequence","head_receipt_id","issued_at"} or body["version"]!="oaap/0.1" or body["principal"]!=principal:
        raise ValueError("invalid checkpoint body")
    if type(body["sequence"]) is not int or not 0<=body["sequence"]<=MAX_SAFE:
        raise ValueError("invalid checkpoint sequence")
    if body["sequence"]==0:
        if body["head_receipt_id"] is not None: raise ValueError("invalid empty checkpoint")
    elif not isinstance(body["head_receipt_id"],str) or not HEX.fullmatch(body["head_receipt_id"]):
        raise ValueError("invalid checkpoint head")
    payload=b"OAAP-CHECKPOINT-V1\0"+jcs(body).encode("utf-8")
    if hashlib.sha256(payload).hexdigest()!=checkpoint["checkpoint_id"]:
        raise ValueError("checkpoint hash mismatch")
    key=trusted_keys.get(checkpoint["kid"])
    if not key or key.get("kty")!="OKP" or key.get("crv")!="Ed25519":
        raise ValueError("untrusted checkpoint key")
    Ed25519PublicKey.from_public_bytes(decode_b64url(key["x"])).verify(decode_b64url(checkpoint["signature"]),payload)
    return body
