"""Generate a TEST-ONLY deterministic fixture. Never use this seed as a real signing key."""
import base64
import hashlib
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from oaap_sdk import canonicalize, digest
enc = lambda x: base64.urlsafe_b64encode(x).decode().rstrip("=")
private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
key = {"kty": "OKP", "crv": "Ed25519", "kid": hashlib.sha256(private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest(), "x": enc(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))}
args = {"\U00010000": "A\nB", "\ue000": 9007199254740991, "a": [True, None, -42]}
body = dict(version="oaap/0.1", principal="person", agent="agent", grant_id="grant", invocation_id="invoke", idempotency_key="idem", tool="crm.read", argument_digest=digest(args), correlation_id="corr", data_scope="demo", dry_run=False, action_digest=digest({"tool":"crm.read","data_scope":"demo","arguments":args,"idempotency_key":"idem","correlation_id":"corr","dry_run":False}), decision="ALLOW", reason="OK", sequence=1, previous_receipt_id=None, created_at="2026-12-22T00:00:00.001Z")
receipts = []
for changes in ({}, {"decision":"OUTCOME","outcome":"SUCCEEDED","result_digest":digest({"record_id":"a"}),"sequence":2}):
    if receipts:
        body = {**body, **changes, "previous_receipt_id": receipts[-1]["receipt_id"]}
    payload = canonicalize(body)
    receipts.append({"body":body.copy(),"receipt_id":digest(body),"signature":enc(private.sign(payload)),"kid":key["kid"]})
fixture = {"note":"Public deterministic testing key only; never trust in production.","key":key, "arguments":args, "arguments_canonical":canonicalize(args).decode(), "arguments_digest":digest(args),"receipts":receipts,"start":{"principal":"person","sequence":0,"receipt_id":None},"head":{"principal":"person","sequence":2,"receipt_id":receipts[-1]["receipt_id"]}}
cp = dict(version="oaap/0.1", principal="person", sequence=2, head_receipt_id=receipts[-1]["receipt_id"], issued_at="2026-12-22T00:00:01.000Z")
payload = b"OAAP-CHECKPOINT-V1\0" + canonicalize(cp)
fixture["checkpoint"] = dict(body=cp, checkpoint_id=hashlib.sha256(payload).hexdigest(), signature=enc(private.sign(payload)), kid=key["kid"])
fixture["invocation"] = dict(tool="crm.read", data_scope="demo", arguments=args, idempotency_key="idem", correlation_id="corr")
Path(__file__).with_name("receipt-vectors.json").write_text(json.dumps(fixture,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
