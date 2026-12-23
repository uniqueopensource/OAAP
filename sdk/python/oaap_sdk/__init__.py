"""OAAP 0.1 local working-draft SDK. Verification requires an independently trusted key."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Any, Literal, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SAFE = 2**53 - 1
HEX = re.compile(r"^[0-9a-f]{64}$")
UTC = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$")
B64 = re.compile(r"^[A-Za-z0-9_-]+$")
MAX_RESPONSE = 4_194_304
Decision = Literal["ALLOW", "DENY", "HOLD", "APPROVE", "EXPIRE", "OUTCOME"]
Outcome = Literal["SUCCEEDED", "FAILED", "UNKNOWN", "SIMULATED"]


class OAAPError(Exception):
    def __init__(self, code: str, message: str, status: int | None = None):
        super().__init__(message)
        self.code, self.status = code, status


def canonicalize(value: Any) -> bytes:
    """RFC 8785 subset: valid Unicode, safe integers, exact UTF-16 key sorting."""
    active: set[int] = set()

    def quote(s: str) -> str:
        # Python strings may carry unpaired UTF-16 surrogates; refuse these.
        s.encode("utf-8", errors="strict")
        return json.dumps(s, ensure_ascii=False, separators=(",", ":"))

    def encode(v: Any, depth: int = 0) -> str:
        if depth > 128:
            raise ValueError("JSON too deeply nested")
        if v is None:
            return "null"
        if type(v) is bool:
            return "true" if v else "false"
        if type(v) is int:
            if not -SAFE <= v <= SAFE:
                raise ValueError("Only safe integer JSON numbers are supported")
            return str(v)
        if type(v) is str:
            return quote(v)
        if type(v) not in (list, dict):
            raise TypeError("Only JSON values are supported")
        ref = id(v)
        if ref in active:
            raise ValueError("Cyclic JSON value")
        active.add(ref)
        try:
            if type(v) is list:
                return "[" + ",".join(encode(x, depth + 1) for x in v) + "]"
            if not all(type(k) is str for k in v):
                raise TypeError("JSON object keys must be strings")
            # Big-endian UTF-16 byte order matches unsigned code-unit order.
            return "{" + ",".join(
                quote(k) + ":" + encode(v[k], depth + 1) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))
            ) + "}"
        finally:
            active.remove(ref)

    return encode(value).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonicalize(value)).hexdigest()


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


class ReceiptBody(StrictModel):
    version: Literal["oaap/0.1"]
    principal: str = Field(min_length=1)
    agent: str = Field(min_length=1)
    grant_id: str = Field(min_length=1)
    invocation_id: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    argument_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    correlation_id: str = Field(min_length=1)
    data_scope: str = Field(min_length=1)
    dry_run: bool
    action_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    decision: Decision
    reason: str = Field(min_length=1)
    sequence: int = Field(ge=1, le=SAFE)
    previous_receipt_id: str | None
    created_at: str
    outcome: Outcome | None = None
    result_digest: str | None = None
    approver: str | None = None
    approval_reason_digest: str | None = None

    @field_validator("created_at")
    @classmethod
    def timestamp(cls, v: str) -> str:
        if not UTC.fullmatch(v):
            raise ValueError("Expected UTC timestamp")
        datetime.fromisoformat(v.removesuffix("Z") + "+00:00")
        return v

    @model_validator(mode="after")
    def links(self) -> ReceiptBody:
        if (self.sequence == 1) != (self.previous_receipt_id is None):
            raise ValueError("Invalid genesis link")
        for key in ("previous_receipt_id", "result_digest", "approval_reason_digest"):
            v = getattr(self, key)
            if v is not None and not HEX.fullmatch(v):
                raise ValueError("Invalid digest")
        for key in ("outcome", "result_digest", "approver", "approval_reason_digest"):
            if key in self.model_fields_set and getattr(self, key) is None:
                raise ValueError("Optional receipt fields cannot be null")
        if self.decision == "OUTCOME" and self.outcome is None:
            raise ValueError("Missing outcome")
        if self.approver == "":
            raise ValueError("Empty approver")
        return self


class Receipt(StrictModel):
    body: ReceiptBody
    receipt_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str
    kid: str = Field(min_length=1)


class TrustedKey(StrictModel):
    kty: Literal["OKP"]
    crv: Literal["Ed25519"]
    x: str
    kid: str = Field(min_length=1)
    alg: Literal["EdDSA"] | None = None
    use: Literal["sig"] | None = None
    key_ops: list[Literal["verify"]] | None = None


class Checkpoint(StrictModel):
    principal: str = Field(min_length=1)
    sequence: int = Field(ge=0, le=SAFE)
    receipt_id: str | None

    @model_validator(mode="after")
    def genesis(self) -> Checkpoint:
        if self.sequence == 0:
            if self.receipt_id is not None:
                raise ValueError("Invalid genesis checkpoint")
        elif self.receipt_id is None or not HEX.fullmatch(self.receipt_id):
            raise ValueError("Invalid head")
        return self


class CheckpointBody(StrictModel):
    version: Literal["oaap/0.1"]
    principal: str
    sequence: int = Field(ge=0, le=SAFE)
    head_receipt_id: str | None
    issued_at: str

    @field_validator("issued_at")
    @classmethod
    def checkpoint_timestamp(cls, value: str) -> str:
        if not UTC.fullmatch(value):
            raise ValueError("Expected UTC timestamp")
        datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
        return value


class SignedCheckpoint(StrictModel):
    body: CheckpointBody
    checkpoint_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str
    kid: str


class Capability(StrictModel):
    tool: str
    description: str
    data_scopes: list[str]
    risk: Literal["low", "medium", "high"]
    cost_minor: int = Field(ge=0, le=SAFE)
    currency: Literal["USD"]
    approval_required: bool


class Manifest(StrictModel):
    version: Literal["oaap/0.1"]
    capabilities: list[Capability]


class Invocation(StrictModel):
    tool: str = Field(min_length=1)
    data_scope: str = Field(min_length=1)
    arguments: dict[str, Any]
    idempotency_key: str = Field(min_length=1)
    correlation_id: str = Field(min_length=1)
    dry_run: bool | None = None


class InvocationResult(StrictModel):
    invocation_id: str
    decision: Decision
    receipt: Receipt
    result: Any = None
    outcome_receipt: Receipt | None = None


class Confirmation(StrictModel):
    jkt: str = Field(min_length=1)


class GrantRequest(StrictModel):
    principal: str = Field(min_length=1)
    agent: str = Field(min_length=1)
    tools: list[str] = Field(min_length=1)
    data_scopes: list[str] = Field(min_length=1)
    expires_at: str
    budget_minor: int = Field(ge=0, le=SAFE)
    currency: Literal["USD"]
    parent_grant_id: str | None = None
    cnf: Confirmation | None = None


class GrantResponse(BaseModel):
    model_config = ConfigDict(strict=True, extra="allow", frozen=True)
    grant_id: str
    token: str


def _b64(value: str, length: int) -> bytes:
    if not isinstance(value, str) or not B64.fullmatch(value):
        raise ValueError("Invalid base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(raw) != length or base64.urlsafe_b64encode(raw).decode().rstrip("=") != value:
        raise ValueError("Noncanonical base64url")
    return raw


def verify_receipt(receipt: Mapping[str, Any] | Receipt, key: Mapping[str, Any] | TrustedKey) -> Receipt:
    """Return a verified receipt, or raise OAAPError. Never fetches a key."""
    try:
        # Revalidate models too: nested mutable fields or model_construct can bypass validation.
        raw = receipt.model_dump(exclude_unset=True) if isinstance(receipt, Receipt) else dict(receipt)
        key_raw = key.model_dump(exclude_unset=True) if isinstance(key, TrustedKey) else dict(key)
        r = Receipt.model_validate(raw)
        k = TrustedKey.model_validate(key_raw)
        if r.kid != k.kid:
            raise ValueError("Untrusted key ID")
        pub = Ed25519PublicKey.from_public_bytes(_b64(k.x, 32))
        if hashlib.sha256(pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest() != k.kid:
            raise ValueError("Wrong key fingerprint")
        payload = canonicalize(raw["body"])
        if hashlib.sha256(payload).hexdigest() != r.receipt_id:
            raise ValueError("Receipt ID mismatch")
        pub.verify(_b64(r.signature, 64), payload)
        return r
    except (ValueError, TypeError, KeyError, InvalidSignature, AttributeError, OverflowError) as exc:
        raise OAAPError("INVALID_RECEIPT", "Receipt verification failed") from exc


def verify_checkpoint(value: Mapping[str, Any] | SignedCheckpoint, key: Mapping[str, Any] | TrustedKey) -> Checkpoint:
    """Validate the domain-separated signed checkpoint; retain it outside the gateway."""
    try:
        raw = value.model_dump(exclude_unset=True) if isinstance(value, SignedCheckpoint) else dict(value)
        cp = SignedCheckpoint.model_validate(raw)
        k = TrustedKey.model_validate(key.model_dump(exclude_unset=True) if isinstance(key, TrustedKey) else dict(key))
        if cp.kid != k.kid:
            raise ValueError("Wrong key")
        pub = Ed25519PublicKey.from_public_bytes(_b64(k.x, 32))
        if hashlib.sha256(pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest() != k.kid:
            raise ValueError("Wrong key fingerprint")
        payload = b"OAAP-CHECKPOINT-V1\0" + canonicalize(raw["body"])
        if hashlib.sha256(payload).hexdigest() != cp.checkpoint_id:
            raise ValueError("Checkpoint ID mismatch")
        pub.verify(_b64(cp.signature, 64), payload)
        return Checkpoint(principal=cp.body.principal, sequence=cp.body.sequence, receipt_id=cp.body.head_receipt_id)
    except (ValueError, TypeError, KeyError, AttributeError, InvalidSignature, OverflowError) as exc:
        raise OAAPError("INVALID_RECEIPT", "Checkpoint verification failed") from exc


def verify_action(receipt: Mapping[str, Any] | Receipt, key: Mapping[str, Any] | TrustedKey, request: Invocation) -> Receipt:
    """Check exact action binding in addition to signature validity."""
    r = verify_receipt(receipt, key)
    normalized = request.model_dump(exclude_none=True)
    normalized.setdefault("dry_run",False)
    body = r.body
    if (body.tool != normalized["tool"] or body.data_scope != normalized["data_scope"] or body.idempotency_key != normalized["idempotency_key"]
            or body.correlation_id != normalized["correlation_id"] or body.dry_run != normalized["dry_run"]
            or body.argument_digest != digest(normalized["arguments"]) or body.action_digest != digest(normalized)):
        raise OAAPError("INVALID_RECEIPT", "Invocation binding mismatch")
    return r


def verify_chain(receipts: Sequence[Mapping[str, Any] | Receipt],
                 keys: Mapping[str, Mapping[str, Any] | TrustedKey],
                 start: Checkpoint, expected_head: Checkpoint | None = None) -> Checkpoint:
    try:
        head = Checkpoint.model_validate(start.model_dump())
        if expected_head is not None:
            expected_head = Checkpoint.model_validate(expected_head.model_dump())
            if expected_head.principal != head.principal:
                raise ValueError("Wrong checkpoint principal")
        for candidate in receipts:
            kid = candidate.kid if isinstance(candidate, Receipt) else candidate.get("kid")
            if kid is None or kid not in keys:
                raise ValueError("Unknown key ID")
            r = verify_receipt(candidate, keys[kid])
            if (r.body.principal != head.principal or r.body.sequence != head.sequence + 1
                    or r.body.previous_receipt_id != head.receipt_id):
                raise ValueError("Receipt chain gap, fork, or wrong principal")
            head = Checkpoint(principal=r.body.principal, sequence=r.body.sequence, receipt_id=r.receipt_id)
        if expected_head is not None and head != expected_head:
            raise ValueError("Unexpected head; chain incomplete or divergent")
        return head
    except (ValueError, TypeError, AttributeError, KeyError) as exc:
        raise OAAPError("INVALID_RECEIPT", "Receipt chain verification failed") from exc


def _json(data: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in items:
            if k in out:
                raise ValueError("Duplicate JSON field")
            out[k] = v
        return out
    def reject(value: str) -> Any:
        raise ValueError("Invalid JSON number")
    v = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject)
    canonicalize(v)
    return v


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class _Transport:
    def __init__(self, base_url: str, credential: str | None = None, timeout: float = 10):
        url = urllib.parse.urlsplit(base_url)
        if (not (url.scheme == "https" or url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1"))
            or url.username is not None or url.password is not None or url.query or url.fragment
            or url.path not in ("", "/") or not url.hostname):
            raise ValueError("Use an HTTPS origin (loopback HTTP allowed)")
        if credential is not None and (not credential or re.search(r"[\x00-\x20\x7f]", credential)):
            raise ValueError("Invalid credential")
        if not 0 < timeout < float("inf"):
            raise ValueError("Invalid timeout")
        self._origin = f"{url.scheme}://{url.netloc}"
        self._credential = credential
        self._timeout = timeout
        # Explicitly disallow redirects: no delegated credential is forwarded.
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _request(self, method: str, path: str, body: Any = None, auth: bool = True) -> Any:
        headers = {"Accept": "application/json"}
        if auth:
            if not self._credential:
                raise OAAPError("MISSING_CREDENTIAL", "Authentication required")
            headers["Authorization"] = "Bearer " + self._credential
        payload = canonicalize(body) if body is not None else None
        if payload is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self._origin + path, data=payload, headers=headers, method=method)
        try:
            res = self._opener.open(req, timeout=self._timeout)
        except urllib.error.HTTPError as err:
            # Parse bounded error code only; redact arbitrary server strings.
            code = f"HTTP_{err.code}"
            try:
                data = err.read(MAX_RESPONSE + 1)
                if len(data) <= MAX_RESPONSE:
                    parsed = _json(data)
                    if isinstance(parsed, dict):
                        nested = parsed.get("error") if isinstance(parsed.get("error"), dict) else parsed
                        if isinstance(parsed.get("error"), str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}",parsed["error"]):
                            code = parsed["error"]
                        elif isinstance(nested.get("code"), str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}",nested["code"]):
                            code = nested["code"]
            except (ValueError, TypeError, OSError, RecursionError):
                pass
            finally:
                err.close()
            raise OAAPError(code, "OAAP gateway rejected request", err.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise OAAPError("TRANSPORT_ERROR", "OAAP gateway request failed; outcome may be unknown") from None
        with res:
            response = res.read(MAX_RESPONSE + 1)
            if len(response) > MAX_RESPONSE:
                raise OAAPError("INVALID_RESPONSE", "Gateway response exceeds size bound", res.status)
            try:
                return _json(response)
            except (ValueError, TypeError, RecursionError):
                raise OAAPError("INVALID_RESPONSE", "Gateway response is not valid JSON", res.status) from None

    def manifest(self) -> Manifest:
        return Manifest.model_validate(self._request("GET", "/v1/manifest", auth=False))

    def discover_keys(self) -> list[TrustedKey]:
        """Discovery only, not a trust anchor."""
        return [TrustedKey.model_validate(k) for k in self._request("GET", "/v1/keys", auth=False)["keys"]]


class AgentClient(_Transport):
    def invoke(self, request: Invocation) -> InvocationResult:
        return InvocationResult.model_validate(self._request("POST", "/v1/invoke", request.model_dump(exclude_none=True)))


class AdminClient(_Transport):
    def grant(self, request: GrantRequest) -> GrantResponse:
        return GrantResponse.model_validate(self._request("POST", "/v1/grants", request.model_dump(exclude_none=True)))
    def approval_details(self, invocation_id: str) -> Any:
        return self._request("GET", "/v1/approvals/" + urllib.parse.quote(invocation_id, safe=""))
    def approve(self, invocation_id: str, decision: Literal["approve", "deny"], reason: str) -> InvocationResult:
        return InvocationResult.model_validate(self._request("POST", "/v1/approvals/" + urllib.parse.quote(invocation_id, safe=""),
                                                            {"decision": decision, "reason": reason}))
    def revoke(self, grant_id: str) -> Any:
        return self._request("POST", "/v1/revoke", {"grant_id": grant_id})
    def checkpoint(self, principal: str) -> SignedCheckpoint:
        return SignedCheckpoint.model_validate(self._request("GET", "/v1/checkpoints?" + urllib.parse.urlencode({"principal": principal})))
    def receipts(self, principal: str) -> list[Receipt]:
        return [Receipt.model_validate(r) for r in self._request("GET", "/v1/receipts?" + urllib.parse.urlencode({"principal": principal}))["receipts"]]


class AsyncAgentClient:
    def __init__(self, *args: Any, **kwargs: Any):
        self._client = AgentClient(*args, **kwargs)
    async def manifest(self) -> Manifest:
        return await asyncio.to_thread(self._client.manifest)
    async def discover_keys(self) -> list[TrustedKey]:
        return await asyncio.to_thread(self._client.discover_keys)
    async def invoke(self, request: Invocation) -> InvocationResult:
        return await asyncio.to_thread(self._client.invoke, request)


class AsyncAdminClient:
    def __init__(self, *args: Any, **kwargs: Any):
        self._client = AdminClient(*args, **kwargs)
    async def manifest(self) -> Manifest:
        return await asyncio.to_thread(self._client.manifest)
    async def discover_keys(self) -> list[TrustedKey]:
        return await asyncio.to_thread(self._client.discover_keys)
    async def grant(self, request: GrantRequest) -> GrantResponse:
        return await asyncio.to_thread(self._client.grant, request)
    async def approval_details(self, invocation_id: str) -> Any:
        return await asyncio.to_thread(self._client.approval_details, invocation_id)
    async def approve(self, invocation_id: str, decision: Literal["approve", "deny"], reason: str) -> InvocationResult:
        return await asyncio.to_thread(self._client.approve, invocation_id, decision, reason)
    async def revoke(self, grant_id: str) -> Any:
        return await asyncio.to_thread(self._client.revoke, grant_id)
    async def checkpoint(self, principal: str) -> SignedCheckpoint:
        return await asyncio.to_thread(self._client.checkpoint, principal)
    async def receipts(self, principal: str) -> list[Receipt]:
        return await asyncio.to_thread(self._client.receipts, principal)
