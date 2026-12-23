# Open Agent Authority Protocol (OAAP) 0.1

**Status:** editor's working draft and reference implementation contract  
**Version identifier:** `oaap/0.1`  
**Wire profile:** `oaap/0.1-local-http`  
**Maintainer:** UniqueOSS  
**Last revised:** 22 December 2026

> This is an experimental, independent implementation proposal, not an IETF standard, an endorsed protocol, a security certification, or an assertion of novelty. Several existing proposals already address delegated agent authority, receipts, and oversight. See [Related work and interoperability](related-work.md). The first profile governs a synthetic CRM in a local database; it MUST NOT be mistaken for a production guard for arbitrary third-party tools.

## 1. Purpose

OAAP describes how to make a tool invocation conditional on an explicit, bounded delegation, a deterministic policy decision, and evidence that a principal can verify after the fact. It supplements, rather than replaces, tool interoperability protocols, application authorization, organizational identity systems, and transactional resource managers.

Four logical phases are used: **Declare → Grant → Invoke → Receipt**. This organization and the core portable decision-receipt approach are directly influenced by GAP [GAP]. They are not claimed as new. A reference engineering focus is preserving and reconciling authority across failures, particularly the distinction between an authorized intent, an attempted side effect, and a confirmed or indeterminate result.

Requirements denoted **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are interpreted as in RFC 2119 and RFC 8174 when capitalized. Requirements explicitly marked **future** are outside the implemented local profile. Passing a test is evidence for that test only. See [conformance profiles](conformance.md).

## 2. Roles and trust boundaries

| Actor | Role | Trust boundary |
|---|---|---|
| Principal | Accountable person or organization on whose behalf the action occurs | Identity is confirmed out of band, not accepted from invocation arguments. |
| Agent | A process holding restricted authority | Is untrusted for policy, risk labels, costs, approvals, identity, and claimed outcomes. |
| Operator | Creates grants, configures policy, revokes authority and manages keys | The initial profile has one separate, secret administrator credential; this is not enterprise identity federation. |
| Approver | Authorized human decision-maker | Initial profile uses operator authentication and fixed approver identifier; agents MUST NOT obtain this credential. |
| Gateway | Policy enforcement point and evidence issuer | Authenticates, validates, checks current authority, reserves/debits budget and records decisions. |
| Tool adapter | Implements the only path to the authorized effect | MUST enforce the manifest's resource boundary and report actual outcome; the local CRM shares the gateway's transaction. |
| Verifier | Principal or auditor independently checking receipts | Receives verification keys through a trusted channel independent of receipt retrieval. |

A grant is not a credential for the underlying tool; the gateway MUST NOT return downstream credentials to the agent. The reference profile stores configuration, grants, invocation state, effect records and audit evidence locally. It is a single-node trust boundary. A malicious gateway can sign false statements or suppress a suffix; signature validity is not proof that a real-world effect occurred or that no other action happened.

## 3. Data model and encoding

All protocol request and response objects SHALL use UTF-8 JSON. A message MUST conform to its associated Draft 2020-12 schema in `../schemas/`. Unknown object properties are rejected for strict request and signed objects to prevent ambiguous interpretation. Do not fetch schemas automatically across the network: bundle a versioned set and resolve its `$ref` values locally.

The schema identifiers under `https://uniqueoss.com/oaap/schemas/` identify a **development namespace**. They are not assertions that hosted schema endpoints or `oaap.dev` are available, reserved, or owned. Once schemas are published, keep stable IDs immutable; version new incompatible definitions rather than silently changing old IDs. Publishing a migration map and confirming control of the final namespace precede public distribution.

### 3.1 Limits

- Identifiers are case-sensitive, 1–128 ASCII characters, matching `^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$`; they are opaque rather than filesystem paths or URLs.
- Grant tool/scope arrays contain 1–32 distinct identifiers. Empty arrays grant no meaningful capability and are rejected in this profile. No wildcard is inferred; names match exactly.
- Monetary limits and costs are nonnegative safe integers (0 through 2^53−1), in USD minor units. Do not use floating-point money. Check arithmetic before adding and reject overflow.
- Timestamps are UTC ISO-8601 strings with seconds and optional exactly three-digit millisecond fraction, ending in `Z`; JWT expiry uses positive integer epoch seconds.
- JSON numeric values inside the local profile are restricted to safe integers, not NaN, infinity, decimal values, or arbitrary-precision numbers. Negative integers are valid only where a tool's argument schema explicitly permits them.
- Implementations SHOULD bound request body, nesting, strings, total grants, receipt export size, per-principal activity, and approval duration. The deployment's actual bounds must be measured and reported; limits in the development schema alone cannot establish runtime enforcement. Human approval reasons are trimmed and limited to 500 nonblank characters; future display/description strings have a schema bound of 1024 characters. The local HTTP process bounds JSON request bodies to 16 KiB, request/connection timeout to 15 s, and uses a process-wide fixed-window rate limit configurable at startup (default 10,000 requests/minute). This is not distributed, per-tool, or per-principal enforcement. Raw arguments and private identifiers can be sensitive.
- Reject malformed Unicode, lone UTF-16 surrogates, duplicate object member names and ambiguous encodings before signing or verifying. This is a required hardening target: a JSON parser that silently accepts duplicate keys is not a conformant production parser. JSON Schema runs on parsed objects and cannot enforce raw-wire uniqueness, Unicode scalar validity, crypto semantics, or stateful invariants.
- Reject unknown protocol versions before interpreting their semantics. Negotiate version outside the signed object instead of rewriting evidence.

### 3.2 Canonicalization and digests

Canonical JSON is the byte sequence defined by RFC 8785 (JCS), constrained to the above safe-integer domain. In particular, sort object keys by UTF-16 code units, preserve array order and Unicode content, use standardized escaping and UTF-8 output, and emit no insignificant whitespace. Do not sort arrays, normalize text, use language-dependent locale collation, or hash a reserialized object with different escaping. Negative zero is serialized as zero under JCS; applications MUST NOT distinguish them when calculating digests.

```text
argument_digest = lowercase_hex(SHA-256(JCS(arguments)))
action_digest   = lowercase_hex(SHA-256(JCS(normalized_invocation)))
receipt_id      = lowercase_hex(SHA-256(JCS(receipt.body)))
signature       = base64url(Ed25519.sign(receipt_signing_key, JCS(receipt.body)))
```

The normalized invocation is the full validated invocation object (tool, data_scope, arguments, idempotency_key, correlation_id) with `dry_run` explicitly set to false when omitted. Approver reason evidence, if present, is SHA-256 of the canonical JSON reason string; it is not an HMAC and cannot protect easily guessed reason text.

These are separate checks: a valid signature with a mismatched receipt ID is rejected. `kid` is lowercase SHA-256 hex of the public key's DER SubjectPublicKeyInfo. Base64url uses no padding. The local profile uses Ed25519 for signatures. ES256, HSM/KMS integration, multi-key rotation and transparency logs are future profiles, not interchangeable algorithms in this version.

## 4. Declare

`GET /v1/manifest` returns the gateway's operator-defined `authority-manifest.schema.json` object. Every capability has an exact tool name, short human-readable description, nonempty data-scope list, risk classification, call cost, currency and approval flag.

Example:

```json
{
  "version": "oaap/0.1",
  "capabilities": [
    {
      "tool": "crm.read", "description": "Read a synthetic CRM record",
      "data_scopes": ["demo"], "risk": "low",
      "cost_minor": 1, "currency": "USD", "approval_required": false
    },
    {
      "tool": "crm.delete", "description": "Delete a synthetic CRM record",
      "data_scopes": ["demo"], "risk": "high",
      "cost_minor": 5, "currency": "USD", "approval_required": true
    }
  ]
}
```

Tools and resource scopes MUST be explicitly declared and allowlisted. Each tool MUST validate its argument schema before constructing a downstream request. A name matching policy without an adapter enforcing the corresponding scope confers no safety. The invocation envelope accepts an object of safe JSON arguments for attributable gate evaluation. Local tools accept exactly `{"record_id":"record-1"}` with a valid opaque identifier according to `crm-arguments.schema.json`; other shapes receive a signed INVALID_ARGUMENTS denial after authenticated admission; no raw SQL, shell, remote URL or arbitrary MCP request is accepted.

The local manifest describes a demonstration, not a certificate. Dynamic signed third-party tool manifests, verified publishers, external risk attestations and namespaces are future extensions. Never derive actual risk from the agent's own request.

## 5. Grant

### 5.1 Issuing authority

`POST /v1/grants` requires the separate operator credential in `Authorization: Bearer <admin>`. An agent token MUST NOT issue grants or approve an action. The request shape is [grant-request.schema.json](../schemas/grant-request.schema.json):

```json
{
  "principal": "human-1",
  "agent": "agent-1",
  "tools": ["crm.read", "crm.delete"],
  "data_scopes": ["demo"],
  "expires_at": "2027-01-01T12:00:00Z",
  "budget_minor": 20,
  "currency": "USD"
}
```

The implementation creates an unpredictable grant identifier and a short-lived delegation credential. The returned `grant_id` is stable for management; the token is sensitive and MUST NOT enter logs or receipts. An expiry in the past is rejected; expiry is converted to integer seconds by truncation. Issuance is not an invocation gate and the current profile returns the new credential and grant fields rather than a separate issuance receipt. The operator is responsible for matching the chosen principal and agent to identities established through a trusted system. The initial profile has no identity registration, third-party issuer trust, or user login flow.

A scope declaration is necessary but not sufficient to authorize a call. The gateway MUST re-check authoritative stored state and policy at every execution boundary. If that state is inaccessible or inconsistent, execution MUST fail closed.

### 5.2 Credential format

Use compact JWS [RFC7515] with JWT claims [RFC7519], EdDSA with Ed25519 [RFC8037], fixed issuer `oaap-gateway`, audience `oaap/v1`, principal `sub`, actor `act.sub` (adopting actor claim vocabulary from RFC 8693), unique `jti` equal to stored grant ID, `grant_id`, integer `exp`, and `scope` as an array of tool strings as defined in the local profile. `scope` is deliberately not the OAuth scope string format; this is not an OAuth authorization server, token endpoint, or token-exchange implementation.

For every request, verify the signature using an independently configured token key and pinned algorithm, reject a wrong `kid`, issuer or audience, and compare claims with the persisted grant. Do not use unsigned tokens, algorithm selection from an untrusted header, embedded untrusted keys, or unvalidated expiry. The receipt and credential signing keys are distinct. An assertion by the agent naming a principal is not authority.

Decoded claims example (not an actual token):

```json
{
  "iss":"oaap-gateway",
  "aud":"oaap/v1",
  "sub":"human-1",
  "act":{"sub":"agent-1"},
  "jti":"grant-1",
  "exp":1798804800,
  "grant_id":"grant-1",
  "scope":["crm.read","crm.delete"]
}
```

The local implementation is a **bearer-token** profile. Proof-of-possession, or DPoP [RFC9449], is not implemented; reject a `cnf` claim or grant confirmation request rather than pretending to enforce sender binding; the latter returns HTTP 400 `UNSUPPORTED_CONFIRMATION`. A future DPoP profile MUST implement public JWK proof validation, key thumbprint binding (`cnf.jkt`), signed method/target URI, proof freshness, replay detection by `jti`, access-token hash when required, and server nonce policy, following RFC 9449. Merely adding a thumbprint property to JSON does not provide possession binding. HTTPS is mandatory outside loopback.

### 5.3 Consent object (future portable form)

The `consent-object.schema.json` describes a proposed human-displayable record alongside exact machine-readable grant constraints, a revocation flag and capabilities that will require additional approval. This is a schema and review aid, not a credential, signed human consent event, or deployed HTTP endpoint. The local operator endpoint issues grants without a separate consent UI. Production implementations MUST preserve what authority was presented and what identity authorized it, including scope, duration and limits, independently of later agent assertions.

### 5.4 Delegation and attenuation

A grant request MAY contain `parent_grant_id`. The reference rejects an agent ID equal to the principal or configured approver, rejects repeated agent identity in the ancestor chain, and limits chain depth to 32 grants. A gateway-managed delegation is allowed only under the same principal and currency where each child resource and capability is a subset of its parent's set, expiry is no later, and budget is no greater. Store the parent relationship and its exact constraints, detect cycles and excessive chain depth, and check all ancestors at use time. A parent revocation or exhaustion blocks descendants. No untrusted client-provided chain is sufficient proof.

Budget use by a descendant MUST consume applicable budget in its ancestors; otherwise siblings could jointly exceed parental authority. A child cannot broaden policy or remove an approval. The local operator mediates issuance: arbitrary actor-signed delegation and cross-organization offline root verification are not supported. A future portable chain profile would need each independently verifiable signed hop, complete ancestor constraints, issuer/key agreement, revocation freshness semantics and a current trust anchor.

## 6. Invoke

`POST /v1/invoke` requires the delegation token. The caller supplies only tool, scope, arguments, idempotency key and correlation ID; `dry_run` MAY be true. Principal and acting agent are derived from the authenticated grant, never from body data.

```json
{
  "tool": "crm.delete",
  "data_scope": "demo",
  "arguments": {"record_id": "record-1"},
  "idempotency_key": "operation-1",
  "correlation_id": "workflow-1"
}
```

### 6.1 Deterministic gate

For the local profile, authenticate the request; validate the argument shape; resolve the operator-controlled capability, its resource scope and price; examine grant and ancestor state (expiry, revocation, capability and scope, remaining budget); apply the deny-overrides policy; require human oversight where the capability requires it; then issue a decision. An unknown tool/scope is not an implicit allow. A held action does not perform any effect.

The local profile enforces the grant-wide budget and the declared price of each call. Full rule language, multiple currency units, time windows, per-call/per-session/per-day limits and external risk hooks appear in proposed `policy-rule.schema.json` and `budget.schema.json`, not unverified runtime interfaces. Future production policy precedence is explicit deny > mandatory approval > allow. Multiple rules must never widen the intersection of grant, tool and operator limits. Select matching exact tool/scope, applicable risk and time window; reject missing or malformed policy facts. Do not spend a budget until executing or authorizing an adapter reservation; a hard budget limit must never be bypassed when approving or replaying.

The local gateway's fixed CRM policies demonstrate a high-risk capability that cannot bypass operator oversight. The input action's risk and cost are not supplied by the agent. Dry-run decisions MUST NOT change CRM or consume budget and must produce distinguishable `SIMULATED` evidence if execution is simulated. A high-risk dry run may still require approval. Dry run cannot elevate future authority.

### 6.2 Hold and approval

A high-risk call receives a `HOLD` receipt and a new `invocation_id`; the complete pending action is durably bound to its request digest, original grant and identity, price and expiry. The agent cannot add its own approval flag.

An authorized operator may issue `POST /v1/approvals/{invocation_id}` with exact decision `approve` or `deny` and a reason. Authentication is separate from agent authorization; approval accepts no replacement arguments or destination. The gateway MUST revalidate pending action, current grant and ancestors, revocation, policy, scope, validity, and aggregate remaining budget immediately before allowing the action. Expired, revoked, conflicting, or no-longer-affordable actions are not executed. A deny is final for this action. A grant expiry is `DENY/EXPIRED`; held approval timeout is `EXPIRE/APPROVAL_TIMEOUT`; no timeout can become an allow.

`APPROVE` is a gate decision, not execution evidence; successful execution produces a separate `OUTCOME` receipt. Repeated approval or duplicate invocation MUST NOT execute again. Approval reason can be sensitive; the receipt uses stable machine reason codes and an operator's fixed approver identifier instead of arbitrary human free text. The demo shows an authenticated operator action, not independent, trustworthy verification that a natural person was behind it. Separate approver identity, multi-party approval, secondary escalation, signed notification delivery, cryptographic human consent and cross-node timeout scheduling are future hardening gates. The local implementation includes an in-process expiry sweep, and request-time rechecks enforce expiration even if the sweep has not yet run.

### 6.3 Idempotency and concurrency

Key invocations by the authenticated grant ID and `idempotency_key`. Bind the key to the entire relevant original invocation (tool, scope, canonical arguments digest, correlation and dry-run mode). Repeating the same action returns its stored decision/result evidence while authority remains valid and policy still permits the read-back. A revoked or expired grant MUST NOT retrieve a previously returned result; report a new denial instead. Expired holds resolve to timeout evidence. Reusing the key with changed parameters yields `IDEMPOTENCY_CONFLICT` and does not execute. Persist keys across process restarts. Do not treat a correlation ID as an authorization credential or a global idempotency key.

All state transitions, budget checks and updates, receipt sequencing, and local tool effects MUST use a single serializable transaction or equivalent concurrency control. Otherwise multiple simultaneous calls could overspend or execute twice. A committed read consumes its declared cost; denials, holds, and simulations do not debit budget. If recording mandatory authority evidence fails, effect execution MUST NOT proceed.

### 6.4 Revocation

`POST /v1/revoke` requires the operator credential and `{"grant_id":"grant-1"}`. The gateway durably marks that grant revoked. Every subsequent admission, including an approval of a held action and a descendant grant, checks current state. Revocation does not undo already committed effects or prove that calls already in flight at another system were stopped. Distributed propagation ≤5 seconds is a future test criterion, not established by the local single-node database. Organization-wide kill-switch, revocation caches, push invalidation and distributed consistency require separate design and tests.

## 7. Receipt

Decision receipts bind the authenticated principal, acting agent, grant, invocation, idempotency key, tool, data scope, canonical argument digest, normalized action digest, dry-run flag, correlation, reason, time and sequence. For this version, the signed body and envelope fields are defined exactly by `receipt-body.schema.json` and `receipt.schema.json`. The full request is not embedded. The operator must keep associated request/grant state under appropriate access controls if later reviewers need to reconstruct scope or policy details. The hash alone cannot reveal the underlying data or prove resource-scope compliance. A low-entropy record ID can be guessed from hashes, so do not treat a digest as anonymization.

| Field | Semantics |
|---|---|
| version | Fixed `oaap/0.1`. |
| principal, agent, grant_id | Authenticated identity and persisted grant reference. |
| invocation_id, idempotency_key | Stable operation identity and retry binding. |
| tool, data_scope, argument_digest, correlation_id | Declared capability, authorized resource scope, request arguments hash and workflow association. |
| action_digest, dry_run | Digest of the full normalized action and explicit simulation flag. |
| decision, reason | Stable lifecycle event and machine-readable rationale. |
| sequence, previous_receipt_id | Positive per-principal order and preceding receipt hash, null only on first receipt. |
| created_at | UTC timestamp; ordering is primarily by sequence, not wall-clock timestamp. |
| outcome, result_digest | Outcome event only: state and optional canonical result digest. |
| approver, approval_reason_digest | Optional fixed authenticated human/administrator reference and hash of canonical approval reason string; not the agent's own assertion. |
| receipt_id, signature, kid | Envelope identifier, Ed25519 signature, external key identifier. |

Every authenticated, well-formed gate decision gets a signed immutable receipt; invalid syntax or unauthenticated traffic without a verified principal can be rejected before the gate and is not falsely attributed to a victim. The term immutable here means modifications invalidate the signature/ID, not that administrators are physically incapable of deleting database rows.

### 7.1 Decisions and transitions

| Event | Meaning | May cause CRM effect? |
|---|---|---|
| ALLOW | Policy admits a precisely scoped action. | Yes, with budget/effect/receipt transaction or safe adapter workflow. |
| HOLD | Action remains pending. | No. |
| APPROVE | Authenticated operator authorizes the previously held action, after revalidation. | Yes, if authority remains valid, with outcome evidence. |
| DENY | Gate refuses the action. | No. |
| EXPIRE | Approval deadline expired or action no longer viable due to timeout. | No. |
| OUTCOME | Reports tool execution result; distinct from the decision. | Records, does not authorize. |

Outcome states: `SUCCEEDED`, `FAILED`, `UNKNOWN`, `SIMULATED`. A successful tool result SHOULD include `result_digest`; this version permits that field only for `OUTCOME/SUCCEEDED`. An unknown outcome must not be collapsed into failure or success; never rerun a non-idempotent remote tool simply because its response was absent. `SIMULATED` identifies a dry run, not a committed tool action.

### 7.2 Error taxonomy

| Code | Meaning |
|---|---|
| OK | Admission/processing satisfied the applicable condition. |
| DENIED_SCOPE | Tool or data scope not authorized. |
| DENIED_BUDGET | Remaining grant or ancestor budget insufficient. |
| EXPIRED | Authority has expired. |
| REVOKED | Grant or ancestor revoked. |
| APPROVAL_TIMEOUT | Pending approval deadline expired. |
| ATTENUATION_VIOLATION | Child authority is not narrowed or chain invalid. |
| TOOL_NOT_FOUND | Tool unavailable or undeclared. |
| INVALID_ARGUMENTS | Adapter arguments do not satisfy its schema. |
| IDEMPOTENCY_CONFLICT | Same durable key used for a different action. |
| APPROVAL_REJECTED | Operator refused held action. |
| APPROVAL_REQUIRED | Action held pending approval. |
| DRY_RUN | No physical side effect was attempted. |
| POLICY_DENIED | Explicit operator policy disallows action. |
| POLICY_UNAVAILABLE | No safe, authoritative policy decision possible. |

Do not expose secrets, raw arguments, implementation exception text, or arbitrary human reason strings in receipts. Malformed requests may use an HTTP error code before any attributable gate decision. A production protocol binding must standardize structured HTTP error bodies and distinguish retryable transport failures from terminal policy results.

### 7.3 Verification procedure

Given a receipt, independently trusted Ed25519 public JWK and optional expected prior receipt/checkpoint:

1. Validate the envelope and body schemas, strict encoding, required fields and supported version.
2. Match `kid` to the trusted key; reject mismatches. Key discovery at `GET /v1/keys` is convenient, not trust establishment by itself.
3. Serialize the body exactly as JCS.
4. Recompute SHA-256 receipt ID and verify the Ed25519 signature over those bytes.
5. If invocation arguments are available, canonicalize and recompute their digest; if the full request is available, normalize dry_run and recompute action_digest. Compare both to the signed values and check explicit tool/scope/correlation/idempotency/dry_run fields. A verifier unable to access arguments can verify receipt integrity, not the full request.
6. Verify sequence continuity, principal equality and predecessor ID against prior **verified** receipt. A discrepancy means history is incomplete or inconsistent; do not silently treat the chain as intact.
7. Match independently retained checkpoints. Without a previously retained head/sequence or external anchor, a missing suffix is indistinguishable from a shorter honest log. Checkpoint absence is not a cryptographic proof of completeness.

A receipt establishes that the signing key recorded a particular decision or outcome. It does not independently establish that the acting process was not compromised, the original human approval was informed, a downstream service actually performed the side effect, or that the gateway did not act outside the recorded flow.

### 7.4 Principal copies, checkpoints, acknowledgements and disputes

`GET /v1/receipts?principal=human-1` is administrator-authenticated in the local profile. Exported records can be held offline. A principal-authenticated endpoint with tenant separation, individual key material, retention guarantees, notification delivery, authenticated acknowledgements and dispute records is future work. Acknowledgement is not approval, and receipt dispute does not roll back an effect.

An independently held receipt ID and sequence can act as a simple checkpoint: on retrieval verify the later chain reaches that recorded prefix. An administrator can also obtain a signed snapshot from `GET /v1/checkpoints?principal={id}`, with body fields version, principal, sequence, head_receipt_id and issued_at. For an empty chain sequence is zero, head is null; for a nonempty chain head is its latest receipt ID. The envelope contains body, checkpoint_id, signature and kid. Distinguish checkpoint and receipt signatures with a domain separator:

```text
checkpoint_bytes = UTF8("OAAP-CHECKPOINT-V1" followed by NUL byte) || JCS(body)
checkpoint_id = lowercase_hex(SHA-256(checkpoint_bytes))
signature = base64url(Ed25519.sign(receipt_signing_key, checkpoint_bytes))
```

A verifier checks the expected principal and signature/key ID, reconstructs checkpoint_bytes, verifies checkpoint_id, and rejects a chain shorter than the checkpoint's sequence or with a different receipt at that sequence. Independently retain the checkpoint, since deleting both database and checkpoint is not detectable without an outside copy. Merkle tree inclusion/consistency proofs, external anchoring and withheld-receipt alarms across organizations are production-level extensions.

## 8. HTTP binding

Default service address is loopback. In non-demo use terminate authenticated HTTPS, configure an exact host and trusted proxy boundary, set explicit TLS/certificate validation, request limits and denial-of-service controls, and isolate administrator access from the agent-facing interface. Handle response codes instead of blindly retrying every non-2xx.

| Method | Path | Auth | Input or response |
|---|---|---|---|
| GET | /v1/manifest | Public | authority manifest |
| GET | /v1/keys | Public | public JWK set (never private material) |
| POST | /v1/grants | Administrator bearer | grant request, returns grant ID and token |
| POST | /v1/invoke | Grant bearer | invoke request, returns invocation ID, decision, receipt and optional result/outcome receipt |
| GET | /v1/approvals/{invocation_id} | Administrator bearer | invocation, original request, stored response and timeout |
| POST | /v1/approvals/{invocation_id} | Administrator bearer | approval request, returns updated invocation decision |
| POST | /v1/revoke | Administrator bearer | revocation request |
| GET | /v1/receipts?principal={id} | Administrator bearer | list of receipts for requested principal |
| GET | /v1/checkpoints?principal={id} | Administrator bearer | signed current chain-head assertion |
| GET | /healthz | Probe | liveness |
| GET | /readyz | Probe | readiness |
| GET | /metrics | Operational probe | metrics (deployment MUST protect if exposing outside loopback) |

Each request uses `Content-Type: application/json` when carrying JSON. Authenticated gate results contain `{invocation_id, decision, receipt, result?, outcome_receipt?}`. Responses MUST NOT contain access tokens other than successful grant issuance. Never include private key material in key responses or telemetry. Reference HTTP statuses: successful grant creation is 201; attributable gate decisions and approval resolutions are 200 even when denied or held; revocation is 200. Malformed body is 400 `INVALID_REQUEST`, malformed credential 401 `INVALID_TOKEN`, administrator authentication failure 401 `UNAUTHORIZED`, absent resource 404, and authoritative server-state failure 503 `POLICY_UNAVAILABLE`. The local process returns 429 `RATE_LIMITED` with Retry-After when its request limiter is reached. The generic error shape is `{"error":"CODE"}`. Reject unsupported confirmation (DPoP) requests with 400 `UNSUPPORTED_CONFIRMATION`. Production error responses SHOULD be structured with stable machine code and correlation identifier, and must not reveal private data/stack traces.

WebSocket and gRPC are proposed transport bindings, not runtime claims. MCP is a tool-call protocol, not OAAP's authorization store. A future MCP adapter would validate the complete `tools/call` parameters against the declared capability, map identity via a trusted credential, inject downstream credentials at the tool boundary and preserve request/receipt linkage. A local proxy alone cannot stop an agent from using another direct network or filesystem path; enforce those boundaries at the tool/platform layer. OpenAPI generator/REST proxy, gRPC streams, CLI wrapper, webhooks, email and rich approval UI are separate adapters requiring threat models and integration tests.

## 9. Crash/outcome reconciliation

The narrow initial implementation's SQLite CRM and audit writes share one transaction. This permits atomic local budget, invocation state, receipt sequencing and database effect **within that database**. Test both failure before commit and restart with successful commit. An external API and this store cannot be made atomic by a local transaction.

For remote operations (future adapter profile), define a durable state machine:

```text
PENDING_AUTHORITY -> HELD or DENIED or AUTHORIZED
AUTHORIZED -> DISPATCH_INTENT_DURABLE -> DISPATCHED -> OUTCOME_CONFIRMED
                                              \-> OUTCOME_UNKNOWN
OUTCOME_UNKNOWN -> RECONCILING -> OUTCOME_CONFIRMED / MANUAL_RESOLUTION
```

Persist a pre-effect intent, a stable idempotency key and expected resource fingerprint before external dispatch. An authenticated tool adapter declares whether it genuinely supports idempotency or status/read-after-write reconciliation. On reconnect/restart, recheck authority before initiating new effects, but do not mislabel a possibly completed effect as unexecuted. Query the adapter's idempotency/status log or compare durable resource state. If unavailable or ambiguous, retain `UNKNOWN` and escalate to an authorized human; do not retry by default. Record follow-up reconciliation evidence linked to the original invocation without deleting its historical decision. Compensation is a distinct, newly authorized action and cannot "unsend" an already delivered message.

This crash-safe handoff/reconciliation profile is proposed research, informed by the prior Agent Recovery Lab experiments. It is not a claim that OAAP invented workflow recovery, idempotence or terminal effects. Measure duplicate side effects and stale-authority admissions under kill points, request loss, split brain, policy change and delayed response, using reproducible synthetic workloads and clearly described baselines.

## 10. Conformance and release policy

See [conformance.md](conformance.md). L1/L2/L3 are draft target profiles. No badge, production claim, certified third party, IETF submission, guaranteed compliance, or publicly hosted release is conferred by this repository. A reference suite may report the exact individual checks run. It cannot certify security, interoperability, SOC 2, GDPR compliance, or an independent penetration test.

The 100-feature roadmap also requires real publisher/adopter verification, release signatures and SBOMs, dependency and key lifecycle review, independently reviewed threat model, measured load/reliability targets, conformance fixtures verified by more than one implementation, and permissioned distribution accounts. Document failing and unrun gates rather than marking them passed.

## 11. References

- [GAP] Joshua Shovan, *Governed Action Protocol*, individual Internet-Draft `draft-shovan-gap-01`, 7 December 2026. https://datatracker.ietf.org/doc/draft-shovan-gap/01/
- [HDP] *Human Delegation Provenance Protocol*, individual Internet-Draft `draft-helixar-hdp-agentic-delegation-02`. https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/02/
- [AAT] *Agent Audit Trail*, Internet-Draft `draft-sharif-agent-audit-trail-12`. https://datatracker.ietf.org/doc/draft-sharif-agent-audit-trail/12/
- [RFC2119] Requirement keywords, https://www.rfc-editor.org/rfc/rfc2119
- [RFC8174] Requirement keywords clarification, https://www.rfc-editor.org/rfc/rfc8174
- [RFC8785] JSON Canonicalization Scheme, https://www.rfc-editor.org/rfc/rfc8785
- [RFC7515] JSON Web Signature, https://www.rfc-editor.org/rfc/rfc7515
- [RFC7519] JSON Web Token, https://www.rfc-editor.org/rfc/rfc7519
- [RFC8037] CFRG elliptic curves for JOSE, https://www.rfc-editor.org/rfc/rfc8037
- [RFC8693] OAuth 2.0 Token Exchange, https://www.rfc-editor.org/rfc/rfc8693
- [RFC9449] OAuth 2.0 Demonstrating Proof of Possession (DPoP), https://www.rfc-editor.org/rfc/rfc9449
- [JSON Schema] Draft 2020-12, https://json-schema.org/draft/2020-12
