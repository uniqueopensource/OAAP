# Threat model — OAAP 0.1 working profile

Last reviewed as a design draft. STRIDE categorization is a checklist, not a penetration-test report. Treat controls called for below as requirements to verify; source code and local component tests cannot establish that a deployment is secure. Any unsupported high-risk feature must fail closed.

## Assets and trust boundaries

1. Principal identity, grant and consent, policy and approval decisions, trusted key set.
2. Agent invocation, proof/credential, resource scope, budget and idempotency key.
3. Gateway's persistent authority state, monotonic sequence and signed receipts.
4. Connector's credentials and resulting external effects, including unknown result state.
5. Registry artifacts, release provenance, operator backups and verifier checkpoints.

```text
 principal / authorized human
   | authenticated admin/control channel (distinct from grant credentials)
   v
 [ policy + grants + approvals ] <- revocation, bounded budget
              |
 agent -> [ authenticated gateway ] -> [ allowlisted adapter ] -> synthetic tool
              |                         |
        [ receipt store ] <--- outcome or UNKNOWN
              |
  signed envelope + checkpoint -> independent verifier (pinned key)
     signed static registry / release artifacts -> trust verified separately
```

The gateway does not mediate actions an agent performs directly outside its boundary. The adapter therefore holds the tool credentials and has narrowly scoped access; do not give the agent a parallel privileged path. The local example uses synthetic CRM data; no external operation is authorized. Human approval is not an agent-supplied boolean or natural-language assertion. A local administrator bearer credential is not strong verified human identity; production requires an independent principal-bound authentication ceremony and a no-self-approval rule across delegated identities.

## Attacker model

An untrusted agent or malicious prompt can choose malformed args, call repeatedly, race approval/revocation, request a wider child grant, confuse tenant/resource IDs or attempt to spend the full budget. A malicious tool can return false results or malicious content; an attacker can steal a bearer credential, influence registry content or network responses, tamper with backups or truncate logs. A compromised administrator, signing key, policy host or tool credential is a stronger attacker: a valid signature under a compromised key no longer implies trusted policy, identity or result. Assume database and process isolation only when deployment configuration establishes them. Do not treat client metadata, content or prompts as trusted instructions.

## STRIDE risk register

S=spoofing, T=tampering, R=repudiation, I=information disclosure, D=denial of service, E=elevation. Severity is qualitative, potential impact before mitigation. The release gate requires **independent verification**, closure or explicit rejection of high-impact conditions; mitigation design alone is not closure.

| ID | Asset/boundary | STRIDE | Threat / potential impact | Required control and verification | Severity / residual risk |
|---|---|---|---|---|---|
| T01 | Identity/token | S,E | Agent claims another principal or uses admin token | Authenticate issuance separately; bind JWT issuer/audience/subject/acting agent/expiry/jti/key; strict algorithm; token type separation; tests malformed, expired and wrong-audience tokens and admin-vs-agent role | Critical if admin identity compromised |
| T02 | Token transport | S,E,I | Stolen reusable bearer token | HTTPS; short TTL, revocation; production sender-constrained token and DPoP proof per RFC 9449; reject unsupported cnf, never silently accept bearer fallback. Need cross-node replay tests | High; first local bearer profile is not a DPoP implementation |
| T03 | Delegation | T,E | Child widens scopes, budget, expiry or escapes parent revocation | Narrow child against parent; traverse and verify all ancestors on every execution; reject cycles and orphan chains; test widening and parent revocation | Critical if persisted graph is corrupted |
| T04 | Policy/data scope | T,E | Claimed scope differs from concrete tool resource; wildcards and ambiguous identifiers | Deny-by-default and deny-overrides; validate arguments and scope using adapter's trusted resource map; no wildcard escapes; per-tenant isolation tests | Critical; mapping is connector-specific |
| T05 | Budget/accounting | T,E,D | Parallel invocations bypass limits or overflow | Safe integer minor units and supported currency; reserve and debit atomically; check ancestor ceilings; fail closed on insufficiency; concurrent spend tests | High; currency conversion and distributed atomicity not proven |
| T06 | Approval | S,T,E | Agent self-approves; victim approves different args; hold replay after expiry | Independent approver auth, action digest plus grant/principal/context binding; atomic transition; re-evaluate current authority, budget/revocation; deny or expire deterministically | Critical; out-of-band human identity remains deployment requirement |
| T07 | Idempotency | T,E,R | Reused key with modified arguments or double execution after retry | Scope key to grant; bind immutable original call including tool, args and relevant context; reject conflicting retry; persist final state; simulate crash before/after local commit | High; external SDK/API may not implement idempotency |
| T08 | Connector network | E,I,D | SSRF, shell expansion, arbitrary endpoints, transfer/exfiltration | Allowlist backend operations and hosts; scoped credentials never in agent context; egress isolation; reject unknown functions and unsafe args; test local synthetic connectors only | Critical; untested adapters stay disabled |
| T09 | Receipt store | T,R | Operator changes, reorders or deletes receipts | Canonical signed body and separate content hash; per-principal sequence and previous digest; append-only authority state as access policy; offline pinned-key verifier; mutation/reorder/truncation tests | High; a hash chain alone cannot detect deletion of its final suffix |
| T10 | Checkpoint/trust | S,T,R | Gateway supplies different public key or rewrites whole chain | Deliver trust anchor out-of-band and store independently retained authenticated checkpoints; verifier checks expected key/principal/chain head; test suffix truncation against trusted head | Critical; unsigned or self-supplied checkpoint is not independent proof |
| T11 | Outcome | R,T | Signed ALLOW mistaken for action completion or successful commit | Emit signed outcome with SUCCEEDED/FAILED/UNKNOWN/SIMULATED and result digest when appropriate; preserve unknown state after uncertain remote effect; reconcile without automatic duplicate execution | High; signer is not independent evidence of tool truth |
| T12 | Receipt confidentiality | I | Digests of predictable args reveal them by guessing; chain/export contains personal data | Minimize payload and logs; omit raw arguments; consider low-entropy digest risk, pseudonymous IDs, controlled access, encryption at rest; avoid publishing actual receipt corpus | High; hash is not anonymization |
| T13 | Key lifecycle | S,T,E | Signing keys stolen, unauthorized keys retained or algo confusion | Generate protected Ed25519 keys; separate keys by usage; restrictive filesystem/HSM; pin permitted algorithms and trusted kids; rotate with old public verification archive, no accepted unknown kid | Critical; rotation/compromise handling not audited |
| T14 | Store outage | D,E | Policy/DB unavailable and gateway erroneously permits | Fail-closed readiness and transactional enforcement; kill switch at last trusted boundary; throttle; process kill/restart and corrupt-store tests; no live actions during recovery | Critical; distributed partition and ≤5s propagation unproven |
| T15 | API parsing | T,D,E | Duplicate object keys, nonfinite/unsafe numbers, oversized nested body, Unicode variants | Strict JSON decode, length/depth/type limits, safe integer constraints, reject malformed surrogates; canonicalization semantics consistent across SDKs; fuzz parser, validate exact request schema | High; duplicate-key handling needs per-parser tests |
| T16 | Registry | S,T,E | Spoofed identity, duplicate namespace, tampered registry mirror | Immutable signed manifest, exact identity match, trusted key and verified publisher enrollment; no badges without evidence; test tampered payload and rollback/freshness | High; independent identity attestation absent |
| T17 | SDK | T,E,R | False verification, algorithm downgrade, different Unicode sort/serialization | Independent verification with pinned key and strict JCS subset; compare multi-language vectors; check key identifiers/digests/sequence and expected checkpoints, reject unknown profile version | High; interoperability is bounded by test corpus |
| T18 | Audit export | I,R | Unauthorized access to other principals or redacted records lacking context | Per-principal access control beyond local admin endpoint; export access logged and minimized; secure retention and signed checkpoints; avoid broad public audit endpoints | High; admin-only demo is not per-principal multi-tenancy |
| T19 | Supply chain | T,E | Dependency compromise or altered release | Lockfile review, SBOM, provenance, signature verification with pinned identity, protected release environment; independent release reviewers; reproducible builds and vulnerability scan | Critical; no verified signed distribution yet |
| T20 | Availability | D | Resource exhaustion/rate-limit abuse, approval backlog, telemetry overload | Body/time/concurrency limits, rate limits per authenticated identity, bounded queues, circuit breaker; measure finite synthetic loads, saturation, p99 and recovery | High; load threshold is not verified |
| T21 | Backup/restore | T,R,I | WAL lost, rollback to old state causes re-execution or missing revocation | Transaction-consistent SQLite snapshot, encrypted controlled backup, retained externally trusted receipt head, key preservation and revocation reconciliation; restore in isolated environment before serving | Critical; restoration cannot rewind real external effects |
| T22 | Operator governance | S,E,R | Colluding/compromised admin approves and signs harmful action; false audit claim | Two independent approvals for sensitive policy/release; explicit human identity, key separation, incident revocation; external evidence retained by principal | Critical; cryptography alone cannot prevent willing malicious operators |

## Security decisions and privacy limits

- **Decision and outcome:** an ALLOW/APPROVE records permission, not effect. When a local effect shares the persistent SQLite transaction, the test can verify atomicity for that effect only. For remote effects the crash between execution and receipt remains possible; quarantine UNKNOWN until independently reconciled. Never claim exactly-once on a remote API lacking idempotent operation IDs and authoritative status lookup.
- **Continuity:** signatures detect unauthorized modifications when a trusted key is independently known. Sequence and predecessor validate ordering; a complete-looking prefix can be valid even after tail withholding. Only an independently retained expected head/checkpoint or reliable external delivery commitment detects such omission.
- **Redaction:** no raw credential, PII or argument in public receipt examples, traces or export. Avoid digesting small predictable secrets; the digest can be brute-forced offline. Redaction of signed fields changes the signature; retain access-controlled original, issue a new explicitly linked disclosure receipt rather than modify original. A proof-of-redaction protocol is not implemented simply by dropping fields.
- **Revocation:** reject immediately where authority is evaluated locally. Any 5-second claim across replicas requires clock synchronization, invalidation testing during partitions, explicit server-side revocation semantics and scope. Default to deny on unknown policy state.
- **Identity:** use independent trust anchor distribution. Never let a public key supplied inside the receipt self-authenticate. Receipt signer identities and operator trust model need documented verification.
- **Data retention/deletion:** design a storage retention policy per tenant, accounting for lawful preservation, immutable signed history and privacy. Deletion receipt proves tombstone/intention or execution evidence, not physical erasure of downstream copies. No legal compliance assertion.

## Key management requirements

Generate key pair using an approved Ed25519 implementation; store signing private key outside source tree in secret manager or protected filesystem. Use distinct signing keys for grant credentials, decision receipts and registry entries; separate release signer identity. Establish cryptographic algorithm and key ID policy, maximum credential age and secure time. Do not derive production keys from demo fixtures. Distribute trusted receipt public keys through a separate authenticated channel. Rotation (proposed max 90 days) introduces new kid, transitions issuance, preserves historic public keys and verifier trust decisions; old compromised keys must be marked untrusted with an applicable compromise window. Revoke grants and terminate sessions when control credentials are compromised; rotation alone does not revoke signed credentials. 90-day rotation and HSM integration require explicit engineering tests.

## Independent verification gate

Before production deployment: security review by independent reviewers; inspect auth and state transitions, negative/fuzz/Unicode/replay/race tests, key rotation and revocation drills, local and remote failure-mode checks, multi-tenant isolation, load/DoS tests, dependency scan, recovery evidence, responsible disclosure contact, annual external penetration test plan and actual report for production claims. Document severity and owners; no unresolved high/critical findings without explicit no-release decision. A threat model alone is not clearance.

Primary references: [RFC 8785](https://www.rfc-editor.org/info/rfc8785/), [RFC 8725](https://www.rfc-editor.org/info/rfc8725/), [RFC 8037](https://www.rfc-editor.org/info/rfc8037/), [RFC 9449](https://www.rfc-editor.org/info/rfc9449/), [Sigstore security model](https://docs.sigstore.dev/about/security/), [CycloneDX overview](https://cyclonedx.org/specification/overview/).
