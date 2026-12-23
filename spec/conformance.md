# Draft conformance profiles and evidence rules

These profiles are proposed OAAP-specific targets and are not certifications. The reference implementation's tests prove only the checks exercised under their observed conditions. Even passing every in-repository test is not proof of full L3, an independently reviewed threat model, regulatory compliance, production availability, or interoperability.

## 1. Target profile definitions

| Profile | Required capabilities |
|---|---|
| L1 – bounded authority | Versioned manifest; strict request schemas; authenticated actor/principal binding; issuer/audience validation; explicit grant tool/scope/expiry constraints; deterministic deny-overrides with default deny; exact resource enforcement; grant-wide hard budget; ancestor attenuation; no action on invalid policy/state; durable idempotent invocation IDs; safe single-node gate. |
| L2 – independently verifiable evidence | L1 plus authenticated approval states and action-only binding; expiry and revocation rechecks; canonical RFC 8785 bounded-integer domain; signed decision and outcome receipts with separately hashed identifiers; pinned trust keys and algorithm, tamper rejection, per-principal ordering; principal-authorized retrieval and independent retention; verified missing-history detection against a previously held checkpoint; tested cross-language vectors. |
| L3 – operational governance | L2 plus remotely verifiable portable delegation chains and sender-bound credentials; distributed revocation propagation measured ≤5 seconds; portable actor/approver/principal separation, authenticated consent, secondary escalation and timeout automation; policy updates, data boundaries and rate controls; reliable external adapter semantics including unknown-outcome reconciliation; audit checkpoint anchoring, disputes, independent retention and tenant isolation; recovery/chaos and measured throughput under defined deployment; key lifecycle and verified supply-chain artifacts; independent security assessment, incident and backup/restore runbooks. |

A component MUST state the profile, version, exact role, transport, environment, tests, limitations and date. A local gateway running synthetic CRM can show a subset of L1 and L2 mechanics; it MUST NOT advertise full L2 unless all its requirements, including principal isolation and independent receipt copies, have implementation and evidence. L3 cannot be inferred from L1 or L2 success.

## 2. Capability-level conformance checklist

The identifiers below describe expected checks for implementations and test vectors. The executable suite in `../conformance/` and gateway test output are the sources of actual run results; the table intentionally contains no invented pass counts. **Target** means the requirement belongs to the specified reference contract; **planned** means a feature needs future implementation or evidence. The test author should update an independent report with actual pass, fail and unrun dispositions rather than changing the target to fit the result.

| ID | Target requirement | Profile | Scope |
|---|---|---|---|
| C01 | Manifest conforms to strict schema, exact capability names and scope lists. | L1 | Target |
| C02 | Valid operator-issued, unexpired token accepts only declared authorized action; reject wrong signature, issuer, audience, unexpected fields. | L1 | Target |
| C03 | Unknown tool or data scope is denied without external effects. | L1 | Target |
| C04 | Budget limit permits exact-boundary spend and rejects excess spend. | L1 | Target |
| C05 | Concurrent same-grant calls cannot jointly exceed budget. | L1 | Target |
| C06 | Child capability/scope/expiry/budget cannot widen parent; child and siblings debit ancestor. | L1 | Target |
| C07 | Duplicate action returns prior result; same key with changed arguments/tool/scope is rejected. | L1 | Target |
| C08 | Expired/revoked grant or ancestor cannot be admitted (including pending approvals). | L1 | Target |
| C09 | Held action does not execute; agent cannot masquerade as administrator or provide own approver. | L2 | Target |
| C10 | Approval applies to exactly stored action; repeated decision executes at most once, timeout denies. | L2 | Target |
| C11 | Local SQLite transaction failure never commits unreceipted CRM effect. | L2 | Target |
| C12 | Independent verifier matches Ed25519 signature, key ID and receipt ID; rejects changed data/signature/key. | L2 | Target |
| C13 | JCS safe-integer, Unicode, object-order and array-order parity across independent language implementations. | L2 | Target |
| C14 | Receipt sequence and previous ID detect gaps, reorder, insertion and wrong principal; known checkpoint detects truncation. | L2 | Target/independent checkpoint |
| C15 | Post-restart replay returns durable result; no duplicate committed local CRM effect. | L2 | Target |
| C16 | Dry run does not mutate or spend; simulated result remains distinct from effect outcome. | L2 | Target |
| C17 | Two independently authenticated organizations verify attenuating delegated chains offline. | L3 | Planned |
| C18 | DPoP proofs reject replay, wrong key, wrong target, wrong method and expired proof. | L3 | Planned |
| C19 | Distributed revocation measured within ≤5 s with held/in-flight request qualification. | L3 | Planned |
| C20 | Principal authentication prevents cross-tenant export; independent copies, withholding/dispute/acknowledgement retain audit history. | L2/L3 | Planned |
| C21 | Remote unknown outcome after crash is reconciled or held for review; never blind retry. | L3 | Planned |
| C22 | Audit backup/restore, key rotation, tamper detection and retained checkpoints verified across restart. | L3 | Planned/partial local |
| C23 | External approval escalation and timeout, notification authenticity, no self-approval verified under adversarial cases. | L3 | Planned |
| C24 | Load target of 1,000 decisions/s/node measured with seconds, concurrency, p99 latency, error rate and actual hardware declared. | L3 | Planned |
| C25 | Independent review, artifact provenance, SBOM/signature verification and vulnerability remediation records. | L3 | Planned |

## 3. Minimum public report

Include:

- Dataset/vector versions and hashes; source commit/hash; test commands, runner/toolchain and dependencies.
- Implementation, role, profile, operating system/hardware and exact environment/configuration.
- Per-test pass/fail/unrun result, expected behavior and observed evidence, including failures.
- Coverage of unsupported endpoint/crypto profiles, threat-model open items, limits, denial-of-service behavior and disaster recovery.
- A separate section for who conducted the test, whether independent, and what was not verified.

Never publish an "OAAP L3 Conformant" badge for a project that has not demonstrated the complete L3 profile above. A schema fixture marked valid is not a cryptographic vector unless its digest and signature were actually computed and verified with an independently known key.

## 4. Reproducibility criteria

Schema generation is deterministic. Run:

```sh
python schemas/build_schemas.py
python schemas/test_schemas.py
```

Install the test dependency `jsonschema` if absent. The command must resolve all local bundled references without reaching a remote schema server. The test report should distinguish schema syntax/constraint validation from runtime enforcement and cryptographic conformance. See the gateway README and conformance runner for actual executable end-to-end checks; do not infer their existence or results from this document alone.
