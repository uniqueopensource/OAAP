# OAAP 0.1.0-alpha.1 — reference preview

**Development snapshot · 22 December 2026**

The consolidated `bash ops/local_checks.sh` command exited 0 after all component, integration, HTTP and terminal checks. The full-production release gate correctly refused incomplete evidence.

## Implemented and exercised in a local synthetic environment

| Component | Verified result |
| --- | --- |
| Specification / schemas | 23 Draft 2020-12 schemas; 117 schema and negative-fixture checks; 22 actual request/response fixtures across 16 schema types; OpenAPI 3.1 (11 paths). |
| Gateway | TypeScript typecheck and 14 gateway tests, including concurrent idempotency, budget accounting through ancestors, approval expiry and revocation, transaction rollback, restart persistence, signed checkpoint and tamper detection. |
| Independent HTTP reference profile | 22 passed, 0 failed, 1 not implemented (distributed and independent receipt delivery). No formal L1/L2/L3 conformance badge. |
| TypeScript SDK | 7 tests, including strict parser, signature/action binding and checkpoint verification. |
| Python SDK | 8 tests, including sync/async transport and independent receipt verification. |
| SDK interoperability | Two distinct language implementations verified real gateway behavior using the same contract and pinned key. |
| Signed registry | 11 tests covering signature, snapshot, safe namespace and mirror behavior. No verified publisher or certification authority. |
| MCP / OpenAPI adapters | 16 Node and 10 Python tests; 1 actual gateway integration test; emitted manifest validates against its OAAP schema. |
| Terminal demo | Demonstrated HOLD → APPROVE → a distinct SUCCEEDED outcome in fictional CRM; five signed receipts verified independently. |
| Web console | HTTP/CSRF/decision flow test passed; browser visual rendering remains unverified because the environment lacks a working Chromium binary and the browser download was denied. |
| Governance / security gates | 100-feature acceptance/evidence register, 22-risk STRIDE threat model, runbooks, four release-gate mechanics/negative tests and inactive CI/release templates. |
| Runtime dependency inventory | Final gateway npm runtime audit reported no known vulnerabilities at check time; this is a dependency check, **not** a security audit. |

The local benchmark completed 60/60 synthetic reads at concurrency six and verified 120 receipts; the measured 12.74 decisions/s and 1,726ms p99 were obtained during shared testing and **do not** qualify the 1,000/s target. Two client-side process-kill rehearsals persisted HOLD across restart, then explicit synthetic recovery resulted in exactly one deletion. Neither is proof of remote-effect atomicity.

## Production is not yet approved

The 100 planned features are individually tracked in [docs/roadmap.md](docs/roadmap.md). Current local evidence register: **10 verified-local, 37 verified-local-partial, 3 implemented-unverified, 10 draft, 40 unassessed**. None are independently certified as production-ready.

Priority gates:

1. Real principal authentication, independent consent and approver identity; RFC 9449 sender binding with persistent anti-replay enforcement (the reference server rejects unsupported `cnf`).
2. Tool sandbox/least privilege, external transaction reconciliation and recovery of unknown outcomes, tested at the real protected-tool boundary. No arbitrary shell execution.
3. Distributed revocation and budgets, key rotation and independently retained principal checkpoints; measured availability and 1,000 decisions/s target on appropriate infrastructure.
4. Remaining SDKs, gRPC/CLI/framework adapters, public verified registry, accessible approval channel, deployment hardening, independent penetration test and supply-chain signatures/SBOMs.
5. Five real consenting design partners, independently reviewed conformance report, versioned schema hosting, release credentials and package-name ownership, governance process and incident response rehearsal.

This source preview and its SDK artifacts are not a production release. No live public registry instance, certified conformance mark or standards submission is included. GAP is prior art; OAAP is a working implementation profile, not a claim to have invented the underlying authorization lifecycle or to be endorsed by IETF/MCP.

See [LOCAL-START.md](LOCAL-START.md), [security/threat-model.md](security/threat-model.md), [docs/release-plan.md](docs/release-plan.md), [ops/RUNBOOKS.md](ops/RUNBOOKS.md). Run `python ops/release_gate.py` and `python -m conformance.run --level L3` to observe the intentional stop conditions. Only independently verified evidence can open the production gates.
