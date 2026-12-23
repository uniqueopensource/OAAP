# Related work and interoperability

**Research snapshot:** 22 December 2026. This is an initial review, not an exhaustive literature or patent search. Internet-Drafts can change, expire or be superseded; the cited versions are deliberate. No IETF affiliation or endorsement is implied by an individual draft hosted at IETF Datatracker.

## Where OAAP fits

OAAP is an independent reference implementation proposal for bounded tool authority and auditable effects. Existing work overlaps substantially. The appropriate research question is whether a concrete crash-safe implementation yields measurable gains under specified failures, not whether agent permissions, approval workflows or signed action receipts can be asserted as inventions.

| Approach | Verified scope / relationship | Implication for OAAP |
|---|---|---|
| [GAP draft-shovan-gap-01](https://datatracker.ietf.org/doc/draft-shovan-gap/01/) | Proposed agent tool authority and evidence lifecycle; grants, content-addressed signed receipts, oversight, receipt delivery/acknowledgement/dispute, sequence continuity and revocation. | Direct conceptual influence. Do not market the four phases or binding of authority and invocation evidence as a unique invention. No GAP wire compatibility is yet demonstrated. |
| [HDP draft-helixar-hdp-agentic-delegation-02](https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/02/) | Verifiable history of human authorization and multi-hop delegation provenance. | Potential way to express provenance across operators. Local OAAP keeps grant ancestry in trusted state; it does not provide universally portable delegation proofs. |
| [AAT draft-sharif-agent-audit-trail-12](https://datatracker.ietf.org/doc/draft-sharif-agent-audit-trail/12/) | Proposed audit record for an agent's authority and activity, integrity protection using chained digests, optional signatures and execution evidence. | Potential export target; signing, hashing and event semantics must be verified separately. |
| [Agent action receipts draft-sahu-agent-action-receipts-01](https://www.ietf.org/archive/id/draft-sahu-agent-action-receipts-01.html) | Proposed signed, chained per-action evidence. | A separate closely related proposal; cross-format proof translation requires preserving original signed bodies. |
| [MCP specifications and extensions](https://modelcontextprotocol.io/specification/) | Tool/resource interoperability and protocol authorization. | A future OAAP adapter can sit at a tool admission boundary without replacing MCP authorization or its transports. An MCP endpoint must not treat any unsigned agent identity assertion as authorization. |
| [MCP SEP index](https://modelcontextprotocol.io/seps) | Open proposal mechanism and governance artifacts. | Useful model for reviewing changes; OAAP is not part of MCP's governance. |
| [Agent Client Protocol](https://agentclientprotocol.com/get-started/introduction) | Editor/coding-agent interoperability. | A distribution and integration analogy, not an OAAP authorization service or proof that OAAP is adopted. |
| [OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749), [JWT](https://www.rfc-editor.org/rfc/rfc7519), [token exchange](https://www.rfc-editor.org/rfc/rfc8693), [DPoP](https://www.rfc-editor.org/rfc/rfc9449) | Authorization framework, signed claims vocabulary, exchange, and sender constraint. | Reuse established constructs where compatible; the local token format is a restricted JWS/JWT profile rather than a full OAuth implementation. |
| RAMP (as named in initial notes) | No authoritative protocol/version matching the cited human-oversight and hash-chain description was verified during this review. | Retain as an unverified lead. Do not assign it normative requirements, claim validation by it or cite an invented URL. |

## GAP mapping hypothesis, not conformance

The draft below proposes a starting mapping for interoperable export. It does not imply field equivalence or permit signature conversion.

| OAAP concept | GAP concept to investigate | Missing work |
|---|---|---|
| Local operator-owned capability manifest | Capability declaration | Compare capability identifier, declarer ownership and resource-schema models. |
| Grant credential + online ancestor store | Capability grant and orchestration/authority chain | Compare scope narrowing, principal identity binding, multi-hop signature and revocation-epoch semantics. |
| Invocation request | Capability invocation | Define exact canonical action binding, version negotiation and principal-scoped delivery. |
| Gate event (ALLOW/HOLD/APPROVE/DENY/EXPIRE) | GAP decision and stage transitions | Verify state-machine semantics and evidence for a held action. |
| Outcome event | Execution/result evidence | Compare pending, deferred, unknown and confirmed outcome definitions; do not invent an outcome certainty. |
| Receipt chain | Content-addressed receipts and checkpoints | Preserve original signed bytes, support independent principal retrieval and continuity checking; verify gaps and missing tails separately. |

Never rewrite a signed receipt and claim the original signature applies to the conversion. A bridge must preserve the original format, signed object, digest and signature and issue a distinct signed translation statement if appropriate. Identity/key resolution, schema/version translation, chain semantics and tests are required before asserting interoperability.

## Research hypothesis worth testing

*Under injected failure and concurrent or changed authority, a gateway which records the intent, attaches a durable idempotency/reconciliation record to an adapter, and rechecks live authority at recovery admits fewer stale side effects and performs fewer duplicate effects than a token-and-log baseline, while preserving independently verifiable evidence.*

This is a testable hypothesis, not a demonstrated novelty claim. Evaluate against equivalent settings for a static authorization-only gateway, durable execution without authority revalidation, and an appropriate existing protocol implementation where one is available. Include remote APIs with and without true idempotency, ambiguous status responses, human cancellation/revocation, credential expiry, held approval timeout, partial write, database failures, and concurrent retries. Report per-failure-class trace and outcome, the exact original intent, false allow/deny counts, duplicate-effect counts, unknown outcomes, recovery latency, performance and limitations. A downstream system that can be accessed outside the gateway remains outside its guarantee.
