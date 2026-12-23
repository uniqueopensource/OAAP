# OAAP in the existing standards landscape

**Research note, 2026-12-22.** This is not a novelty opinion, a standards endorsement or a claim of compatibility. OAAP needs to make its contribution measurable rather than rename already-published concepts.

| Work | Confirmed design focus | OAAP relationship and gap to prove |
|---|---|---|
| [Governed Action Protocol (GAP), draft-shovan-gap-01](https://datatracker.ietf.org/doc/draft-shovan-gap/01/) | Individual Internet-Draft describes Declare → Grant → Invoke → Receipt, portable action evidence, signed receipts, principal-held copies/disputes, delegation and conformance. No IETF endorsement. | Substantial overlap with proposed OAAP lifecycle, receipt semantics and levels. Explicitly credit GAP. Validate wire mapping and interoperability rather than assert novelty of these four stages or receipts. |
| [Agent Audit Trail (AAT), draft-sharif-agent-audit-trail-12](https://datatracker.ietf.org/doc/draft-sharif-agent-audit-trail/12/) | Active draft evidence model: identity, authority, action, outcome and tamper-evident record chaining. | Shared audit objectives; a gateway must prove enforcement before effect and distinguish decision from outcome. Compare schemas and evaluate mapping; no automatic AAT conformance. |
| [Human Delegation Provenance (HDP), draft-helixar-hdp-agentic-delegation-02](https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/02/) | Draft provenance token captures human authorization and delegation through agent chains. | Attenuation, trusted identities and portable chain evidence overlap. Validate how a locally enforced grant could exchange evidence without broadening authority; no existing HDP interoperability claim. |
| [OAuth 2.0 DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) and [JWT best practices, RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) | Published protocols for sender-constrained access tokens and safe JWT validation. | Reuse these standards where implemented rather than invent crypto. OAAP adds local policy/approval/budget decisions and receipts; it does not replace OAuth authentication or token exchange. Local bearer example does not implement RFC 9449. |
| [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) and [SEPs](https://modelcontextprotocol.io/seps) | Tool/context interface and extensible specification process. | OAAP may mediate tool execution as a separate enforcement point. Tool availability is not permission to invoke; MCP already has authorization mechanisms, and deployments must preserve those. SEP/WG process is inspiration, not official affiliation. |
| [Agent Client Protocol (ACP)](https://agentclientprotocol.com/get-started/introduction) | Agent/editor communication interface; development includes agent discovery ecosystem. | ACP illustrates interoperability/distribution rather than authority semantics. A registry built for OAAP is separate. Acronym ACP also denotes other protocols; precise source names matter. |
| RAMP (not verified) | The exact named protocol and claimed human-oversight/hash-chain source have not been identified in primary sources. | No reliance or claimed compatibility. Add only when the precise authoritative paper/spec and license are identified and reviewed. |

## Proposed distinctive research question

Can a bounded authority gateway keep **permission, recoverable execution state and independent evidence** aligned under interruption, revocation, changed principal instructions and duplicate retries?

Design experiments using synthetic local tools and fault injection: test a crash before and after an effect, before and after receipt storage, an expired approval, revocation of an ancestor, a conflicting retry, and missing receipt suffix. Compare a straightforward pre-action authorization system against a durable action state machine with independent checkpoints and explicit UNKNOWN outcomes. Report duplicates, stale authorized actions, unrecorded/unknown effects, budget overshoot, receipt continuity and latency. Real external effects require independent reconciliation, so neither SQLite tests nor signatures alone establish exactly-once operation. Compare against the overlapping published drafts and existing durable-execution methods before any research originality or patent claim.

## Normative building blocks

- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html): canonical JSON for content digestion; local profile constrains numbers to safe integers rather than claiming every JCS case.
- [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html): JOSE cryptographic curves and signatures; pin algorithms and trust anchors.
- [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html): DPoP proof verification, sender binding and replay controls.
- [RFC 2119](https://www.rfc-editor.org/info/rfc2119/) and [RFC 8174](https://www.rfc-editor.org/info/rfc8174/): interpretation of normative requirements. An OAAP draft is separate from any published RFC.

Validate rights before reproducing other specifications, follow applicable licenses, cite the originating protocol and avoid verbatim copying. The current OAAP design remains an independent working draft.
