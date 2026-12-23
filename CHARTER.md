# Open Agent Authority Protocol — draft charter

**Status:** working project proposal, not an IETF standard, certification scheme or foundation-sponsored project. The draft maintainer operates under UniqueOSS while a neutral stewardship model is developed. No foundation affiliation, domain ownership beyond the existing UniqueOSS site, or third-party adoption is asserted.

## Mission

Create portable, independently verifiable evidence of an agent's bounded authority to perform a tool action. Preserve the principal's ability to understand, narrow, revoke and review that authority. A gateway's authorization must be enforced at the last trusted boundary before consequential effects; an agent's self-reported intent is not authorization.

## Scope and non-goals

**In scope:** permission declarations, grants, narrowing delegation, policy evaluation, approval, operation budgets, revocation, idempotency, decision and outcome receipts, independent verification, audit continuity, safe adapters, common SDKs, interoperability and conformance evidence.

**Out of scope:** replacing OAuth or the identity provider; defining MCP or A2A transport; enforcing an agent's unmediated file/network access; general model alignment; declaring an action morally or legally correct; assuring the truth of tool results; certifying regulatory compliance; building a payment processor or handling actual credentials in examples. OAAP does not create a cryptographic proof that a side effect happened. Real connectors require operation-level reconciliation and separate validation.

## Principles

- Interoperability first: build on existing web and JOSE standards; compare with GAP and other work rather than rebrand it.
- Explicit default-deny, bounded authority, independent receipt verification, privacy minimization, and human control.
- Open, testable interfaces; implementations do not require a central paid service.
- Publish limitations, test profiles, known failures and conflicts of interest.
- Prefer a neutral, transparent model for decisions, membership and financial interests.
- No paid conformance status, exclusive infrastructure or self-issued trust marks.

## Deliverables

Draft normative specification and schemas, reference gateway, offline verifier, signed vector corpus, conformance runner, synthetic demo, registry, integration guides, threat model and release evidence. A first locally tested profile is a milestone, not general-purpose production approval.

## Stewardship

Initial ownership and licensing need maintainer confirmation. Proposed code license: Apache-2.0; proposed original specification/doc license: CC BY 4.0. Dependencies and third-party contributions retain their own notices. Any future transfer to Apache, Linux Foundation, OpenSSF or another neutral home requires eligibility review, community consensus, contributor rights review and the recipient's acceptance.
