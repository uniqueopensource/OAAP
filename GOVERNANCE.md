# OAAP governance — initial process proposal

This is a proposed process for the working draft. Roles are not fictitious appointments, meetings are not claimed to have occurred, and no foundation oversight is implied.

## Participation and roles

Anyone may file a well-scoped issue, propose a Specification Enhancement Proposal (SEP), submit tests, or comment. A contributor can become a component owner after a sustained record of constructive reviewed work. Maintainers review issues, changes and releases for their component; core maintainers settle cross-component decisions and steward the specification; lead maintainers coordinate release and process, without overriding safety review. Publish names, jurisdiction-independent affiliation disclosures, election/rotation criteria, contact routes and recusal records once populated.

Require two independent approvals for changes to authorization, cryptographic formats, release credentials or security gates. In a solo-maintainer project the independent review gate remains unmet; do not mark it complete or create artificial approvers. Revoke access when maintainers depart. Require strong MFA and least privilege; no shared publishing credentials.

## Proposal lifecycle (SEP)

1. Open a proposal issue describing a problem, alternatives, prior art, compatibility, privacy/security and test strategy.
2. Assign an identifier (e.g. SEP-0001) and status Draft. Create a text proposal with normative behavior, affected schemas, sample vectors and rollout/rollback.
3. Affected component owners review. High-risk proposals also need explicit independent security review and an implementation-independent interoperability check.
4. Publish a decision and reason with reviewer identities and disclosed conflicts; allow dissent and appeals.
5. Merge as Accepted (not necessarily shipped). Ship only when tests and release gates are met. Mark Experimental → Beta → Stable based on stated compatibility and adoption evidence. Withdrawn, Rejected and Superseded remain public with links.
6. Stable protocol changes require new versioned semantics and deprecation/sunset dates; never silently change historic signed bytes.

Core decisions use rough consensus. If consensus cannot be reached, defer compatibility-breaking work, publish dissent, and schedule re-review. Maintainers recuse from decisions concerning their own commercial interest. Emergency security decisions may be private temporarily and must be recorded after disclosure constraints permit.

## Working groups (planned, not staffed)

Policy & Authority; SDK & Interoperability; Registry & Trust; Security & Privacy; Adoption & Documentation. A group requires a charter with scope/non-goals, named consenting leads, public tracking and conflict process before becoming active. Each group publishes proposal status rather than treating internal conversations as decisions.

## Meeting and community records

The proposed cadence is a bi-weekly core review, public agenda and notes (except personal details and embargoed vulnerabilities). Use docs/templates/meeting-notes.md. Publish Code of Conduct, contact routes and enforcement/appeal procedure before opening forums; use Contributor Covenant 2.1 only with its proper attribution and adopted enforcement body. No moderation or Discord community is claimed active.

## Conformance and trademarks

A report identifies version, profile, implementation digest, test/vector digests, environment, time, test commands, results and evidence owner. It is not a certification. Conformance badge artwork, trademark terms, verifier review and revocation/appeal processes require a community policy and independent verification before use. Do not issue a badge based on a successful own test run.

## Licensing and stewardship

See CHARTER.md. Contributions require rights verification; do not invent a CLA or sign one for another person. Record an SPDX license and third-party notices after rights and licensing are confirmed. No official standards status, neutral foundation affiliation or commercial neutrality guarantee until independently established.

Reference process inspiration: [MCP Specification Enhancement Proposals](https://modelcontextprotocol.io/seps) and [MCP governance announcement](https://blog.modelcontextprotocol.io/posts/2025-07-31-governance-for-mcp/). This process is separate, not MCP's official process or an MCP working group.
