# Security policy (draft, pre-public-release)

OAAP is a working implementation, not a production authorization boundary for real accounts. Use synthetic data and local endpoints only until the release review passes. The supported versions matrix is therefore **none for production**. Report correctness or security concerns privately to the project maintainer. A dedicated verified vulnerability-reporting mailbox or repository private advisory channel must be configured and tested before initial public distribution. Do not put credentials, private data, or an actionable exploit in public issues.

Reports should include the affected version/digest, environment, impact, safe minimal reproduction using mock systems, expected versus actual behavior, relevant redacted logs/receipts, and mitigation if known. Reporters should not access third-party data, disrupt services or test outside authorization.

Proposed disclosure policy: acknowledge within seven calendar days; aim for regular updates and coordinated disclosure within 90 days of receipt; discuss adjustments for ongoing exploitation, dependencies or credible user harm. Acknowledgment and targets are not a guarantee or legal safe harbor. Credit reporters who consent. Publish an advisory with affected versions, remediation, severity rationale and limitations after coordination. Emergency containment should not wait for disclosure.

Never put signing keys, admin bearer credentials, grant tokens or raw tool arguments into a report artifact. Use encrypted transport, least privilege and the redaction checklist in security/threat-model.md.

Security review and independent penetration testing are not yet completed. Any future release must record evidence, preserve user agency and never imply that signed receipts guarantee safe or legitimate operation.
