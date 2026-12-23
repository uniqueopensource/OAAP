# Release and distribution plan

**Status: not released.** No registries, publishing namespaces, trademarks, public domains, funding, maintainers, partners, independent security review, standards submission or foundation affiliation have been established in this project run. Candidate names below must be checked for availability, ownership, project rights and terms before publication. No live credentials should enter source, CI logs, packages or examples. Do not publish a package merely because a build passes.

## Release stages

1. **Working draft**: private/local development URI, strict schemas, threat model, synthetic reference tests, scope/limitations.
2. **Developer preview (candidate 0.1.0-alpha)**: clean build and exact local evidence, locked dependencies, docs, known limitations, explicit non-production label. Review license and supply chain before any external preview. Do not advertise conformance profile if incomplete.
3. **Interoperability beta**: at least two independent implementations reproduce signed vectors and API outcomes; documented unsupported paths fail closed. Third-party behavior verified with consent.
4. **Production release candidate**: all claimed functions independently reviewed, fully tested production profiles, security findings resolved, verified revocation ≤5s in actual topology, pressure and failure tests, verified identity, release supply chain, key rotation/recovery drills. All 100 planned feature acceptance gates must pass before claiming the user's full production goal.
5. **Standards/foundation proposal**: prior-art comparison, IP/rights review, independent implementers and accountable governance; separate operator authorization. Individual IETF drafts are not IETF standards, and submission does not imply endorsement.

## Targets and precise artifacts

| Stage/platform | Proposed location/name (unverified and unpublished) | Publish only when |
|---|---|---|
| Spec | GitHub org/repo candidate `oaap-dev/spec` | Organization/admin ownership, license, versioned draft namespace, schema/test evidence. Alternative existing UniqueOSS namespace requires user decision. |
| Spec mirror | `oaap.dev` | Domain rights and control verified, HTTPS, stable version paths, migration link from development URI. Do not claim ownership before verified. |
| Gateway library/CLI | npm `@oaap/gateway` | Namespace rights; packaged files audited; clean build, lock, tests, signed/provenance artifact. |
| Binary/artifacts | GitHub Releases | Verified account/repo, reviewed tag, release bundle, notes, digests and SBOM per output, attested and verified. |
| Container | Docker Hub `oaap/gateway`; optionally GHCR | Verified registry scope, non-root image, digest-specific signature, SBOM, image scan/health/load tests. |
| TS SDK | npm `@oaap/sdk` | Verified npm package/scope; independent vector tests; public key/pin semantics; OIDC trusted publishing if supported and configured. |
| Python SDK | PyPI `oaap-sdk` | Verified project ownership, wheel/sdist build and test, attestation per platform-supported publishing process, dependency audit. |
| Go SDK | `github.com/oaap-dev/sdk-go`, Go module proxy | Module path matches verified repository/tag; reproducible `go test`; module checksum and license. |
| Rust SDK | crates.io `oaap` | Verified name and publisher, cargo package/test, WASM/no_std claims independently reproduced; trusted publishing only if supported/configured. |
| Java SDK | Maven Central `dev.oaap:oaap-sdk` | Namespace/domain rights, signed artifacts per Central rules, Maven tests, Spring support tested if claimed. |
| Conformance | npm `@oaap/conformance`; PyPI `oaap-conformance` | Full versioned profile matrix, required failures return nonzero, test corpus independently reproduced. |
| Vectors | `oaap-dev/test-vectors` | Immutable versioned JSON corpus, checksums, signatures, negative vectors and verifier parity. |
| Registry | `oaap-dev/registry`, `registry.oaap.dev` | Verified ownership, signed entries and independent trust policy, namespace process, rollback protection, no false badges. |
| Docs | `docs.oaap.dev` | Verified domain and maintainer; accessible versioned API/guide, security limitations and contact. |
| Demos | `demo.oaap.dev`, npm `oaap-demo` | Isolated synthetic sandbox, no real tools/credentials, fresh timed quickstart. Demo must clearly label simulation. |
| Governance | `oaap-dev/governance` | Adopted charter, real maintainers, SEPs, meeting notes, moderation and private security intake. |
| Community | GitHub Discussions, Discord | Confirmed owner/moderators, code of conduct/adoption, abuse and privacy response. |
| Announcements | Hacker News, r/LocalLLaMA, r/MCP, Lobsters | Site-specific rules; author submits human-written material where required; no repeated bulk promotion/spam. |
| Standards | IETF Datatracker candidate individual draft | Prior-art/license/rights review, document formatting, author consent, namespace/track checked, no standard-status claim. |
| Neutral stewardship | Linux Foundation/OpenSSF/Apache incubator | Eligibility and independent community process, confirmed acceptance and governance/rights transfer. |

No package name or proposed website is represented as available, registered, owned, published or authorized by a provider.

## Artifact supply chain

- Pin the toolchain and dependency lockfiles. Build in an isolated environment; review installation scripts and transitive changes. Dependency resolution and scanning are different from release evidence.
- Export source, wheels/binaries/tarballs and image manifests into a release staging directory. Artifacts must not include runtime databases, private keys, admin secrets, raw receipts, environment files, private test data, or package registry tokens. Build reproducibly and record SHA-256.
- Generate a CycloneDX SBOM for every actual distributed artifact (including transitive dependencies, base image and runtime where applicable). Record SBOM tool/version, artifact digest, scope, scan tools and reviewed findings. A dependency list or incomplete lockfile is not a complete SBOM. Verify schema and scope with independent check.
- Prefer ephemeral OIDC identity for signing and supported trusted publishing, protected environment with independent approvals, scoped tags and exact repository/workflow identity. Do not use broad wildcard identity matching in verification. Verify signatures and transparency bundles against independently trusted roots and expected identity. See [Sigstore blob signing](https://docs.sigstore.dev/cosign/signing/signing_with_blobs/), [Sigstore verification](https://docs.sigstore.dev/cosign/verifying/verify/), [CycloneDX overview](https://cyclonedx.org/specification/overview/).
- Evidence manifest (ops/production-evidence.example.json) records source artifact digest, each feature's acceptance proof paths/hashes, reviewer identities and review notes. `python ops/release_gate.py --help` describes fail-closed local validation. This verifies evidence inventory and digests, not human identity or truth; obtain independent signed reviews and enforce them in the platform before publication.
- Publish only after separate authorization from the owner for exact release targets. A signed CI artifact is not equivalent to signature-tested registry distribution. Check installed artifact bytes and registry provenance after release, record links and rollback/yank procedures. The included workflows are inactive templates, not connected to publishing credentials or registry write APIs.

## Production stop conditions

Do not label 0.1 as production-grade until the specification is frozen with versioned schemas; L3 requirements demonstrably pass in the stated topology; ≥2 independently implemented clients match vectors; offline signature/checkpoint verification is exercised; 5s revocation and hard approval/budget boundaries verified; independently assessed attack surfaces, report and fixes; SBOM and release signing verified; five consenting design partners integrated; actual first SEP merged; license and rights confirmed; clean quickstart timed; incident/restore drills complete. Additionally close all 100 feature acceptance criteria for the complete requested scope. A sole-maintainer test result cannot replace independent review, certification or real design partners.
