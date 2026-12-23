# OAAP Registry (draft v0.1)

A self-hostable, offline-verifiable, signed read-only catalog for the initial OAAP reference implementation. This is a local development profile, **not an officially governed registry, verified publisher network, or certification service**. The demo entries describe synthetic, in-process CRM tools; registry content conveys no authority to invoke them.

## Quick start

Requires Node.js 20+ (verified on Node.js 24.24.0). No runtime dependencies or installation needed.

```sh
npm test
npm run verify
npm start
```

The default HTTP service binds `127.0.0.1:8788`. In another terminal:

```sh
curl -s 'http://127.0.0.1:8788/agents/demo:crm-agent'
curl -s 'http://127.0.0.1:8788/tools?capability=delete'
curl -s 'http://127.0.0.1:8788/snapshot'
```

The sample public trust key is `fixtures/demo-trust-key.json`. The matching fixture contains three signed entries. Demo keys are newly created in memory during generation; no private key is included in the project or used for real publishers.

## CLI

```sh
# Verify a registry directory using an independently obtained pinned key.
node src/cli.mjs verify --dir fixtures/demo --trust-key fixtures/demo-trust-key.json

# Mirror a verified snapshot to a NEW destination.
node src/cli.mjs mirror --dir fixtures/demo --trust-key fixtures/demo-trust-key.json --out /tmp/oaap-mirror
node src/cli.mjs verify --dir /tmp/oaap-mirror --trust-key fixtures/demo-trust-key.json

# Generate your own ephemeral demo catalog (both output paths must not exist).
mkdir -p /tmp/oaap-demo
node scripts/generate-demo.mjs /tmp/oaap-demo/data /tmp/oaap-demo/pinned-public-key.json
node src/cli.mjs serve --dir /tmp/oaap-demo/data --trust-key /tmp/oaap-demo/pinned-public-key.json --port 8788
```

For rollback protection, retain the trusted sequence outside the mirror and pass `--minimum-sequence N`. For an exact previously retained snapshot, pass `--expected-snapshot HASH`. Fetching an untrusted snapshot together with a key supplied by the same source is **not** safe pinning. The verifier does not automatically update trusted checkpoints.

## HTTP API

All routes also accept an optional `/v1` prefix. No actions, publication or mutation endpoints.

| Route | Response |
|---|---|
| GET /agents | Signed agent entries and snapshot ID |
| GET /agents/{id} | One signed agent entry |
| GET /tools?capability=delete | Matching tool entries and snapshot ID |
| GET /tools/{id} | One signed tool entry |
| GET /snapshot | Signed, complete snapshot index |
| GET /healthz | Startup verification health |
 
IDs use `namespace:local-name`; e.g., `demo:crm.read`. Query values are exact case-sensitive capability labels. The service accepts no write methods, binds to loopback only, and rejects unexpected query keys, repeated parameters and malformed IDs. HTTPS must be supplied through a separately configured reverse proxy for any deliberately deployed network service.

## Signed data

```
snapshot.json
entries/agent/demo/crm-agent.json
entries/tool/demo/crm.read.json
entries/tool/demo/crm.delete.json
```

Each entry envelope has `body`, `entry_id`, `signature`, `kid`. Bodies carry the OAAP version, kind, immutable namespaced identity, display name, description, issuance timestamp, publisher status and conformance. The tool body includes exact tool name, capability tags, data scopes, risk, cost in USD minor units and approval requirement. An agent carries its own Ed25519 public JWK and references its declared tools; this is a declaration, not actual ownership/identity attestation or delegated permission.

- JCS canonical UTF-8 (RFC 8785 restricted to safe integers, valid Unicode scalar strings), no alternative JSON formatting besides one optional LF in files. Duplicate object keys, unpaired surrogates, unsafe numbers and excessive nesting are rejected.
- `entry_id` is lower-case SHA-256 hex of canonical body bytes. `signature` is the unpadded base64url Ed25519 signature on those same bytes. `kid` is lower-case SHA-256 hex of the canonical public JWK thumbprint members `{crv,kty,x}` (hex identifier representation; not an OAuth token binding).
- Verification requires a pinned trusted **public** JWK. The loader independently recomputes the key fingerprint, content digest and signature; the body is then semantically validated.
- The signed snapshot records its monotonically increasing sequence, UTC creation time, predecessor ID (null at sequence 1) and sorted descriptors for all entries. The loader rejects missing or extra files, unsafe paths, symlinks, descriptor disagreements, wrong entry IDs, duplicate names across agent and tool kinds and unknown references.
- API output can be filtered; for completeness, independently retrieve and verify the full signed snapshot and verify every referenced entry. A filtered response alone does not prove completeness.
- A mirror is made from validated in-memory content, writes only to a newly created directory, and signs nothing itself. The signed snapshot is written last. If copying is interrupted before the snapshot is written, the directory cannot pass validation; the CLI reports failures. This directory transport is intentionally portable, not an implemented OCI registry.
- Registry and entry timestamps are publisher-supplied evidence. The verifier rejects snapshots issued more than five minutes in the future and entries newer than their snapshot, but does not independently establish the true time or freshness.

## Namespace, lifecycle and governance

This profile has one local registry operator key. Names match lower-case ASCII `namespace:slug` and are unique across kinds. The loader verifies namespace/ID consistency and rejects collisions; it does not arbitrate real-world ownership or approve public registrations. A future hosted registry needs verified ownership, a dispute and transfer procedure, separation of registration/signing duties, auditable sign-off, key rotation and revocation.

An optional signed `deprecation` records `deprecated_at`, `reason`, `sunset_at`, and a same-kind `replacement` present in the snapshot. Sunset and replacement are advisory to catalog clients: nothing here automatically disables a gateway tool or removes historical evidence.

Every current entry is marked `publisher_status: "unverified"` and `conformance: "unverified"`. Passing local tests does not earn an OAAP L1/L2/L3 mark. A future certification process needs independent implementation evidence and governance.

## Deployment/security limits

- No production signing private keys, authenticated publishing API, real identity federation, OCI push/pull, TLS termination, independent append-only log service, incident history, or third-party audit. These are follow-on features.
- A trusted-key compromise permits forged snapshots; independent checkpoint retention detects old sequence rollback or exact snapshot substitution, not a malicious key holder inventing newer snapshots.
- The operator must protect the registry directory and trust key against local writers during startup and runtime. Files are validated into a frozen in-memory catalog before listen; edits on disk require a restart and revalidation.
- No production authorization decision is made by the registry. The gateway must independently check rules, grants, data scope, approvals and budgets.
- Any future public deployment requires TLS, access controls, resource/load testing, audited key lifecycle and a documented governance process before claims of production readiness.
