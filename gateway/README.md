# OAAP reference gateway — local preview

A TypeScript/Fastify gateway that demonstrates scoped, budgeted agent authority over a **synthetic local CRM**, with durable SQLite state and signed receipts. It uses Zod, JOSE and Node's `node:sqlite` rather than a native third-party SQLite addon. This implementation requires Node 22.13+; tested on Node 24.24.0. It is not a complete production security boundary or an externally certified implementation.

## Run locally

```sh
npm ci --ignore-scripts
npm run typecheck
npm test
export OAAP_ADMIN_TOKEN="$(node -e 'console.log(require("node:crypto").randomBytes(32).toString("base64url"))')"
export OAAP_DB_PATH="./oaap.sqlite"
npm start
```

The CLI binds strictly to **127.0.0.1:8787**. Use a private owner-only directory for the database, WAL and backups. No real CRM, credentials, payment processor or outside agent is contacted. For testing, seeded records are `demo-1`, `demo-2`, `demo-3`, `record-1` and `record-2`. They are seeded just once, not restored after deletion.

| Setting | Default |
|---|---|
| OAAP_ADMIN_TOKEN | Required; at least 32 URL-safe characters, generate securely |
| OAAP_DB_PATH | ./oaap.sqlite |
| OAAP_PORT | 8787 |
| OAAP_APPROVAL_TTL_MS | 60000; 1–86400000 |
| OAAP_APPROVER_ID | local-admin; cannot be an agent/grantee |
| OAAP_DENY_TOOLS | Comma-separated deny overrides for registered tools |
| OAAP_RATE_LIMIT | 10000 total incoming requests/minute; local-only fixed window |

Grant and receipt **signing keys differ** and persist in the SQLite database. They are private PEMs, protected by filesystem permissions, not encrypted/KMS-backed. Export receipt public JWK securely before trusting verification; a key fetched from an untrusted gateway is not an independent trust root. Back up using SQLite's backup tooling or a consistent snapshot, never assume copying a live DB without WAL is sufficient.

## HTTP API

See the repository contract and specification for fields. Authenticated policy decisions (including holds/denials) return HTTP 200. Grant creation returns HTTP 201. Malformed requests or missing/invalid auth are rejected as 4xx errors without an attributable receipt. Unexpected storage/policy errors are fail-closed, HTTP 503.

- `GET /v1/manifest`: public demo tool descriptors
- `GET /v1/keys`: public receipt verification JWK
- `POST /v1/grants`: admin bearer credential; issues a signed EdDSA authority JWT
- `POST /v1/invoke`: agent bearer grant JWT; exact tool/data scope, normalized action digest, idempotency and budgets
- `GET /v1/approvals/:invocation_id`: admin view of held request and current state; synthetic data only
- `POST /v1/approvals/:invocation_id`: admin approves or denies the held action; approval re-evaluates current authority and budget, records an explanation digest
- `POST /v1/revoke`: admin revokes a grant, including descendants at their next evaluation
- `GET /v1/receipts?principal=person`: admin reads one principal's complete receipt chain
- `GET /v1/checkpoints?principal=person`: admin obtains a signed current-head checkpoint, for offline independent retention. Checkpoint hash and signature input is UTF-8 `OAAP-CHECKPOINT-V1\0` (NUL delimiter) + JCS body. The receipt chain alone cannot prove absence of an omitted suffix.
- `GET /healthz`, `GET /readyz`, `GET /metrics`: local aggregate service status

## Guarantees and boundaries

- All local effects, ancestor budget accounting, receipts and idempotency responses commit together inside SQLite transactions. This does not establish transactional behavior for remote adapters.
- On an expired/revoked grant, previous result data is not returned, even for a duplicate. When a configured deny override changes, a matching previously accepted invocation is denied rather than replaying result data.
- Grants must attenuate every ancestor's tools, scopes, expiry and unspent budget. Siblings share ancestor spending. No direct tool execution based on agent-supplied principal or price.
- High-risk delete holds until admin resolution; the approval is bound to the stored request and cannot execute twice. A dry run also requires approval if high-risk, does not spend or mutate, and emits a simulated outcome.
- Startup checks database/FK integrity and verifies existing receipt chains against the stored key. A privileged local operator who can change the database and keys can still rewrite history; retain checkpoints outside the gateway.
- Input/output is constrained to safe-integer JCS JSON; the initial HTTP JSON parser rejects duplicate decoded object keys, unsafe numbers, invalid UTF-8, reserved prototype keys, and excessive nesting. The database contains requests and outcomes for idempotency; receipts contain argument/result digests, not raw argument/result payloads. Digesting low-entropy data does **not** guarantee privacy.
- Current readiness checks DB accessibility; no cluster consensus or remote readiness guarantees. Sweeper produces timeout receipts while process is up, and requests recheck deadlines after restart; no guarantee of immediate offline receipt generation.

**Not implemented or not qualified:** DPoP proof-of-possession (a grant with `cnf` is rejected instead of silently issuing a bearer grant), external OIDC principal authentication, independent principal delivery/dispute, tenant-safe receipt pagination/export, multi-currency/per-session/day budgets, key rotation/HSM, remote execution reconciliation, external SMTP/webhook approvals, per-actor multi-node rate limit, load/SLA testing, penetration testing, production hardening, and full OAAP conformance. Do not deploy on a public endpoint or use for real credentials or high-risk actions without addressing these requirements.
