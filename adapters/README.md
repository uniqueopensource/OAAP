# OAAP adapters

An explicitly mapped **local MCP stdio server**, offline **OpenAPI capability-manifest generator**, and **safe invocation CLI** for OAAP 0.1's synthetic CRM reference profile. No arbitrary shell or external service calls, no implicit grant creation, no administrative or approval endpoints exposed through MCP.

```text
MCP client / CLI
       │ newline JSON-RPC or explicit local command
       ▼
Reviewed mapping + exact input schema
       │ /v1/invoke (scoped grant token)
       ▼
OAAP loopback gateway ── HOLD ── separately authenticated operator approval
       │
       ├─ signed decision receipt
       └─ signed outcome receipt (when a local effect occurred)
                 │
      Pinned Ed25519 key + full request/response verification
                 │
                 ▼
        verified result or error
```

## Quick start

Requirements: Node.js 22.13+, Python 3 for the generator; optional pinned PyYAML in `requirements-optional.txt` for YAML. The Node adapter itself has zero runtime dependencies. Install gateway dependencies and launch the gateway using the repository's gateway README. The adapter supports an isolated local gateway only; no real data or remote API connections.

An administrator issues a **scoped grant** through the separate gateway interface and provides the agent process with that grant's token. The administrator supplies the gateway's public receipt-verification JWK through an independently authenticated channel. The JWK must contain `kty=OKP`, `crv=Ed25519`, `x`, and `kid`; `kid` matches SHA-256 of the key's SPKI encoding. In an isolated local fixture under the operator's sole control, `GET /v1/keys` can be inspected at bootstrap; do not silently trust a new network key or treat fetching it alongside a receipt as independent verification.

Set the following environment variables for the **adapter process only**, via your secret manager or local non-echoing interactive input:

| Variable | Purpose |
|---|---|
| `OAAP_GATEWAY_URL` | Explicit local URL (default `http://127.0.0.1:8787`) |
| `OAAP_GRANT_TOKEN` | Narrow agent grant JWT, never the admin credential |
| `OAAP_TRUSTED_KEY_FILE` | File containing one independently pinned public receipt JWK |
| `OAAP_ADAPTER_CONFIG` | Reviewed local mapping file (absolute path recommended) |

Do not copy grant token values into process arguments, client configuration files, source code, or logs. Do not expose the operator's admin credential to the agent or adapter subprocess.

Create an optional new mapping configuration (refuses to overwrite existing files):

```sh
node adapters/src/cli.mjs init ./local-adapter.json
node adapters/src/cli.mjs validate ./local-adapter.json
# Set OAAP_ADAPTER_CONFIG to the reviewed file.
node adapters/src/cli.mjs list
```

### MCP stdio

Launch `node adapters/src/cli.mjs mcp` as an MCP server subprocess, with the reviewed environment supplied by the parent process. Only JSON-RPC is printed on stdout. Supports initialization, the initialized notification, ping, tools/list and tools/call in the [MCP 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle) stdio profile. Client versions outside that profile must negotiate compatibility or disconnect.

Example newline-delimited messages:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"local-fixture","version":"0.1.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crm_read","arguments":{"record_id":"demo-1"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"crm_delete","arguments":{"record_id":"demo-1"}}}
```

The first tool can return a verified local record. The second returns an MCP error-content block carrying the signed `HOLD` decision and invocation ID if an approval is required. This adapter cannot approve. It never launches a different tool or forwards raw requests to an unprotected service.

### Safe explicit CLI

```sh
node adapters/src/cli.mjs invoke crm_read --record demo-1
node adapters/src/cli.mjs invoke crm_read --record demo-1 --dry-run
node adapters/src/cli.mjs invoke crm_delete --record demo-1 --idempotency-key local-fixture-delete-1
```

Each invocation has a unique key (caller may explicitly supply one), printed before transport when using this CLI. The key also supplies a stable correlation ID. Exit status: 0 verified successful/simulated outcome; 3 verified hold; 4 verified deny/expiry; 5 unverified/possibly unknown outcome; 2 invalid command or configuration.

An operator can inspect the held request in the separate authenticated gateway, then approve or deny. With an explicit CLI key, repeating the **identical** command after the operator's decision asks the gateway for that original invocation's outcome. Never generate a new key to retry an ambiguous write: the original may have committed. MCP request IDs are checked for reuse within a session; MCP calls do not automatically resume prior holds across sessions. A reusable MCP continuation protocol is a future feature.

### OpenAPI manifest generation

```sh
node adapters/src/cli.mjs gen-manifest adapters/examples/openapi.json
node adapters/src/cli.mjs gen-manifest adapters/examples/openapi.json --review adapters/examples/openapi-review.json
```

The initial output is a review worksheet, deliberately **not** an authority manifest. The second command accepts an explicit, complete per-operation operator review file and emits the authority-manifest shape. Each operation needs explicit `risk`, `data_scopes`, `cost_minor`, `currency`, and `approval_required`. Potentially mutating methods require approval and at least medium risk. Unresolved path references/duplicate operation identifiers/duplicates in files fail closed. YAML support uses SafeLoader and forbids aliases. No URLs are fetched, no endpoints are contacted, and no authority is granted. A generated manifest is not a runnable endpoint mapping; integrating other services requires a separate reviewed gateway effect handler.

## Security boundary and known limits

- Fixed loopback HTTP, no redirects, no DNS resolution. Deployment outside this synthetic local profile requires a separate TLS and authentication design.
- Exact tool/scope/cost/risk/approval metadata from reviewed config must match the gateway manifest before any invocation. Mapping cannot widen the built-in CRM scope; unknown methods and extra args never reach the gateway.
- Separate scoped token only; claims are used for consistency, not self-authenticating authorization. The gateway validates delegation and policy.
- Signed receipt must bind principal, agent, grant, full action digest (including scope, arguments, correlation, idempotency and simulation flag), invocation ID, and decision. Signed outcome must chain immediately to the accepted decision; result digest must match. A destructive tool also requires an approval receipt and approver/reason digest.
- The adapter verifies these signatures and digests; a trusted dishonest gateway could sign false statements. Evidence is not independent proof of external effects. Complete audit-chain verification and externally retained checkpoints are separate verifier functions.
- No automatic transport retry. A missing response or invalid evidence does **not** prove no effect occurred. Inspect receipts first.
- Process isolation, TLS remote deployment, DPoP, key rotation, arbitrary third-party MCP transport/stdio proxying, gRPC, arbitrary CLI wrapping, LangChain/CrewAI/AutoGen/OpenAI/Claude framework integrations, and production certification remain out of scope for this component.

## Tests

```sh
npm --prefix adapters test
npm --prefix adapters run test:integration # gateway dependencies must already be installed
```

The suite exercises MCP subprocess transport, malformed frames/duplicate IDs, strict config, signed decision and outcome verification, tampering, scope/action mismatch, invalid signatures, holds, and review-gated OpenAPI JSON/YAML generation. Integration uses the real local gateway and disposable synthetic state; no production system is contacted.
