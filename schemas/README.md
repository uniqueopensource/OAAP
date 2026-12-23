# OAAP 0.1 schemas

Bundled JSON Schema Draft 2020-12 artifacts with immutable-at-publication development IDs under `https://uniqueoss.com/oaap/schemas/`. The schemas are regenerated deterministically by `build_schemas.py`; change the generator rather than hand-editing generated JSON.

## Active local profile

- Shared constraints: `common.schema.json`
- Capability manifest: `authority-manifest.schema.json`
- Operator grant: `grant-request.schema.json`, `grant-response.schema.json`
- Delegation: `compact-token.schema.json` (syntax only), `delegation-token.schema.json` (decoded claims)
- Invocation: `invoke-request.schema.json`, `crm-arguments.schema.json` (tool-specific constraints), `invoke-response.schema.json`
- Approval: `approval-request.schema.json`, `approval-status.schema.json`
- Revocation: `revocation-request.schema.json`, `revocation-response.schema.json`
- Evidence: `receipt-body.schema.json`, `receipt.schema.json`, `receipt-list.schema.json`, `checkpoint-body.schema.json`, `checkpoint.schema.json`, `key-set.schema.json`
- HTTP error: `error-response.schema.json`

The invocation envelope permits safe-JSON tool arguments so that authenticated malformed CRM arguments can produce attributable denial evidence rather than silently bypassing the receipt layer. Every other fixed object shape defaults to rejecting additional properties. This schema profile excludes the unsupported DPoP confirmation parameter.

## Proposed extensions

- `consent-object.schema.json` (portable human-displayable consent shape)
- `policy-rule.schema.json` and `budget.schema.json` (portable multi-limit/time-window grammar)

These proposed shapes do **not** imply a corresponding deployed API, signed human identity workflow, or full policy-language interpreter.

## Verify locally

```sh
# Test-only dependency; schema files are otherwise standalone JSON.
python -m pip install jsonschema
python schemas/test_schemas.py
# After installing gateway dependencies (npm ci in gateway/):
python schemas/test_gateway_shapes.py
```

The Python validator loads all `$ref` resources from the bundled local registry and does not fetch remote schemas. It explicitly checks UTC timestamp dates independently of optional format-validation packages. The gateway shape integration uses Fastify injection with an in-memory SQLite store, not public endpoints.

Example receipt IDs, token strings, key bytes and signatures are structural placeholders and not cryptographically valid credentials. Use the executable conformance vectors and SDK verifier for actual signature, digest, chain and trust checks. Schema checks alone do not validate proof of possession, expiry relative to the current time, correct key trust, raw-wire duplicate names, stateful idempotency, resource scope enforcement, or budget accounting.
