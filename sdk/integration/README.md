From the project root after installing the Gateway/TS SDK and Python dependencies:

```sh
node --experimental-strip-types sdk/integration/live.mjs
```

The runner launches a real local temporary SQLite gateway with an ephemeral admin secret and isolated in-memory demo records. It exercises independent TypeScript and Python clients, signed receipt and checkpoint verification, deny/hold, idempotency, and revocation; no external systems or credentials are contacted.
