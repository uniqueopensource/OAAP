# Local receipt recovery observer

This is an optional **development preview** experiment for the local OAAP reference gateway. It cannot perform, approve, retry or compensate an action. It accepts exported signed receipts, a principal and a trusted public key supplied independently by the operator. It stores previously observed evidence in a separate local SQLite database and derives status from verified evidence.

## What is included

- Local verification and retention of the exported receipt history and its signed checkpoint.
- A readable projection of pending, denied, expired, simulated and recorded outcomes.
- Seven integration tests using disposable gateway instances and fictional records.

From the repository root, after installing the reference gateway's locked dependencies:

```sh
node --experimental-strip-types --test research/outcomes/gateway_projection.test.mjs
```

Tested on Node 24: **7 passed, 0 failed** (December 23, 2026).

## Limits

This module is not a real provider recovery implementation. It never connects to real customer systems. It depends on the operator supplying trusted, independently retained evidence. It cannot detect an omitted future receipt without a fresh independently delivered checkpoint, nor protect against rollback of its entire local database. Distributed delivery, qualified deployment, independent security review and formal L3 conformance remain unverified. Do not use this preview as a production security service.

The npm and PyPI SDK packages remain the original alpha preview; this update is source-only.
