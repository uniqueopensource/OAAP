# Operator runbooks — synthetic/local profile only

These are procedures for evaluation and future deployments. Every production procedure needs independent rehearsal under the actual topology, authenticated operators and documented recovery objectives. No production secrets or real tool actions are permitted in this draft environment.

## 1. Start / readiness / fail closed

- Verify source/artifact hashes and trusted signer identity; confirm exact build and evidence profile. Review dependencies, least-privilege user and sandbox. Use loopback-only local listener. For real deployments configure HTTPS, isolated control and data planes, authenticated proxy and adapter egress allowlists.
- Configure a distinct high-entropy admin credential and persistent signing keys via deployment secret manager, never shell history, source, exported logs or an image layer. Do not replace a lost private key silently; historical verification relies on preserved public trust key.
- Permit only synthetic mock CRM scopes. Verify /healthz and /readyz (health may be live when policy state is not ready). Test manifest, invalid token, wrong scope, budget, hold/deny, receipt signature and chain with known pinned key. Confirm no direct privileged connector bypass.
- Failure: disable action traffic and report readiness false; do not route around policy. Investigate transaction store, disk, clock and key health. Keep approvals closed until validated. Health and metrics must not accidentally expose private principal state.

## 2. Emergency revocation (kill switch)

**Trigger:** leaked token/credential, bad grant, hostile tool, changed principal instructions or anomalous spend.
- Stop new admissions at the trusted gateway and adapter boundary using deployment control; preserve evidence and independently retained checkpoint. Revoke affected grant and descendants by checking ancestor state on every call; widen to principal/org only with authorized operator scope.
- Pending HOLD does not imply permission. Deny/expire/reevaluate; quarantine in-flight remote outcomes that are not known. An authorized action already irreversibly dispatched may not be cancellable; record unknown/confirmed result and contact authorized human.
- Review per-principal receipts, relevant signed checkpoints, action IDs and current state. Never replay a destructive action automatically. Confirm a post-revoke attempt fails, including inherited grants and pending approvals.
- Multi-node propagation goal ≤5 seconds requires real measured topology. During cache uncertainty, replication delay, network partition or inconsistent clocks, block affected operations. Do not declare the target met from a local test.
- Recover with incident approval; create new narrower grants if needed. Preserve revocation record. Record effective timestamp, measured propagation, incident scope and independent reviewer.

## 3. Key rotation / compromise

- Identify purpose and key ID (token, receipt, registry, release). Verify backups and historic public keys. Rotate admin credentials separately, not by overwriting token/receipt keys.
- Generate new protected key using trusted implementation. Register/publicize trusted public key via independent authenticated code/config deployment or separate trust channel; do not accept a key simply because endpoint returns it.
- Switch signing issuance monotonically to new kid after verifier availability. Test old receipt verification with previously trusted public key and new receipt verification with new key. Reject unknown IDs and disallowed algorithms. Preserve public history and applicable validity/trust windows.
- On suspected key compromise stop authorization, revoke affected grants, rotate control creds, mark compromised key invalid for specified interval; independently review receipts during affected time. Do not assume a mathematically valid signature under compromised key is trustworthy.
- Run a rotation rehearsal and record rollback/readiness, independent reviewer, planned next rotation (target max 90d, unverified as enforced), signers and affected grants. Do not put private keys in the incident record.

## 4. Backup / restore and point-in-time integrity

- Backup authority store, grants, revocations, invocation state, budgets and receipts together in a **transactionally consistent** snapshot. For SQLite use the supported online backup API or stop writes safely; copying only a live DB file can lose WAL changes. Encrypt backup, minimize PII, restrict access, validate backup checksums and key reference metadata. Keep signing private keys in separate controlled escrow/protected service; never append them into a database export casually.
- Store an independently retained receipt head/checkpoint for each principal. Track backup timestamp, schema version, recovered head and known post-backup effects; set measurable RPO/RTO after rehearsal.
- Restore into isolated loopback synthetic environment (different runtime ID and no live connector credentials). Verify integrity, schema migration, keys, signed receipts and compare chain with expected external head. Missing receipts and rollback to old state are incident conditions. Preserve original backup; don't overwrite evidence.
- Reconcile revocation events/budgets/idempotency and all unknown executions using authoritative independent statuses. If recovery is behind, keep actions fail-closed. Database restore does not undo emails, payments, external deletes or other committed actions.
- Only after approval and recovery evidence, re-enable narrowly scoped synthetic test, then guarded live routes if deployment is independently authorized. Document restore duration, data loss window, unverified external effects, gaps and reviewer.

## 5. Registry outage or malicious update

- Pin expected trust key and last known-good signed snapshot/version/digest. Verify each entry independently. Fetch updates only via allowed source and reject rollback/out-of-scope namespace, duplicate identities, unknown key, unsupported schema or deprecation.
- If registry unavailable, don't mint new authority or bypass identity checks. Cached metadata may serve read-only discovery with explicit stale status within configured policy; it never expands authority. Unknown or expired trust → deny.
- If tampered, quarantine snapshot, preserve bytes and trusted expected digest, review publisher/root compromise and distribution. Restore last known-good only if still valid and authorized; rotate trust as needed, notify consenting operators.

## 6. Incident response

Declare owner and severity; containment first (disable last trusted effect path). Protect evidence in private controlled storage; record time/clock source, source artifact digest and current policy/receipt head, action IDs, unknown effects and verified impact. Rotate/revoke affected authority. Investigate with authorized synthetic test only. Notify impacted users and authorities pursuant to applicable reviewed policy; avoid broad public disclosure or exposing personal data. No auto-replay while effect state unknown. Recover following restore/key/revocation runbooks, verify independently and obtain approval. Coordinate confidential vulnerability disclosure per SECURITY.md. Write private incident report and public-safe postmortem: root cause, timeline, affected versions, unknowns, mitigations, owners, deadlines, repeat test evidence, lessons. No invented incident history.

## 7. Upgrade, rollback and compatibility

Version contracts and schema independently of package release where needed. Validate old receipts with original canonical body bytes and trusted historical key; never rewrite them. Dry run migration/backup on synthetic copy, compare grants/budget/sequence, document schema compatibility and migration. Stop writes or apply proven rolling migration strategy; failure → deny. Rollback software cannot rollback external actions; preserve post-upgrade receipt and idempotency state. Confirm mixed-version behavior and reconciling effects before production rolling deployments. A single-node local test does not verify distributed rolling upgrade.

## 8. Observability and capacity

Collect aggregate decision/execution outcomes, latency distributions and approval backlog. Never log tokens, credentials, raw args, sensitive result or unbounded user-supplied label. Metrics endpoint restricted in live deployment. Trace correlation ID across trusted policy/tool/receipt spans; don't treat client trace as trusted authority. Define real SLO/error budget only after baseline and stress tests; report selected endpoint/profile, concurrency, p50/p95/p99, sustained rate, errors, CPU/memory/disk, test duration. The 1,000 decisions/s target is a goal, not a measured result. For overload, reduce admission/rate, bound queues and circuit-break; deny rather than permit without policy.

## 9. Drill matrix (evidence template)

| Drill | Expected result | Record |
|---|---|---|
| Revocation + pending hold | No new action after revoke or expired authorization; no duplicate | timestamp, scope, local/node topology, response/receipt digests |
| Conflicting retry | Denied or returns distinct recorded conflict; existing effect unchanged | key/digest, tool state, result codes |
| Crash/restart | Local atomically persisted outcome survives; remote uncertain becomes UNKNOWN; no unsafe replay | fault point, store/checkpoint state, post-restart result |
| Backup restore | Isolated valid signed chain and trusted head; missing suffix detected against retained checkpoint | artifact snapshot hash, restore RTO/RPO, unresolved effects |
| Key rotation | Trusted old verify and new verify; unknown/compromised key denied | distinct kid, issuance time, verifier results |
| Registry tamper | Signature mismatch or unknown publisher rejects | original and altered fixture digests |
| Policy/store outage | Fail closed, unavailable readiness, no effect | error and recovery measurements |
