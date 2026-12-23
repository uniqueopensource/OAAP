# OAAP operations

All commands target synthetic local data, not external tools or accounts. Work from the repository root. Node 24.24.0 and Python 3.12 were used in the local reference environment.

## Reference tests

After reviewing package manifests/lockfiles, install dependencies in isolated evaluation environment:

```sh
npm --prefix gateway ci --ignore-scripts
npm --prefix sdk/ts ci --ignore-scripts
npm --prefix registry ci --ignore-scripts
python -m venv .test-venv
. .test-venv/bin/activate
python -m pip install -r ops/requirements-checks.txt
bash ops/local_checks.sh
```

Direct test dependencies are pinned to the local reference versions; a full reproducible, hashed transitive Python lock is still a production requirement. The checks do not establish formal L1-L3 conformance, production deployment readiness or compliance. The local reference suite includes HTTP/wire checks, independent SDK verification, adapter checks, registry, schema, conformance, console HTTP/CSRF and terminal demo. Visual browser verification is not asserted, and formal L1-L3 profiles currently refuse pass status.

## Optional load and crash drills

```sh
python ops/local_drills.py both --requests 60 --concurrency 6 --output /tmp/oaap-drills.json
```

A fresh disposable gateway and synthetic CRM are created automatically; the script accepts no remote URL or real credential. Local read latency percentiles are calculated before offline receipt chain verification. Crash-window rehearsal races approval transmission with process kill, restarts the same SQLite fixture, checks retained receipt head/signing identity and duplicate approval/budget/CRM state. It does not inject a deterministic internal transaction cutpoint or qualify remote effects. Use the bounded benchmark as a diagnosis, not 1k/s production SLA proof. The separate reference gateway tests cover additional authority/restart scenarios. Reports contain no raw token or tool result.

## Release gates

```sh
python ops/test_release_gate.py
python ops/release_gate.py                     # expected nonzero: blank production evidence blocks
bash ops/npm-sbom.sh /tmp/oaap-lock-sbom        # new output directory required
```

The gate validates complete 100-feature inventory, the specific 16 production stop conditions, relative evidence paths, artifact and evidence file digests and declared distinct reviewer names. It **does not authenticate reviewers** or prove claims; protected release approval and actual independent signed review are mandatory. A toy full manifest in unit tests only validates gate mechanics. No credentials, release targets, signers, registries or uploads are configured. The inactive workflow templates in ops/workflows require account ownership, action/runtime review, protected workflow environment and real approvals before activation.

The npm SBOM wrapper generates CycloneDX **lockfile dependency inventories**, not complete SBOMs of the released binaries/containers or an independent vulnerability review. Generate per-actual-artifact inventories, provenance and security scan after packaging; verify signatures and intended publisher identity. See [release plan](../docs/release-plan.md), [roadmap](../docs/roadmap.md), [threat model](../security/threat-model.md) and [runbooks](RUNBOOKS.md).

### Example production review entry (structural illustration only)

```json
{
  "id": 1,
  "status": "verified-independent",
  "source_sha256": "<actual-release-source-sha256>",
  "reviewers": ["<independently-authenticated-reviewer-a>", "<independently-authenticated-reviewer-b>"],
  "review_summary": "Describe independently verified acceptance result and scope",
  "evidence": [{"path": "reports/schema-validation.json", "sha256": "<actual-evidence-sha256>"}]
}
```

The blank tracked example deliberately cannot pass. Never replace evidence with fabricated reviewer names or unrun tests. The release gate validates inventory; a separate authorized publication decision remains required even if the inventory passes.
