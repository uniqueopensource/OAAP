<div align="center">

<h1><img src="assets/logo.svg" width="34" alt=""> Open Agent Authority Protocol (OAAP)</h1>

**Control what AI agents can do.**

Permissions, approvals, budgets and signed records of every decision.

[Website](https://uniqueoss.com) · [Releases](https://github.com/uniqueopensource/OAAP/releases) · [Issues](https://github.com/uniqueopensource/OAAP/issues)

[![Docker pulls](https://img.shields.io/docker/pulls/uniqueoss/oaap?logo=docker&logoColor=white&label=docker%20pulls&color=2496ED)](https://hub.docker.com/r/uniqueoss/oaap)
[![GitHub stars](https://img.shields.io/github/stars/uniqueopensource/OAAP?logo=github&label=stars&color=F5B301)](https://github.com/uniqueopensource/OAAP/stargazers)
[![License](https://img.shields.io/badge/license-Apache%202.0-2EA44F)](LICENSE)

</div>

**Windows, macOS and Linux (Docker)**

```sh
docker run --rm uniqueoss/oaap:demo
```

**From source**

```sh
git clone https://github.com/uniqueopensource/OAAP
cd OAAP
```

**Development preview 0.1.0**

[Local receipt recovery observer](research/outcomes/README.md) · Optional source update with seven passing local integration tests.

OAAP helps applications control what AI agents can do. It checks permissions, asks for approval when required, tracks budgets and creates signed records of decisions and results.

> **Status:** An independently developed working draft and local reference implementation. Not an IETF standard, not a certified L3 implementation, not an audited production service. No real systems are connected by default.

```mermaid
flowchart LR
  P["Human principal"] -->|"Grant bounded authority"| G["OAAP gateway"]
  A["AI agent"] -->|"Invoke exact capability"| G
  M["Declared tool manifest"] --> G
  G --> D{"Policy + scope + budget"}
  D -->|"Deny"| R["Signed decision receipt"]
  D -->|"Hold"| H["Human approval"]
  H -->|"Re-check authority"| D
  D -->|"Allow"| T["Local tool adapter"]
  T --> O["Separate outcome receipt"]
  G --> R
  R --> V["Independent verifier"]
  O --> V
```

![OAAP authority lifecycle](assets/oaap-flow.svg)

## What OAAP does

| Layer | Purpose |
| --- | --- |
| Declare | Describe capabilities, data boundaries, cost and approval requirements |
| Grant | Give one agent limited, expiring, revocable authority on behalf of a principal |
| Invoke | Check the exact action against stored authority and policy, rather than trusting agent assertions |
| Receipt | Bind the decision and execution outcome to the authorized request with tamper-evident, signed evidence |

The initial profile runs against a **synthetic CRM**. A delete is held rather than sent directly; an authenticated admin must approve the exact pending action, which is checked again for expiry, revocation and budget. Duplicate invocation keys cannot silently repeat a local action. A decision receipt is not proof that an external service performed the requested action.

## Quick start

```bash
git clone https://github.com/uniqueopensource/OAAP.git
cd OAAP
```


See [LOCAL-START.md](LOCAL-START.md) for the complete development install and reference test suite.

Prerequisites: Node 22.13+ (Node 24 recommended), npm and Python 3.12+. SQLite is included with the supported Node runtime. Use a virtual environment for Python dependencies:

```bash
npm --prefix gateway ci --ignore-scripts
python -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements-local.txt
npm run demo
# Non-interactive, synthetic demonstration:
python examples/crm_demo.py --auto-approve
```

For the local web console, run `python examples/web_demo.py` and visit `http://127.0.0.1:8790`. It uses the same disposable gateway and verifies the signed receipt chain before displaying results.

The demo generates local credentials, starts a loopback-only gateway with a temporary SQLite database, prints signed receipts and verifies them independently before teardown. Never use real customer records for the demo.

## Run with Docker

See the whole flow with a fake CRM, without installing Node or Python:

```sh
docker run --rm uniqueoss/oaap:demo
```

It approves its own synthetic request, prints the signed receipts and removes everything on exit.

## Downloads

| SDK | Install |
| --- | --- |
| [TypeScript (npm)](https://www.npmjs.com/package/@uniqueoss/oaap) | `npm install @uniqueoss/oaap@0.1.0-alpha.1` |
| [Python (PyPI)](https://pypi.org/project/uniqueossoaap/) | `python -m pip install uniqueossoaap==0.1.0a1` |

[GitHub Releases](https://github.com/uniqueopensource/OAAP/releases) provides the source archive and installable TypeScript and Python SDK preview files. Use the SDKs only for development and local testing. See [SDK installation](sdk/README.md).

## Components

| Path | Contents |
| --- | --- |
| [spec/](spec/) | Versioned working draft, HTTP profile and normative rules |
| [schemas/](schemas/) | Draft 2020-12 JSON Schemas and examples |
| [gateway/](gateway/) | Reference gateway and local CRM |
| [sdk/](sdk/) | Client/receipt verification SDKs and vectors |
| [conformance/](conformance/) | Executable reference-profile checks |
| [registry/](registry/) | Signed catalog and verification tooling |
| [adapters/](adapters/) | MCP and OpenAPI integration tooling |
| [examples/](examples/) | Local CRM walkthrough and demonstration |
| [security/](security/) | Threat model and limitations |
| [ops/](ops/) | Operations and release readiness |

## Test the reference profile

```bash
npm --prefix gateway test
python -m conformance.run --level reference --output conformance-report.json
```

A claimed L3 implementation would need independent clients, full security checks, external receipt delivery, distributed revocation and failure-recovery evidence. The conformance runner **does not** award certification badges. It refuses formal level claims until those gates are ready.

## Standards, interoperability and attribution

[Governed Action Protocol (GAP), draft-shovan-gap-01](https://datatracker.ietf.org/doc/draft-shovan-gap/01/) already specifies a substantially overlapping authority and receipt lifecycle. It is an individual Internet-Draft, not an endorsed IETF standard. OAAP does not claim to invent the lifecycle or portable signed receipts; the proposed contribution is a concrete, testable implementation profile focused on deterministic enforcement and explicit outcome/recovery semantics.

Related work: [Human Delegation Provenance (HDP)](https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/), [Agent Audit Trail (AAT)](https://datatracker.ietf.org/doc/draft-sharif-agent-audit-trail/), [MCP specification enhancement proposals](https://modelcontextprotocol.io/seps), [Agent Client Protocol](https://agentclientprotocol.com/get-started/introduction), [RFC 8785 JSON Canonicalization](https://www.rfc-editor.org/rfc/rfc8785), [RFC 9449 DPoP](https://www.rfc-editor.org/rfc/rfc9449). This working draft is not yet certified interoperable with other protocols. 

## Release status

See [RELEASE-STATUS.md](RELEASE-STATUS.md) for measured checks, actual gaps, and the 100-feature [roadmap](docs/roadmap.md). This package is not production-approved.

## Security and deployment

The gateway must be the only path to the protected tool. External effects require explicit reconciliation for unknown outcomes; do not retry on uncertain outcomes by default. Signed logs still require independently managed trust and externally retained checkpoints.

Read [SECURITY.md](SECURITY.md) and the [threat model](security/threat-model.md). There has been no independent security audit, production load validation or design-partner verification.

## License

Reference code and schemas: Apache-2.0 ([LICENSE](LICENSE)). Specification text in spec/: Creative Commons Attribution 4.0 ([license](spec/LICENSE-CC-BY-4.0)). The schema URLs are development identifiers, not a live schema hosting service.

<!-- CONTRIBUTORS:START -->
<h2>Contributors <a href="https://github.com/uniqueopensource/OAAP/graphs/contributors"><img src=".github/contributors/count.svg" alt="3" height="20" align="top"/></a></h2>
<p>
  <a href="https://github.com/KPhanindraReddy" title="KPhanindraReddy"><img src=".github/contributors/kphanindrareddy.svg" width="40" height="40" alt="KPhanindraReddy"/></a>
  <a href="https://github.com/durgeshmatam" title="durgeshmatam"><img src=".github/contributors/durgeshmatam.svg" width="40" height="40" alt="durgeshmatam"/></a>
  <a href="https://github.com/claude" title="claude"><img src=".github/contributors/claude.svg" width="40" height="40" alt="claude"/></a>
</p>
<!-- CONTRIBUTORS:END -->
