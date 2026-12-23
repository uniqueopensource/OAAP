#!/usr/bin/env bash
# Local reference tests only; not formal L1-L3 conformance; no publishing.
set -euo pipefail
cd "$(dirname "$0")/.."
python ops/test_release_gate.py
python schemas/test_schemas.py
python schemas/test_gateway_shapes.py
npm --prefix gateway run typecheck
npm --prefix gateway test
npm --prefix sdk/ts test
PYTHONPATH=sdk/python python -m unittest discover -s sdk/python/tests
node --experimental-strip-types sdk/integration/live.mjs
npm --prefix registry test
npm --prefix adapters test
npm --prefix adapters run test:integration
python -m conformance.run --level reference
python examples/test_web_http.py
python examples/crm_demo.py --auto-approve
