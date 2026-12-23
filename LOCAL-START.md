# OAAP: local installation and first test

This is a development preview, not certified production software. It uses a fictional CRM and listens only on loopback. No account, API subscription or external credentials are needed.

## Install
- Node.js 24 recommended (minimum 22.13 for gateway); npm
- Python 3.12
- A terminal

Install the locked Node dependencies from the project directory:

```bash
npm --prefix gateway ci --ignore-scripts
npm --prefix sdk/ts ci --ignore-scripts
npm --prefix registry ci --ignore-scripts
python -m pip install -r requirements-local.txt
```

Prefer a Python virtual environment. On Windows run `python -m venv .venv`, then `.\.venv\Scripts\Activate.ps1`; on Linux/macOS run `python3 -m venv .venv` then `source .venv/bin/activate`.

## See it work

```bash
python examples/crm_demo.py --auto-approve
python examples/web_demo.py
```

Open http://127.0.0.1:8790 for the web console. Click **Simulate delete request**. The gateway holds it, then the local operator chooses Approve or Deny. The synthetic receipt chain is independently verified before display. Press Ctrl+C to shut down.

## Check it
On Linux/macOS or Git Bash, run

```bash
bash ops/local_checks.sh
```

Use WSL or Git Bash on Windows; the local process-management harness is tested on Linux and has not been validated on native Windows PowerShell. If the Python launcher is different, adjust `python` to `python3`. The HTTP web console test is automated; optional browser rendering test requires Playwright and a functioning Chromium binary.

## Production deployment is not ready
The release readiness gate is intentionally strict:

```bash
python ops/release_gate.py
python -m conformance.run --level L3
```

Both commands must fail for the development preview, because distributed revocation, independently authenticated principal identity, sender-constrained credentials, external effect reconciliation, audited deployment and independent certification are not completed.
