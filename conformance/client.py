"""Local HTTP harness. Never runs conformance against a live or remote registry."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
import json
import os
import secrets
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]

def utc_after(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(timespec="milliseconds").replace("+00:00", "Z")

class Http:
    def __init__(self, url, admin):
        p = urlparse(url)
        if p.scheme != "http" or p.hostname not in ("127.0.0.1", "localhost", "::1") or p.username or p.password or p.path not in ("", "/"):
            raise ValueError("conformance operates exclusively against a disposable loopback gateway")
        self.url = url.rstrip("/")
        self.admin = admin

    def call(self, method, path, body=None, token=None):
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = Request(self.url + path, data=None if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8"), method=method, headers=headers)
        try:
            with urlopen(req, timeout=8) as res:
                raw = res.read()
                return res.status, json.loads(raw) if raw else {}
        except HTTPError as ex:
            raw = ex.read()
            try:
                return ex.code, json.loads(raw)
            except ValueError:
                return ex.code, {"error": "Non-JSON response"}

    def grant(self, principal, *, agent="demo-agent", tools=None, scopes=None, budget=20, expiry=90, parent=None, **extra):
        body = {"principal":principal, "agent":agent, "tools":tools or ["crm.read", "crm.delete"], "data_scopes":scopes or ["demo"],
                "expires_at":utc_after(expiry), "budget_minor":budget, "currency":"USD", **extra}
        if parent:
            body["parent_grant_id"] = parent
        return self.call("POST", "/v1/grants", body, self.admin)

    def invoke(self, token, tool, key, record="demo-1", *, scope="demo", dry_run=False, correlation_id=None):
        body = {"tool":tool, "data_scope":scope, "arguments":{"record_id":record}, "idempotency_key":key, "correlation_id":correlation_id or key}
        if dry_run:
            body["dry_run"] = True
        return self.call("POST", "/v1/invoke", body, token)

    def approve(self, invocation, *, decision="approve", token=None):
        return self.call("POST", "/v1/approvals/" + invocation, {"decision":decision,"reason":"synthetic conformance fixture"}, token or self.admin)

    def revoke(self, grant):
        return self.call("POST", "/v1/revoke", {"grant_id":grant}, self.admin)

    def receipts(self, principal):
        code, body = self.call("GET", "/v1/receipts?" + urlencode({"principal":principal}), token=self.admin)
        assert code == 200, (code, body)
        return body["receipts"]

@contextmanager
def launch(approval_ttl_ms=2500):
    """Start the production-code entry point in a temporary fixture directory."""
    with tempfile.TemporaryDirectory(prefix="oaap-conformance-") as tmp:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        admin = secrets.token_urlsafe(40)
        env = os.environ.copy()
        env.update({"OAAP_ADMIN_TOKEN":admin,"OAAP_DB_PATH":str(Path(tmp)/"gateway.sqlite"),
                    "OAAP_KEY_PATH":str(Path(tmp)/"gateway-key.pem"), "OAAP_PORT":str(port),
                    "OAAP_HOST":"127.0.0.1", "OAAP_APPROVAL_TTL_MS":str(approval_ttl_ms),
                    "NODE_ENV":"test"})
        command=["npm","--prefix",str(ROOT/"gateway"),"start"]
        log=Path(tmp)/"gateway.log"
        with log.open("w+") as fp:
            proc=subprocess.Popen(command,env=env,cwd=ROOT,stdout=fp,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                client=Http("http://127.0.0.1:"+str(port),admin)
                deadline=time.monotonic()+25
                while True:
                    if proc.poll() is not None:
                        fp.seek(0)
                        raise RuntimeError("Gateway failed to start: "+fp.read()[-2000:])
                    try:
                        status,_ = client.call("GET","/healthz")
                        if status==200:
                            break
                    except (URLError, ConnectionError, TimeoutError, ValueError):
                        pass
                    if time.monotonic()>deadline:
                        fp.seek(0)
                        raise RuntimeError("Gateway did not become healthy: "+fp.read()[-2000:])
                    time.sleep(.1)
                yield client
            finally:
                import signal
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid,signal.SIGKILL)
                    proc.wait()
