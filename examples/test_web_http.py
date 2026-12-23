"""Local UI HTTP/CSRF/state boundary integration test (no browser required)."""
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT=Path(__file__).resolve().parents[1]
def run():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    url=f"http://127.0.0.1:{port}"
    with tempfile.TemporaryFile(mode="w+") as log:
        process=subprocess.Popen([sys.executable,str(ROOT/"examples/web_demo.py"),"--port",str(port)],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        def request(path,action=None,csrf=None):
            headers={}
            if action is not None: headers["Content-Type"]="application/json"
            if csrf: headers["X-OAAP-CSRF"]=csrf
            req=Request(url+path,data=None if action is None else json.dumps({"action":action}).encode(),headers=headers)
            try:
                with urlopen(req,timeout=5) as res:
                    raw=res.read()
                    return res.status,json.loads(raw) if path.startswith("/api/") else raw.decode()
            except HTTPError as e: return e.code,json.loads(e.read())
        try:
            for _ in range(140):
                if process.poll() is not None:
                    log.seek(0);raise RuntimeError(log.read())
                try:
                    if request("/api/state")[0]==200: break
                except (OSError,TimeoutError): pass
                time.sleep(.25)
            else: raise RuntimeError("demo unavailable")
            code,html=request("/")
            assert code==200 and "OAAP" in html
            csrf=re.search(r'name="csrf-token" content="([^"]+)"',html).group(1)
            assert request("/api/action","request")[0]==403
            assert request("/api/action","unsupported",csrf)[0]==400
            code,read=request("/api/action","read",csrf)
            assert code==200 and read["decision"]=="ALLOW" and read["read_done"]
            assert request("/api/action","read",csrf)[0]==400
            code,held=request("/api/action","request",csrf)
            assert code==200 and held["decision"]=="HOLD" and held["pending"] and not held["finished"]
            assert request("/api/action","request",csrf)[0]==400
            code,approved=request("/api/action","approve",csrf)
            assert code==200 and approved["decision"]=="APPROVE" and approved["outcome"]=="SUCCEEDED" and approved["finished"]
            assert request("/api/action","approve",csrf)[0]==400
            serialized=json.dumps(approved)
            assert "token" not in approved and "token" not in approved["receipts"] and "BEGIN PRIVATE" not in serialized
            assert [r["sequence"] for r in approved["receipts"]]==list(range(1,len(approved["receipts"])+1))
            print("PASS: HTML; CSRF; read; hold; exact approval; outcome; replay refusal; receipt projection")
        finally:
            try: os.killpg(process.pid,signal.SIGTERM)
            except ProcessLookupError: pass
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait()
if __name__=="__main__":run()
