#!/usr/bin/env python3
"""Loopback-only web console for the OAAP disposable CRM demonstration."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
from pathlib import Path
import secrets
import signal
import sys
import threading

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from conformance.client import launch
from conformance.verify import verify_receipt,verify_chain

WEB=Path(__file__).resolve().parent/"web"
# The only files the demo serves. A request picks one of these and never names a path.
ASSETS={"/style.css":("style.css","text/css"),"/app.js":("app.js","text/javascript")}
PRINCIPAL="demo-principal"
def checked(response):
    code,body=response
    if not (200<=code<300):
        raise RuntimeError("Gateway rejected the local demo action")
    return body

class Demo:
    def __init__(self,http):
        self.http=http
        self.keys={k["kid"]:k for k in checked(http.call("GET","/v1/keys"))["keys"]}
        self.grant=checked(http.grant(PRINCIPAL,budget=6))
        self.pending=None
        self.decision=None
        self.outcome=None
        self.finished=False
        self.read_done=False
        self.message="Ready. The authority grant is scoped to fictional CRM records."
        self.lock=threading.Lock()
    def record_response(self,body,tool):
        rec=verify_receipt(body["receipt"],self.keys)
        assert rec["principal"]==PRINCIPAL and rec["grant_id"]==self.grant["grant_id"] and rec["tool"]==tool
        self.decision=rec["decision"]
        out=body.get("outcome_receipt")
        self.outcome=verify_receipt(out,self.keys)["outcome"] if out else None
        return rec
    def state(self):
        if self.pending:
            val=checked(self.http.call("GET","/v1/approvals/"+self.pending["invocation_id"],token=self.http.admin))
            if val["response"]["decision"]!="HOLD":
                self.record_response(val["response"],"crm.delete")
                self.pending=None
                self.finished=True
                self.message="The held action expired or was resolved; no repeat is attempted."
        receipts=self.http.receipts(PRINCIPAL)
        verify_chain(receipts,self.keys,principal=PRINCIPAL)
        rows=[{**{k:r["body"].get(k) for k in ("sequence","decision","reason","outcome")},"receipt_id":r["receipt_id"]} for r in receipts]
        return {"decision":self.decision,"outcome":self.outcome,"pending":self.pending,"finished":self.finished,"read_done":self.read_done,"message":self.message,"receipts":rows}
    def action(self,name):
        self.state()
        if name=="read":
            if self.pending or self.finished or self.read_done:
                raise ValueError("The demonstration read has already been used or a decision is pending")
            body=checked(self.http.invoke(self.grant["token"],"crm.read","web-read","demo-1"))
            self.record_response(body,"crm.read")
            self.read_done=True
            self.message="Read receipt verified. The synthetic record was not changed."
        elif name=="request":
            if self.pending or self.finished:
                raise ValueError("A delete request is already pending or completed")
            body=checked(self.http.invoke(self.grant["token"],"crm.delete","web-delete","demo-1"))
            rec=self.record_response(body,"crm.delete")
            if rec["decision"]=="HOLD":
                self.pending={"invocation_id":body["invocation_id"],"argument_digest":rec["argument_digest"]}
                self.message="The gateway is holding the action. Nothing has been deleted."
            else:
                self.finished=True
                self.message="The gateway refused the request."
        elif name in ("approve","deny"):
            if not self.pending or self.finished:
                raise ValueError("There is no held action to resolve")
            body=checked(self.http.approve(self.pending["invocation_id"],decision=name))
            self.record_response(body,"crm.delete")
            self.pending=None
            self.finished=True
            self.message="Decision and outcome receipts have been verified; the disposable fixture was resolved."
        else:
            raise ValueError("Unsupported demo action")
        return self.state()

def serve(demo,port):
    csrf=secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def reply(self,status,body,mime="application/json"):
            if isinstance(body,dict): body=json.dumps(body,separators=(",",":")).encode()
            self.send_response(status)
            self.send_header("Content-Type",mime)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Security-Policy","default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.send_header("Referrer-Policy","no-referrer")
            self.end_headers()
            self.wfile.write(body)
        def valid_host(self):
            return self.headers.get("Host") in (f"127.0.0.1:{self.server.server_port}",f"localhost:{self.server.server_port}")
        def do_GET(self):
            if not self.valid_host():
                self.reply(403,{"error":"Invalid local host"});return
            if self.path=="/":
                self.reply(200,(WEB/"index.html").read_text(encoding="utf-8").replace("__CSRF__",csrf).encode(),"text/html; charset=utf-8")
            elif self.path in ASSETS:
                name,mime=ASSETS[self.path]
                self.reply(200,(WEB/name).read_bytes(),mime)
            elif self.path=="/api/state":
                try:
                    with demo.lock: self.reply(200,demo.state())
                except Exception: self.reply(503,{"error":"Receipt verification or local gateway failed."})
            else: self.reply(404,{"error":"Not found"})
        def do_POST(self):
            if not self.valid_host() or self.path!="/api/action" or not hmac.compare_digest(self.headers.get("X-OAAP-CSRF",""),csrf):
                self.reply(403,{"error":"Invalid local request"});return
            origin=self.headers.get("Origin")
            if origin and origin!=f"http://{self.headers['Host']}":
                self.reply(403,{"error":"Invalid origin"});return
            try:
                size=int(self.headers.get("Content-Length","0"))
                if not 1<=size<=256: raise ValueError("Invalid request size")
                data=json.loads(self.rfile.read(size))
                if not isinstance(data,dict) or set(data)!={"action"} or not isinstance(data["action"],str):
                    raise ValueError("Invalid request")
                with demo.lock: self.reply(200,demo.action(data["action"]))
            except ValueError as e: self.reply(400,{"error":str(e)})
            except Exception: self.reply(503,{"error":"Receipt verification or gateway action failed."})
    server=ThreadingHTTPServer(("127.0.0.1",port),Handler)
    print(f"OAAP local console: http://127.0.0.1:{server.server_port}",flush=True)
    print("Synthetic data only. Close with Ctrl-C. No real external tools.",flush=True)
    try: server.serve_forever()
    finally: server.server_close()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=8790)
    args=parser.parse_args()
    def stop(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    try:
        with launch(approval_ttl_ms=60000) as http:
            serve(Demo(http),args.port)
    except KeyboardInterrupt:
        pass
if __name__=="__main__":
    main()
