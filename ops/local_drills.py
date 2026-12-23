#!/usr/bin/env python3
"""Bounded local benchmark and crash-window rehearsal; only a disposable mock CRM."""
from __future__ import annotations

import argparse
import concurrent.futures as futures
import contextlib
from datetime import datetime, timedelta, timezone
import http.client
import json
import math
import os
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from conformance.verify import verify_chain

def check(condition, message):
    if not condition:
        raise RuntimeError(message)

def expiry(seconds=180):
    return (datetime.now(timezone.utc)+timedelta(seconds=seconds)).isoformat(timespec="milliseconds").replace("+00:00","Z")

class Fixture:
    """Start a fresh loopback gateway with in-memory credentials and temporary state."""
    def __init__(self, directory: Path):
        self.path=directory
        self.admin=secrets.token_urlsafe(40)
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            self.port=s.getsockname()[1]
        self.env={k:v for k,v in os.environ.items() if not k.startswith("OAAP_")}
        self.env.update(OAAP_ADMIN_TOKEN=self.admin, OAAP_DB_PATH=str(directory/"fixture.sqlite"),
                        OAAP_PORT=str(self.port), OAAP_APPROVAL_TTL_MS="60000",
                        OAAP_APPROVER_ID="drill-admin")
        self.proc=None
    def call(self,method,path,body=None,token=None,timeout=12):
        connection=http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        headers={"Accept":"application/json"}
        if token:
            headers["Authorization"]="Bearer "+token
        if body is not None:
            body=json.dumps(body,separators=(",",":"))
            headers["Content-Type"]="application/json"
        try:
            connection.request(method,path,body,headers)
            r=connection.getresponse()
            raw=r.read()
            # Never print response content because it can contain the synthetic token.
            return r.status,json.loads(raw)
        finally:
            connection.close()
    def start(self):
        if self.proc is not None: raise RuntimeError("Process already started")
        self.proc=subprocess.Popen(["node","--experimental-strip-types","src/server.ts"],cwd=ROOT/"gateway",env=self.env,
                                   stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            if self.proc.poll() is not None: raise RuntimeError("Gateway exited during startup")
            try:
                code,b=self.call("GET","/readyz",timeout=.5)
                if code==200 and b.get("status")=="ready": return
            except (OSError,ValueError,http.client.HTTPException): pass
            time.sleep(.08)
        raise RuntimeError("Gateway did not become ready")
    def stop(self,hard=False):
        if self.proc is not None:
            p=self.proc
            if p.poll() is None:
                (p.kill if hard else p.terminate)()
                try:p.wait(8)
                except subprocess.TimeoutExpired:p.kill();p.wait()
            self.proc=None
    def grant(self,principal,budget,tools):
        status,b=self.call("POST","/v1/grants",{"principal":principal,"agent":"drill-agent","tools":tools,
                         "data_scopes":["demo"],"expires_at":expiry(),"budget_minor":budget,"currency":"USD"},self.admin)
        check(status==201,"Failed to issue local fixture grant")
        return b["token"]
    def invoke(self,token,tool,key,record="demo-1"):
        return self.call("POST","/v1/invoke",{"tool":tool,"data_scope":"demo","arguments":{"record_id": record},
                          "idempotency_key":key,"correlation_id":key},token)
    def keys(self):
        code,b=self.call("GET","/v1/keys")
        check(code==200,"Missing fixture key")
        return {x["kid"]:x for x in b["keys"]}
    def receipts(self,principal):
        code,b=self.call("GET","/v1/receipts?principal="+principal,token=self.admin)
        check(code==200,"Missing fixture receipts")
        return b["receipts"]

@contextlib.contextmanager
def fixture():
    with tempfile.TemporaryDirectory(prefix="oaap-local-drill-") as folder:
        f=Fixture(Path(folder))
        try:
            f.start()
            yield f
        finally:
            f.stop()

def percentile(values,p):
    ordered=sorted(values)
    return round(ordered[max(0,math.ceil(p*len(ordered))-1)],3)

def bench(requests, concurrency):
    with fixture() as f:
        keys=f.keys() # Co-created local fixture only; production pin must be independent.
        token=f.grant("load",requests,["crm.read"])
        def read(i):
            start=time.perf_counter_ns()
            code,b=f.invoke(token,"crm.read","load-"+str(i))
            elapsed=(time.perf_counter_ns()-start)/1e6
            return elapsed,code==200 and b.get("decision")=="ALLOW" and b.get("outcome_receipt",{}).get("body",{}).get("outcome")=="SUCCEEDED"
        start=time.monotonic()
        with futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            results=list(pool.map(read,range(requests)))
        wall=time.monotonic()-start
        timings=[x[0] for x in results]
        check(all(x[1] for x in results),"Unexpected non-success load result")
        receipts=f.receipts("load")
        check(len(receipts)==requests*2,"Unexpected receipt count")
        verify_chain(receipts,keys,principal="load")
        code,over=f.invoke(token,"crm.read","budget-check")
        check(code==200 and over.get("decision")=="DENY" and over["receipt"]["body"]["reason"]=="DENIED_BUDGET","Budget boundary failed")
        return {"mode":"local read-only synthetic workload","requests":requests,"concurrency":concurrency,
                "successes":requests,"elapsed_s":round(wall,3),"decisions_per_s":round(requests/wall,2),
                "latency_ms":{"p50":percentile(timings,.5),"p95":percentile(timings,.95),"p99":percentile(timings,.99)},
                "verified_receipts_before_budget_check":len(receipts),"budget_boundary":"DENY",
                "limitations":"One node, fresh SQLite fixture, new loopback connection per request. Verification excluded from measured interval. Not a throughput/SLA qualification."}

def crash(delay):
    with fixture() as f:
        keys=f.keys()
        token=f.grant("crash",6,["crm.read","crm.delete"])
        code,hold=f.invoke(token,"crm.delete","delete")
        check(code==200 and hold.get("decision")=="HOLD","Delete not held")
        prior=f.receipts("crash")
        check(len(prior)==1,"Expected one initial hold receipt")
        id_=hold["invocation_id"]
        def approve():
            return f.call("POST","/v1/approvals/"+id_,{"decision":"approve","reason":"local synthetic drill"},f.admin)
        response_observed=False
        pool=futures.ThreadPoolExecutor(max_workers=1)
        approval=pool.submit(approve)
        try:
            if delay: time.sleep(delay)
            f.stop(hard=True)
            try:
                code,b=approval.result(timeout=15)
                response_observed=code==200 and b.get("decision")=="APPROVE"
            except (OSError,http.client.HTTPException,ValueError): pass
        finally:
            pool.shutdown(wait=True,cancel_futures=True)
        f.start()
        check(f.keys()==keys,"Signing identity changed after restart")
        existing=f.receipts("crash")
        verify_chain(existing,keys,principal="crash",trusted_head=prior[-1]["receipt_id"],trusted_sequence=1)
        code,status=f.call("GET","/v1/approvals/"+id_,token=f.admin)
        check(code==200,"Missing invocation after restart")
        observed=status["response"]["decision"]
        if observed=="HOLD":
            # Fresh synthetic approval after observing persisted state, not blind retry.
            code,result=approve()
            check(code==200 and result["decision"]=="APPROVE","Persisted hold could not resolve")
        elif observed=="APPROVE":
            result=status["response"]
        else:
            raise RuntimeError("Unexpected post-restart approval status")
        code,dup=approve()
        check(code==200 and dup==result,"Duplicate approval altered terminal response")
        code,read=f.invoke(token,"crm.read","read-after")
        check(code==200 and read.get("result",{}).get("found") is False,"Deletion result not persisted")
        code,denied=f.invoke(token,"crm.read","must-deny")
        check(code==200 and denied["decision"]=="DENY","Budget duplicate/overspend guard failed")
        receipts=f.receipts("crash")
        verify_chain(receipts,keys,principal="crash",trusted_head=prior[-1]["receipt_id"],trusted_sequence=1)
        outcomes=[r for r in receipts if r["body"]["tool"]=="crm.delete" and r["body"]["decision"]=="OUTCOME"]
        check(len(outcomes)==1 and outcomes[0]["body"]["outcome"]=="SUCCEEDED","Unexpected duplicate local effect outcomes")
        return {"mode":"local approval-request/process-kill race","sleep_before_kill_ms":int(delay*1000),
                "approval_response_observed_before_restart":response_observed,"persisted_state_after_restart":observed,
                "delete_outcomes":len(outcomes),"verified_receipts":len(receipts),
                "status":"PASS","limitations":"Client-side timing race only; no deterministic injection inside DB transaction, no remote tool effects."}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=["load","crash","both"])
    p.add_argument("--requests",type=int,default=100)
    p.add_argument("--concurrency",type=int,default=8)
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    if not 1<=a.requests<=500 or not 1<=a.concurrency<=32: p.error("requests 1–500; concurrency 1–32")
    report={"profile":"local-only","python":platform.python_version(),"platform":platform.system(),"node":subprocess.check_output(["node","--version"],text=True).strip(),"results":[]}
    if a.mode in ("load","both"):report["results"].append(bench(a.requests,a.concurrency))
    if a.mode in ("crash","both"):
        for delay in (.001,.015): report["results"].append(crash(delay))
    output=json.dumps(report,indent=2)
    print(output)
    if a.output:
        # Non-overwriting output; reports contain no secrets.
        with a.output.open("x",encoding="utf-8") as fp: fp.write(output+"\n")
    return 0
if __name__=="__main__":sys.exit(main())
