"""OAAP reference profile checks. A higher unimplemented level fails closed."""
import argparse
import copy
import json
import sys
import time
from pathlib import Path
from .client import launch, utc_after
from .verify import digest, jcs, verify_receipt, verify_chain, verify_checkpoint

class Report:
    def __init__(self):
        self.results=[]
    def check(self, key, name, f):
        try:
            f()
            self.results.append({"id":key,"name":name,"status":"PASS"})
        except Exception as e:
            self.results.append({"id":key,"name":name,"status":"FAIL","detail":f"{type(e).__name__}: {e}"[:500]})
    def gap(self,key,name):
        self.results.append({"id":key,"name":name,"status":"NOT_IMPLEMENTED"})
    def write(self, output=None):
        for r in self.results:
            print(f"{r['id']:4}  {r['status']:15} {r['name']}"+(" — "+r["detail"] if "detail" in r else ""))
        summary={status:sum(r["status"]==status for r in self.results) for status in ("PASS","FAIL","NOT_IMPLEMENTED")}
        print("\n"+json.dumps(summary))
        if output:
            Path(output).write_text(json.dumps({"profile":"oaap-reference-0.1","results":self.results,"summary":summary},indent=2)+"\n")
        return summary

def success(result):
    code, body=result
    assert 200<=code<300,(code,body)
    return body

def decision(result, expected):
    code, body=result
    assert body.get("decision")==expected or body.get("receipt",{}).get("body",{}).get("decision")==expected,(code,body)
    return body

def expect_rejected(result):
    code,body=result
    assert code>=400 or body.get("decision") in ("DENY","EXPIRE"),(code,body)

def run_reference(report, http):
    # In fixture mode only, bootstrap pin from the co-created gateway. Production trust must be out of band.
    key_response=success(http.call("GET","/v1/keys"))
    keys={k["kid"]:k for k in key_response["keys"]}
    assert keys
    def grant(p, **opts): return success(http.grant(p,**opts))
    def invoke(g,tool,key,**opts): return http.invoke(g["token"],tool,key,**opts)
    def receipt_check(body,p,tool,args,key):
        rec=body["receipt"]
        b=verify_receipt(rec,keys)
        assert b["principal"]==p and b["tool"]==tool and b["argument_digest"]==digest(args) and b["idempotency_key"]==key,b
        expected_action={"tool":tool,"data_scope":"demo","arguments":args,"idempotency_key":key,"correlation_id":key,"dry_run":False}
        assert b["data_scope"]=="demo" and b["dry_run"] is False and b["action_digest"]==digest(expected_action),b
        return rec
    def check_manifest():
        m=success(http.call("GET","/v1/manifest"))
        assert m["version"]=="oaap/0.1"
        caps={c["tool"]:c for c in m["capabilities"]}
        assert caps["crm.delete"]["approval_required"] and caps["crm.read"]["cost_minor"]==1,caps
    report.check("C1","Canonical Unicode key ordering and integer limits",lambda: assert_canonical())
    report.check("C2","Declare manifest contains typed capabilities",check_manifest)
    report.check("C3","Unauthenticated grant rejected",lambda: expect_rejected(http.call("POST","/v1/grants",{"principal":"unauthorized"})))
    def basic():
        g=grant("c4")
        b=decision(invoke(g,"crm.read","read-c4"),"ALLOW")
        receipt_check(b,"c4","crm.read",{"record_id":"demo-1"},"read-c4")
    report.check("C4","Authorized read returns a signed receipt",basic)
    def scope():
        g=grant("c5",tools=["crm.read"])
        b=decision(invoke(g,"crm.delete","deny-c5"),"DENY")
        receipt_check(b,"c5","crm.delete",{"record_id":"demo-1"},"deny-c5")
        decision(invoke(g,"crm.read","scope-c5",scope="other"),"DENY")
    report.check("C5","Tool and data-scope violations denied",scope)
    def forged():
        g=grant("c6")
        parts=g["token"].split(".")
        last=parts[2]
        # Change first signature character, so this is not merely another spelling of same signature.
        parts[2]=("A" if last[0]!="A" else "B")+last[1:]
        expect_rejected(http.invoke(".".join(parts),"crm.read","forged-c6"))
    report.check("C6","Forged delegation token is rejected",forged)
    def budget():
        g=grant("c7",budget=1)
        decision(invoke(g,"crm.read","first-c7"),"ALLOW")
        b=decision(invoke(g,"crm.read","second-c7"),"DENY")
        assert "BUDGET" in b["receipt"]["body"]["reason"],b
    report.check("C7","Budget hard stop",budget)
    def idem():
        g=grant("c8",budget=1)
        x=decision(invoke(g,"crm.read","same-c8"),"ALLOW")
        y=decision(invoke(g,"crm.read","same-c8"),"ALLOW")
        assert x["receipt"]["receipt_id"]==y["receipt"]["receipt_id"]
        expect_rejected(invoke(g,"crm.read","same-c8",record="demo-2"))
        decision(invoke(g,"crm.read","extra-c8"),"DENY")
    report.check("C8","Idempotency replay and conflict",idem)
    def hold():
        g=grant("c9")
        b=decision(invoke(g,"crm.delete","hold-c9",record="demo-2"),"HOLD")
        assert not b.get("outcome_receipt")
        expect_rejected(http.approve(b["invocation_id"],token=g["token"]))
        decision(http.approve(b["invocation_id"],decision="deny"),"DENY")
    report.check("C9","Human gate and separation from agent credential",hold)
    def expired():
        g=grant("c10",expiry=2)
        time.sleep(2.1)
        expect_rejected(invoke(g,"crm.read","expired-c10"))
    report.check("C10","Expired grant denied",expired)
    def revoke():
        g=grant("c11")
        success(http.revoke(g["grant_id"]))
        expect_rejected(invoke(g,"crm.read","revoked-c11"))
    report.check("C11","Revocation applied to subsequent invocations",revoke)
    def attenuation():
        g=grant("c12",agent="parent-agent",tools=["crm.read"],budget=6)
        expect_rejected(http.grant("c12",agent="child-agent",tools=["crm.delete"],budget=5,parent=g["grant_id"]))
        expect_rejected(http.grant("c12",agent="child-agent",tools=["crm.read"],budget=7,parent=g["grant_id"],expiry=30))
        c=grant("c12",agent="child-agent",tools=["crm.read"],budget=1,parent=g["grant_id"],expiry=30)
        decision(invoke(c,"crm.read","child-read-c12"),"ALLOW")
        success(http.revoke(g["grant_id"]))
        expect_rejected(invoke(c,"crm.read","child-after-revoke"))
    report.check("C12","Delegation attenuation and ancestor revocation",attenuation)
    def expired_hold():
        g=grant("c13")
        b=decision(invoke(g,"crm.delete","hold-c13",record="demo-3"),"HOLD")
        time.sleep(3.0)
        result=http.approve(b["invocation_id"])
        assert result[0]>=400 or result[1].get("decision") in ("DENY","EXPIRE"),result
    report.check("C13","Approval timeout does not execute",expired_hold)
    def dry():
        g=grant("c14",budget=1)
        b=invoke(g,"crm.read","dry-c14",dry_run=True)
        body=decision(b,"ALLOW")
        # Simulation may be expressed on outcome receipt or as a status field, but must not spend.
        assert body.get("outcome_receipt",{}).get("body",{}).get("outcome")=="SIMULATED" or body.get("outcome")=="SIMULATED" or body.get("dry_run") is True,body
        decision(invoke(g,"crm.read","real-c14"),"ALLOW")
    report.check("C14","Dry run produces simulation evidence and does not consume spend",dry)
    def tamper():
        g=grant("c15")
        rec=decision(invoke(g,"crm.read","tamper-c15"),"ALLOW")["receipt"]
        modified=copy.deepcopy(rec)
        modified["body"]["tool"]="crm.delete"
        rejected=False
        try: verify_receipt(modified,keys)
        except Exception: rejected=True
        assert rejected
    report.check("C15","Tampered receipt rejected offline",tamper)
    def chain():
        g=grant("c16")
        decision(invoke(g,"crm.read","chain-one"),"ALLOW")
        decision(invoke(g,"crm.read","chain-two"),"ALLOW")
        rs=http.receipts("c16")
        assert len(rs)>=2
        head=verify_chain(rs,keys,principal="c16")
        assert head
        for subset in [rs[:1]+rs[2:],rs[:-1]]:
            failed=False
            try: verify_chain(subset,keys,principal="c16",trusted_head=head,trusted_sequence=len(rs))
            except ValueError: failed=True
            assert failed
    report.check("C16","Sequence and externally retained checkpoint detect gaps/truncation",chain)
    def destructive_approval():
        g=grant("c17")
        held=decision(invoke(g,"crm.delete","approve-c17",record="demo-1"),"HOLD")
        approved=success(http.approve(held["invocation_id"]))
        assert approved.get("decision") in ("APPROVE","ALLOW") or approved.get("receipt",{}).get("body",{}).get("decision")=="APPROVE",approved
        out=approved.get("outcome_receipt")
        assert out and verify_receipt(out,keys).get("outcome")=="SUCCEEDED",approved
        replay=http.approve(held["invocation_id"])
        # Either same outcome or an explicit rejection, but never another successful execution.
        if replay[0]<400 and replay[1].get("outcome_receipt"):
            assert replay[1]["outcome_receipt"]["receipt_id"]==out["receipt_id"]
    report.check("C17","Approval releases exact held action once, with outcome evidence",destructive_approval)
    def revoke_hold():
        g=grant("c18")
        b=decision(invoke(g,"crm.delete","revoke-hold-c18",record="demo-3"),"HOLD")
        success(http.revoke(g["grant_id"]))
        expect_rejected(http.approve(b["invocation_id"]))
    report.check("C18","Revocation invalidates held approval",revoke_hold)
    def isolation():
        g=grant("c19",budget=1)
        expect_rejected(http.call("GET","/v1/receipts?principal=c17",token=g["token"]))
        expect_rejected(http.call("POST","/v1/revoke",{"grant_id":g["grant_id"]},g["token"]))
    report.check("C19","Agent cannot exercise admin audit/control privileges",isolation)
    def concurrent_budget():
        from concurrent.futures import ThreadPoolExecutor
        g=grant("c21",tools=["crm.read"],budget=2)
        with ThreadPoolExecutor(max_workers=6) as pool:
            values=list(pool.map(lambda i:invoke(g,"crm.read","race-c21-"+str(i)),range(6)))
        receipts=[verify_receipt(b["receipt"],keys) for _,b in values]
        assert sum(b["decision"]=="ALLOW" for b in receipts)==2,receipts
        assert sum(b["reason"]=="DENIED_BUDGET" for b in receipts)==4,receipts
        verify_chain(http.receipts("c21"),keys,principal="c21")
    report.check("C21","Concurrent requests cannot overdraw grant budget",concurrent_budget)
    def effect_state():
        g=grant("c22",tools=["crm.read"],budget=2)
        missing=decision(invoke(g,"crm.read","deleted-c22",record="demo-1"),"ALLOW")
        assert missing.get("result",{}).get("found") is False,missing
        remaining=decision(invoke(g,"crm.read","retained-c22",record="demo-2"),"ALLOW")
        assert remaining.get("result",{}).get("name"),remaining
    report.check("C22","Verified actual synthetic record state after approve and deny",effect_state)
    def checkpoint():
        c=success(http.call("GET","/v1/checkpoints?principal=c16",token=http.admin))
        body=verify_checkpoint(c,keys,principal="c16")
        rs=http.receipts("c16")
        assert body["sequence"]==len(rs)
        verify_chain(rs,keys,principal="c16",trusted_head=body["head_receipt_id"],trusted_sequence=body["sequence"])
        corrupted=copy.deepcopy(c); corrupted["body"]["sequence"]-=1
        try: verify_checkpoint(corrupted,keys,principal="c16")
        except ValueError: pass
        else: raise AssertionError("modified checkpoint accepted")
        try: verify_chain(rs[:-1],keys,principal="c16",trusted_head=body["head_receipt_id"],trusted_sequence=body["sequence"])
        except ValueError: pass
        else: raise AssertionError("checkpoint truncation accepted")
    report.check("C23","Signed head checkpoint verifies independently and detects truncation",checkpoint)
    # The reference fixture does not claim independently anchored Merkle distribution or multi-node propagation.
    report.gap("C20","Independent principal delivery/checkpoint service, multi-node revocation and distributed crash recovery")

def assert_canonical():
    assert jcs({"\U0001f600":1,"\uffff":2,"a":-1})=='{"a":-1,"😀":1,"￿":2}'
    assert digest({"b":2,"a":1})==digest({"a":1,"b":2})
    for val in [2**53, float("nan"), 1.5, "\ud800"]:
        try:
            jcs(val)
        except (ValueError, UnicodeError):
            continue
        raise AssertionError("invalid canonicalization input accepted")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--level",choices=["reference","L1","L2","L3"],default="reference",help="L1–L3 remain non-certified draft profiles; L3 fails until every gate is implemented")
    ap.add_argument("--output")
    args=ap.parse_args()
    report=Report()
    try:
        with launch() as http:
            run_reference(report,http)
    except Exception as e:
        report.results.append({"id":"SETUP","name":"Gateway setup","status":"FAIL","detail":str(e)[:500]})
    summary=report.write(args.output)
    if args.level!="reference":
        print("Formal "+args.level+" conformance not asserted; this runner checks the local reference profile only.")
        return 1
    return int(summary["FAIL"]>0 or summary["PASS"]<22)
if __name__=="__main__":
    sys.exit(main())
