#!/usr/bin/env python3
"""Local-only OAAP walkthrough using a disposable fake CRM."""
import argparse
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from conformance.client import launch
from conformance.verify import verify_chain, verify_receipt

def ok(response):
    status, body=response
    if not 200<=status<300:
        raise RuntimeError(f"HTTP {status}: {body}")
    return body

def status(body):
    return body.get("decision") or body.get("receipt",{}).get("body",{}).get("decision")

def show(label, body, keys):
    receipt=body.get("receipt")
    if receipt:
        b=verify_receipt(receipt,keys)
        print(f"  {label:16} {b['decision']:8} seq={b['sequence']} receipt={receipt['receipt_id'][:16]}... [signature verified]")
    outcome=body.get("outcome_receipt")
    if outcome:
        b=verify_receipt(outcome,keys)
        print(f"  {'outcome':16} {b.get('outcome')} seq={b['sequence']} receipt={outcome['receipt_id'][:16]}...")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--auto-approve",action="store_true",help="approve the synthetic demo action automatically; never reaches a real CRM")
    ap.add_argument("--deny",action="store_true")
    args=ap.parse_args()
    if args.auto_approve and args.deny:
        ap.error("choose one decision")
    with launch(approval_ttl_ms=60000) as http:
        keys={k["kid"]:k for k in ok(http.call("GET","/v1/keys"))["keys"]}
        manifest=ok(http.call("GET","/v1/manifest"))
        print("OAAP — Open Agent Authority Protocol")
        print("Local demonstration only. No production records or real external services.\n")
        print("DECLARE:", ", ".join(c["tool"] for c in manifest["capabilities"]))
        grant=ok(http.grant("demo-principal",budget=6))
        print("GRANT:",grant["grant_id"],"budget: USD 0.06")
        read=ok(http.invoke(grant["token"],"crm.read","demo-read","demo-1"))
        show("read",read,keys)
        held=ok(http.invoke(grant["token"],"crm.delete","demo-delete","demo-1"))
        assert status(held)=="HOLD",held
        show("delete request",held,keys)
        print("\nNothing has been deleted. The approval is bound to this exact request.")
        if args.auto_approve:
            choice="yes"
            print("Synthetic approval selected using --auto-approve.")
        elif args.deny or not sys.stdin.isatty():
            choice="no"
        else:
            choice=input("Approve deletion of synthetic record demo-1 in this demo? [yes/no] ").strip().lower()
        resolved=ok(http.approve(held["invocation_id"],decision="approve" if choice=="yes" else "deny"))
        show("human decision",resolved,keys)
        print("\nAudit chain:")
        receipts=http.receipts("demo-principal")
        for r in receipts:
            b=verify_receipt(r,keys)
            print(f"  {b['sequence']:>2}  {b['decision']:8}  {b['reason']:20}  {r['receipt_id'][:16]}...")
        head=verify_chain(receipts,keys,principal="demo-principal")
        print(f"\nVerified independently: {len(receipts)} signed receipts; head {head}")
        print("The local receipt chain is tamper-evident; an independently retained head is needed to detect a missing tail.")
        print("Disposable gateway and fake CRM removed on exit.")

if __name__=="__main__":
    main()
