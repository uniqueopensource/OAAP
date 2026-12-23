import asyncio
import copy
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from oaap_sdk import (canonicalize, digest, verify_receipt, verify_chain, verify_checkpoint, verify_action, Checkpoint,
                      OAAPError, AgentClient, AdminClient, AsyncAgentClient,
                      Invocation, GrantRequest, _json)

F = json.loads((Path(__file__).resolve().parents[2] / "fixtures/receipt-vectors.json").read_text())
KEYS = {F["key"]["kid"]: F["key"]}


class Verification(unittest.TestCase):
    def test_parity(self):
        self.assertEqual(canonicalize(F["arguments"]).decode(), F["arguments_canonical"])
        self.assertEqual(digest(F["arguments"]), F["arguments_digest"])
        for r in F["receipts"]:
            self.assertEqual(verify_receipt(r, F["key"]).model_dump(exclude_unset=True), r)
        self.assertEqual(verify_chain(F["receipts"], KEYS, Checkpoint(**F["start"]), Checkpoint(**F["head"])).model_dump(), F["head"])
        self.assertEqual(verify_checkpoint(F["checkpoint"],F["key"]).model_dump(),F["head"])
        self.assertEqual(verify_action(F["receipts"][0],F["key"],Invocation(**F["invocation"])).receipt_id,F["receipts"][0]["receipt_id"])
        with self.assertRaises(OAAPError):
            verify_action(F["receipts"][0],F["key"],Invocation(**{**F["invocation"],"data_scope":"other"}))
        with self.assertRaises(OAAPError):
            verify_checkpoint({**F["checkpoint"],"body":{**F["checkpoint"]["body"],"sequence":1}},F["key"])

    def test_unicode_and_integer(self):
        for invalid in (1.5, float("inf"), 2**53, "\ud800", {"\udfff": "x"}, object(), {1: "x"}):
            with self.subTest(invalid=repr(invalid)), self.assertRaises((ValueError, TypeError)):
                canonicalize(invalid)
        self.assertEqual(canonicalize({"\ue000":"x","𐀀":"y"}).decode(), '{"𐀀":"y","":"x"}')
        cycle={}; cycle["self"] = cycle
        with self.assertRaises(ValueError):
            canonicalize(cycle)

    def test_strict_wire(self):
        for raw in [b'{"a":1,"a":2}',b'{"a":1,"\\u0061":2}',b'[1.5]',b'[1.0]',b'[9007199254740993]',b'[01]',b'[1e0]',b'"\\ud800"']:
            with self.subTest(raw=raw),self.assertRaises((TypeError,ValueError)):
                _json(raw)
        self.assertEqual(_json(b'{"a":[1,true,null,"ok"]}'),{"a":[1,True,None,"ok"]})

    def test_tampering(self):
        r=copy.deepcopy(F["receipts"][0]);r["body"]["tool"]="crm.delete"
        with self.assertRaises(OAAPError): verify_receipt(r,F["key"])
        r["receipt_id"]=digest(r["body"])
        with self.assertRaises(OAAPError): verify_receipt(r,F["key"])
        with self.assertRaises(OAAPError): verify_receipt(F["receipts"][0],{**F["key"],"kid":"wrong"})
        with self.assertRaises(OAAPError): verify_receipt(F["receipts"][0],{**F["key"],"d":"secret"})
        with self.assertRaises(OAAPError): verify_receipt({**F["receipts"][0],"signature":F["receipts"][0]["signature"]+"="},F["key"])

    def test_chain(self):
        start=Checkpoint(**F["start"]);head=Checkpoint(**F["head"])
        for bad in [F["receipts"][:1], F["receipts"][1:], F["receipts"][::-1], [F["receipts"][0]]*2]:
            with self.assertRaises(OAAPError):
                verify_chain(bad,KEYS,start,head)


class Transport(unittest.TestCase):
    def setUp(self):
        self.logs=[]
        outer=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def reply(self):
                size=int(self.headers.get("Content-Length","0"))
                raw=self.rfile.read(size)
                outer.logs.append((self.path,self.headers.get("Authorization"),json.loads(raw) if raw else None))
                status=200
                if self.path=="/v1/manifest": data={"version":"oaap/0.1","capabilities":[]}
                elif self.path=="/v1/grants": data={"grant_id":"g","token":"agent-token"}
                elif self.path=="/v1/invoke" and json.loads(raw).get("tool")=="redirect-test":
                    self.send_response(307);self.send_header("Location","/capture");self.send_header("Content-Length","0");self.end_headers();return
                elif self.path=="/v1/invoke": data={"invocation_id":"i","decision":"ALLOW","receipt":F["receipts"][0]}
                elif self.path=="/v1/approvals/a%2Fb": data={"invocation_id":"i","decision":"ALLOW","receipt":F["receipts"][0]}
                elif self.path=="/v1/revoke": status=403;data={"error":{"code":"REVOKED"}}
                else: data={"receipts":F["receipts"]}
                payload=json.dumps(data).encode();self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload)
            do_GET=reply
            do_POST=reply
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.base=f"http://127.0.0.1:{self.server.server_port}"
        self.args=Invocation(tool="crm.read",data_scope="demo",arguments={"record_id":"1"},idempotency_key="k",correlation_id="c")

    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join()

    def test_clients(self):
        a=AgentClient(self.base,"agent-token");admin=AdminClient(self.base,"admin-token")
        self.assertFalse(hasattr(a,"grant"))
        self.assertEqual(a.manifest().version,"oaap/0.1")
        self.assertEqual(a.invoke(self.args).decision,"ALLOW")
        admin.grant(GrantRequest(principal="p",agent="a",tools=["crm.read"],data_scopes=["demo"],expires_at="2027-01-01T00:00:00Z",budget_minor=2,currency="USD"))
        admin.approve("a/b","deny","no")
        with self.assertRaises(OAAPError) as ctx:
            admin.revoke("g")
        self.assertEqual(ctx.exception.code,"REVOKED")
        self.assertIsNone(self.logs[0][1]);self.assertEqual(self.logs[1][1],"Bearer agent-token");self.assertEqual(self.logs[2][1],"Bearer admin-token")
        self.assertEqual(self.logs[1][2],self.args.model_dump(exclude_none=True))
        with self.assertRaises(ValueError): AgentClient("http://example.org","token")

    def test_no_redirect(self):
        a=AgentClient(self.base,"secret")
        req=Invocation(tool="redirect-test",data_scope="demo",arguments={},idempotency_key="k",correlation_id="c")
        with self.assertRaises(OAAPError) as ctx:
            a.invoke(req)
        self.assertEqual(ctx.exception.status,307)
        self.assertEqual([x[0] for x in self.logs],["/v1/invoke"])

    def test_async(self):
        async def exercise():
            a=AsyncAgentClient(self.base,"token")
            self.assertEqual((await a.manifest()).version,"oaap/0.1")
            self.assertEqual((await a.invoke(self.args)).decision,"ALLOW")
        asyncio.run(exercise())


if __name__ == "__main__":
    unittest.main()
