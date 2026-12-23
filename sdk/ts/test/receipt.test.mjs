import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { canonicalize, parseJson, digest, verifyReceipt, verifyChain, verifyAction, verifyCheckpoint, AgentClient, AdminClient, OAAPError } from "../dist/index.js";
const fixture=JSON.parse(readFileSync(new URL("../../fixtures/receipt-vectors.json",import.meta.url),"utf8"));
const keys=new Map([[fixture.key.kid,fixture.key]]);
test("Python-generated JCS and Ed25519 receipts verify in JS",()=>{
  assert.equal(canonicalize(fixture.arguments),fixture.arguments_canonical);
  assert.equal(digest(fixture.arguments),fixture.arguments_digest);
  for(const receipt of fixture.receipts) assert.deepEqual(verifyReceipt(receipt,fixture.key),receipt);
  assert.deepEqual(verifyChain(fixture.receipts,keys,fixture.start,fixture.head),fixture.head);
  assert.deepEqual(verifyCheckpoint(fixture.checkpoint,fixture.key),fixture.head);
  assert.deepEqual(verifyAction(fixture.receipts[0],fixture.key,fixture.invocation),fixture.receipts[0]);
  assert.throws(()=>verifyAction(fixture.receipts[0],fixture.key,{...fixture.invocation,data_scope:"other"}),OAAPError);
  assert.throws(()=>verifyCheckpoint({...fixture.checkpoint,body:{...fixture.checkpoint.body,sequence:1}},fixture.key),OAAPError);

});
test("malformed values, noncanonical numbers and UTF-16 order",()=>{
  for(const value of [1.5,Infinity,9007199254740992,"\ud800",{"\udfff":"x"},new Date(),[,,],{x:undefined}]) assert.throws(()=>canonicalize(value));
  assert.equal(canonicalize(-0),"0");
  assert.equal(canonicalize({"\ue000":"x","𐀀":"y"}),'{"𐀀":"y","":"x"}');
  const cycle={};cycle.self=cycle;assert.throws(()=>canonicalize(cycle));
});
test("wire parser rejects duplicate keys, unpaired Unicode, unsafe/fractional/invalid numeric forms",()=>{
  for(const raw of ['{"a":1,"a":2}','{"a":1,"\u0061":2}','[1.5]','[1.0]','[9007199254740993]','[01]','[1e0]','"\ud800"','[true,]']) assert.throws(()=>parseJson(raw));
  assert.deepEqual(parseJson(' {"a": [1,true,null,"ok"]} '),{a:[1,true,null,"ok"]});
  assert.equal(Object.getPrototypeOf(parseJson('{"__proto__":{"bad":true}}')),Object.prototype);
});
test("digest tampering, wrong signature and wrong key ID rejected",()=>{
  let r=structuredClone(fixture.receipts[0]);r.body.tool="crm.delete";
  assert.throws(()=>verifyReceipt(r,fixture.key),OAAPError);
  r.receipt_id=digest(r.body);assert.throws(()=>verifyReceipt(r,fixture.key),OAAPError);
  assert.throws(()=>verifyReceipt(fixture.receipts[0],{...fixture.key,kid:"other"}),OAAPError);
  assert.throws(()=>verifyReceipt({...fixture.receipts[0],signature:fixture.receipts[0].signature+"="},fixture.key),OAAPError);
});
test("checkpoint mismatch detects missing tail, gaps, reordered or replayed records",()=>{
  assert.throws(()=>verifyChain(fixture.receipts.slice(0,1),keys,fixture.start,fixture.head),OAAPError);
  assert.throws(()=>verifyChain(fixture.receipts.slice(1),keys,fixture.start),OAAPError);
  assert.throws(()=>verifyChain([...fixture.receipts].reverse(),keys,fixture.start),OAAPError);
  assert.throws(()=>verifyChain([fixture.receipts[0],fixture.receipts[0]],keys,fixture.start),OAAPError);
});
test("HTTP transport and separate admin/agent operations", async t=>{
  const logs=[];
  const server=createServer(async(req,res)=>{
    const parts=[];for await(const chunk of req) parts.push(chunk);
    logs.push({path:req.url,auth:req.headers.authorization,body:parts.length?JSON.parse(Buffer.concat(parts)):undefined});
    res.setHeader("Content-Type","application/json");
    if(req.url==="/v1/manifest") res.end(JSON.stringify({version:"oaap/0.1",capabilities:[]}));
    else if(req.url==="/v1/grants") res.end(JSON.stringify({grant_id:"g",token:"agent-token"}));
    else if(req.url==="/v1/invoke") res.end(JSON.stringify({invocation_id:"i",decision:"ALLOW",receipt:fixture.receipts[0]}));
    else if(req.url==="/v1/approvals/a%2Fb") res.end(JSON.stringify({invocation_id:"i",decision:"ALLOW",receipt:fixture.receipts[0]}));
    else if(req.url==="/v1/revoke") {res.statusCode=403;res.end(JSON.stringify({error:{code:"REVOKED"}}));}
    else res.end(JSON.stringify({receipts:fixture.receipts}));
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));t.after(()=>server.close());
  const base="http://127.0.0.1:"+server.address().port;
  const a=new AgentClient(base,"agent-token"), admin=new AdminClient(base,"admin-token");
  assert.equal(a.grant,undefined);
  await a.manifest();
  const inpt={tool:"crm.read",data_scope:"demo",arguments:{record_id:"1"},idempotency_key:"k",correlation_id:"c"};
  const result=await a.invoke(inpt);assert.equal(result.decision,"ALLOW");
  await admin.grant({principal:"p",agent:"a",tools:["crm.read"],data_scopes:["demo"],expires_at:"2027-01-01T00:00:00Z",budget_minor:2,currency:"USD"});
  await admin.approve("a/b","deny","no");
  await assert.rejects(admin.revoke("g"),e=>e.code==="REVOKED"&&e.status===403);
  assert.equal(logs[0].auth,undefined);assert.equal(logs[1].auth,"Bearer agent-token");assert.equal(logs[2].auth,"Bearer admin-token");assert.deepEqual(logs[1].body,inpt);
  assert.throws(()=>new AgentClient("http://example.org","token"));
});
test("redirect cannot forward agent credential",async t=>{
  let received=false;
  const server=createServer((req,res)=>{
    if(req.url==="/v1/invoke"){res.statusCode=307;res.setHeader("Location","/capture");res.end();}
    else {received=true;res.end("{}");}
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));t.after(()=>server.close());
  const client=new AgentClient("http://127.0.0.1:"+server.address().port,"token");
  await assert.rejects(client.invoke({tool:"x",data_scope:"s",arguments:{},idempotency_key:"k",correlation_id:"c"}),e=>e.code==="TRANSPORT_ERROR");
  assert.equal(received,false);
});
