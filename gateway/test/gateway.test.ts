import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {createGateway} from '../src/server.ts';
import {canonical,digest,verifyReceipt,verifyCheckpoint} from '../src/protocol.ts';

const ADMIN='test-only-not-a-real-secret-00000000000000';
const base=Date.parse('2026-01-01T00:00:00Z');
const auth=(token:string)=>({authorization:'Bearer '+token});
const req=(tool:string,idempotency_key:string,record_id='demo-1',dry_run=false)=>({tool,data_scope:'demo',arguments:{record_id},idempotency_key,correlation_id:'correlation-'+idempotency_key,dry_run});
type Gateway=ReturnType<typeof createGateway>;
const grant=(g:Gateway, now:number, opts:Record<string,unknown>={})=>g.app.inject({method:'POST',url:'/v1/grants',headers:auth(ADMIN),payload:{principal:'person',agent:'agent',tools:['crm.read','crm.delete'],data_scopes:['demo'],expires_at:new Date(now+600000).toISOString(),budget_minor:100,currency:'USD',...opts}});
async function mint(g:Gateway, now=base, opts:Record<string,unknown>={}) { const r=await grant(g,now,opts); assert.equal(r.statusCode,201,r.body); return r.json(); }
async function invoke(g:Gateway,token:string,payload:Record<string,unknown>) {return g.app.inject({method:'POST',url:'/v1/invoke',headers:auth(token),payload});}
async function approval(g:Gateway,id:string,decision='approve',token=ADMIN) {return g.app.inject({method:'POST',url:'/v1/approvals/'+id,headers:auth(token),payload:{decision,reason:'Reviewed mock record'}});}
const create=(options:Partial<Parameters<typeof createGateway>[0]>={})=>createGateway({adminToken:ADMIN,path:':memory:',approver:'local-admin',holdMs:1000,now:()=>base,...options});
async function receipts(g:Gateway) {return (await g.app.inject({method:'GET',url:'/v1/receipts?principal=person',headers:auth(ADMIN)})).json().receipts;}
test('manifest, credential separation, grant and offline receipts',async t=>{
 const g=create();t.after(()=>g.app.close());
 assert.equal((await g.app.inject('/v1/manifest')).json().capabilities.length,2);
 const a=await g.app.inject({method:'POST',url:'/v1/grants',payload:{}});assert.equal(a.statusCode,401);
 const issued=await mint(g);
 assert.equal((await g.app.inject({method:'GET',url:'/v1/receipts?principal=person',headers:auth(issued.token)})).statusCode,401);
 const r=await invoke(g,issued.token,req('crm.read','read1'));assert.equal(r.statusCode,200,r.body);
 const result=r.json();assert.equal(result.decision,'ALLOW');
 assert.equal(result.result.record_id,'demo-1');
 assert.equal(result.outcome_receipt.body.result_digest,digest(result.result));
 const key=(await g.app.inject('/v1/keys')).json().keys[0];
 assert.equal(key.d,undefined);
 assert.ok(verifyReceipt(result.receipt,key));assert.ok(verifyReceipt(result.outcome_receipt,key));
 assert.equal(result.outcome_receipt.body.previous_receipt_id,result.receipt.receipt_id);
 assert.equal(result.outcome_receipt.body.sequence,2);
 assert.equal(result.receipt.body.argument_digest,digest({record_id:'demo-1'}));
 assert.equal(result.receipt.body.action_digest,digest(req('crm.read','read1')));
 assert.equal(result.receipt.body.data_scope,'demo');
 assert.equal(result.receipt.body.dry_run,false);
 assert.equal(verifyReceipt({...result.receipt,body:{...result.receipt.body,decision:'DENY'}},key),false);
});
test('hold, human-only approval, repeated approve exactly once',async t=>{
 const g=create();t.after(()=>g.app.close());
 const issued=await mint(g);const payload=req('crm.delete','delete1');
 const held=(await invoke(g,issued.token,payload)).json();
 assert.equal(held.decision,'HOLD');assert.equal(held.result,undefined);
 assert.equal((await approval(g,held.invocation_id,'approve',issued.token)).statusCode,401);
 const details=(await g.app.inject({method:'GET',url:'/v1/approvals/'+held.invocation_id,headers:auth(ADMIN)})).json();
 assert.equal(details.request.arguments.record_id,'demo-1');
 assert.equal((await invoke(g,issued.token,req('crm.read','precheck'))).json().result.record_id,'demo-1');
 const done=(await approval(g,held.invocation_id)).json();
 assert.equal(done.decision,'APPROVE'); assert.equal(done.result.deleted,true);
 assert.equal(done.receipt.body.approver,'local-admin');
 assert.equal(done.receipt.body.approval_reason_digest,digest('Reviewed mock record'));
 assert.deepEqual((await approval(g,held.invocation_id)).json(),done);
 assert.deepEqual((await invoke(g,issued.token,payload)).json(),done);
 assert.deepEqual((await invoke(g,issued.token,req('crm.read','postcheck'))).json().result,{record_id:'demo-1',found:false});
});
test('budget exhaustion and duplicate races do not spend twice',async t=>{
 const g=create();t.after(()=>g.app.close());
 const issued=await mint(g,base,{budget_minor:1});
 const data=req('crm.read','concurrent');
 const results=await Promise.all(Array.from({length:12},()=>invoke(g,issued.token,data)));
 assert.ok(results.every(r=>r.statusCode===200));
 const first=results[0].json();assert.equal(first.decision,'ALLOW');
 for(const r of results) assert.deepEqual(r.json(),first);
 const rows=await receipts(g);assert.equal(rows.length,2);
 const conflict=(await invoke(g,issued.token,req('crm.read','concurrent','demo-2'))).json();
 assert.equal(conflict.receipt.body.reason,'IDEMPOTENCY_CONFLICT');
 const next=(await invoke(g,issued.token,req('crm.read','next'))).json();
 assert.equal(next.receipt.body.reason,'DENIED_BUDGET');
});
test('parent budget shared by child and siblings, widened delegation rejected',async t=>{
 const g=create();t.after(()=>g.app.close());const parent=await mint(g,base,{budget_minor:2});
 const one=await mint(g,base,{agent:'child-1',parent_grant_id:parent.grant_id,budget_minor:2,tools:['crm.read']});
 const two=await mint(g,base,{agent:'child-2',parent_grant_id:parent.grant_id,budget_minor:2,tools:['crm.read']});
 assert.equal((await grant(g,base,{agent:'grandchild',parent_grant_id:one.grant_id,budget_minor:2,tools:['crm.delete']})).json().error,'ATTENUATION_VIOLATION');
 assert.equal((await invoke(g,one.token,req('crm.read','child1'))).json().decision,'ALLOW');
 assert.equal((await invoke(g,two.token,req('crm.read','child2'))).json().decision,'ALLOW');
 assert.equal((await invoke(g,parent.token,req('crm.read','parent'))).json().receipt.body.reason,'DENIED_BUDGET');
});
test('approval re-evaluates ancestor revocation and never deletes',async t=>{
 const g=create();t.after(()=>g.app.close());const parent=await mint(g);
 const child=await mint(g,base,{agent:'child',parent_grant_id:parent.grant_id,budget_minor:10});
 const held=(await invoke(g,child.token,req('crm.delete','childdelete'))).json();
 assert.equal(held.decision,'HOLD');
 await g.app.inject({method:'POST',url:'/v1/revoke',headers:auth(ADMIN),payload:{grant_id:parent.grant_id}});
 const denied=(await approval(g,held.invocation_id)).json();
 assert.equal(denied.receipt.body.reason,'REVOKED');
 const observer=await mint(g,base,{agent:'observer'});
 assert.equal((await invoke(g,observer.token,req('crm.read','stillthere'))).json().result.record_id,'demo-1');
});
test('approval expiry and grant expiry are distinct; no stale execution',async t=>{
 let time=base;const g=create({now:()=>time});t.after(()=>g.app.close());
 const issued=await mint(g,base,{expires_at:new Date(base+3000).toISOString()});
 const held=(await invoke(g,issued.token,req('crm.delete','expire1'))).json();
 time+=1001;
 const expired=(await approval(g,held.invocation_id)).json();
 assert.equal(expired.decision,'EXPIRE');assert.equal(expired.receipt.body.reason,'APPROVAL_TIMEOUT');
 time=base+3000;
 assert.equal((await invoke(g,issued.token,req('crm.read','expire2'))).json().receipt.body.reason,'EXPIRED');
});
test('dry run does not charge or mutate; explicit deny overrides approval',async t=>{
 const g=create();t.after(()=>g.app.close());
 const issued=await mint(g,base,{budget_minor:5});
 const held=(await invoke(g,issued.token,req('crm.delete','dry','demo-1',true))).json();
 assert.equal(held.decision,'HOLD');
 const simulated=(await approval(g,held.invocation_id)).json();
 assert.equal(simulated.outcome_receipt.body.outcome,'SIMULATED');
 const real=(await invoke(g,issued.token,req('crm.delete','real'))).json();
 assert.equal((await approval(g,real.invocation_id)).json().result.deleted,true);
 const deny=create({denyTools:['crm.delete']}); t.after(()=>deny.app.close());
 const grant=await mint(deny);
 assert.equal((await invoke(deny,grant.token,req('crm.delete','blocked'))).json().receipt.body.reason,'POLICY_DENIED');
});
test('persistent keys, idempotency and records survive restart', async t=>{
 const path=mkdtempSync(join(tmpdir(),'oaap-test-')),db=join(path,'db.sqlite');
 let second:ReturnType<typeof create>|undefined;
 t.after(async()=>{await second?.app.close();rmSync(path,{recursive:true,force:true});});
 const first=create({path:db});const issue=await mint(first);
 const held=(await invoke(first,issue.token,req('crm.delete','deletepersist'))).json(); const done=(await approval(first,held.invocation_id)).json();
 const initialKey=(await first.app.inject('/v1/keys')).json().keys[0];
 await first.app.close();
 second=create({path:db});
 assert.deepEqual((await second.app.inject('/v1/keys')).json().keys[0],initialKey);
 assert.deepEqual((await invoke(second,issue.token,req('crm.delete','deletepersist'))).json(),done);
 assert.equal((await invoke(second,issue.token,req('crm.read','checkpersist'))).json().result.found,false);
 const rows=await receipts(second);
 for(let i=0;i<rows.length;i++){assert.equal(rows[i].body.sequence,i+1);assert.equal(rows[i].body.previous_receipt_id,i===0?null:rows[i-1].receipt_id); assert.ok(verifyReceipt(rows[i],initialKey));}
});
test('transaction failure rolls back receipt, tool effect and budget, permits safe retry',async t=>{
 let fail=false;const g=create({beforeCommit:()=>{if(fail)throw Error('injected transaction error');}});t.after(()=>g.app.close());
 const issued=await mint(g,base,{budget_minor:5});
 const hold=(await invoke(g,issued.token,req('crm.delete','rollback'))).json();
 fail=true;assert.equal((await approval(g,hold.invocation_id)).statusCode,503);
 fail=false;const rows=await receipts(g);assert.equal(rows.length,1);assert.equal(rows[0].body.decision,'HOLD');
 const done=(await approval(g,hold.invocation_id)).json();assert.equal(done.decision,'APPROVE');assert.equal(done.result.deleted,true);
 assert.equal((await receipts(g)).length,3);
});
test('strict input, scope, bad signatures, unsupported sender binding',async t=>{
 const g=create();t.after(()=>g.app.close());
 assert.equal((await grant(g,base,{cnf:{jkt:'test'}})).json().error,'UNSUPPORTED_CONFIRMATION');
 const issued=await mint(g,base,{tools:['crm.read']});
 assert.equal((await invoke(g,issued.token,{...req('crm.read','extra'),principal:'other'})).statusCode,400);
 assert.equal((await invoke(g,issued.token,req('crm.delete','scope'))).json().receipt.body.reason,'DENIED_SCOPE');
 assert.equal((await invoke(g,issued.token,{...req('crm.read','arg'),arguments:{record_id:'demo-1',extra:true}})).json().receipt.body.reason,'INVALID_ARGUMENTS');
 const token=issued.token.split('.');token[2]=(token[2][0]==='A'?'B':'A')+token[2].slice(1);
 assert.equal((await invoke(g,token.join('.'),req('crm.read','badjwt'))).statusCode,401);
});
test('canonicalization restricted to safe integers, UTF-16 ordering and valid Unicode',()=>{
 assert.equal(canonical({'z':3,'a':{'x':0,'m':[true,null,'é']}}),'{"a":{"m":[true,null,"é"],"x":0},"z":3}');
 assert.throws(()=>canonical({value:1.25}));assert.throws(()=>canonical({value:Infinity}));
 assert.throws(()=>canonical({value:'\uD800'}));
});

test('signed checkpoint detects a missing receipt suffix and rejects edits',async t=>{
 const g=create();t.after(()=>g.app.close());
 const empty=(await g.app.inject({method:'GET',url:'/v1/checkpoints?principal=person',headers:auth(ADMIN)})).json();
 assert.equal(empty.body.sequence,0);assert.equal(empty.body.head_receipt_id,null);
 const issued=await mint(g);
 await invoke(g,issued.token,req('crm.read','checkpoint1'));
 const checkpoint=(await g.app.inject({method:'GET',url:'/v1/checkpoints?principal=person',headers:auth(ADMIN)})).json();
 const key=(await g.app.inject('/v1/keys')).json().keys[0];
 assert.ok(verifyCheckpoint(checkpoint,key));
 assert.equal(verifyCheckpoint({...checkpoint,body:{...checkpoint.body,sequence:3}},key),false);
 const rows=await receipts(g);assert.equal(rows.length,checkpoint.body.sequence);
 assert.equal(rows.at(-1).receipt_id,checkpoint.body.head_receipt_id);
 assert.notEqual(rows.slice(0,-1).at(-1).receipt_id,checkpoint.body.head_receipt_id);
 assert.equal((await g.app.inject({method:'GET',url:'/v1/checkpoints?principal=person',headers:auth(issued.token)})).statusCode,401);
});

test('raw JSON duplicate decoded keys, unsafe numbers and reserved keys rejected',async t=>{
 const g=create();t.after(()=>g.app.close());
 const issued=await mint(g);const headers={...auth(issued.token),'content-type':'application/json'};
 const duplicate='{"tool":"crm.read","tool":"crm.delete","data_scope":"demo","arguments":{"record_id":"demo-1"},"idempotency_key":"dup","correlation_id":"c"}';
 const escaped='{"tool":"crm.read","data_scope":"demo","arguments":{"record_id":"demo-1","record_\\u0069d":"demo-2"},"idempotency_key":"esc","correlation_id":"c"}';
 const unsafen='{"tool":"crm.read","data_scope":"demo","arguments":{"record_id":9007199254740993},"idempotency_key":"unsafe","correlation_id":"c"}';
 const reserved='{"tool":"crm.read","data_scope":"demo","arguments":{"record_id":"demo-1","__proto__":{}},"idempotency_key":"reserved","correlation_id":"c"}';
 for(const payload of [duplicate,escaped,unsafen,reserved])assert.equal((await g.app.inject({method:'POST',url:'/v1/invoke',headers,payload})).statusCode,400);
 assert.equal((await receipts(g)).length,0);
});

test('restart refuses a tampered receipt even if a local operator removed immutability triggers',async t=>{
 const path=mkdtempSync(join(tmpdir(),'oaap-tamper-')),db=join(path,'db.sqlite');
 t.after(()=>rmSync(path,{recursive:true,force:true}));
 const original=create({path:db});const issued=await mint(original);
 await invoke(original,issued.token,req('crm.read','tamper'));
 await original.app.close();
 const raw=new DatabaseSync(db);
 raw.exec('DROP TRIGGER receipts_immutable_update');
 const row=raw.prepare('SELECT envelope FROM receipts WHERE sequence=1').get() as {envelope:string};
 const changed=JSON.parse(row.envelope);changed.body.decision='DENY';
 raw.prepare('UPDATE receipts SET envelope=? WHERE sequence=1').run(JSON.stringify(changed));raw.close();
 assert.throws(()=>create({path:db}),/Receipt chain failed integrity check/);
});

test('the rate limit counts every request together and a refused one does nothing',async t=>{
 const g=create({rateLimit:3});t.after(()=>g.app.close());
 const issued=await mint(g);
 assert.equal((await invoke(g,issued.token,req('crm.read','in'))).statusCode,200);
 assert.equal((await g.app.inject('/missing')).statusCode,404);
 const before=g.store.receipts('person').length;
 for(const r of [await invoke(g,issued.token,req('crm.read','over')),await invoke(g,'bad',{}),await g.app.inject('/healthz'),await g.app.inject('/missing')]){
  assert.equal(r.statusCode,429);assert.deepEqual(r.json(),{error:'RATE_LIMITED'});
  assert.ok(Number(r.headers['retry-after'])>0);assert.equal(r.headers['cache-control'],'no-store');
 }
 assert.equal(g.store.receipts('person').length,before);
});
