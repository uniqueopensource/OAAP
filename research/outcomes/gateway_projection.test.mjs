import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createGateway } from '../../gateway/src/server.ts';
import { GatewayReceiptProjection } from './gateway_projection.mjs';
const base=Date.parse('2026-12-23T00:00:00Z');
async function fixture(t){
  const dir=mkdtempSync(join(tmpdir(),'oaap-projection-'));const admin=randomBytes(32).toString('hex');let gateway;
  const options={path:join(dir,'gateway.sqlite'),adminToken:admin,approver:'synthetic-test',holdMs:60000,now:()=>base};
  const start=()=>{gateway=createGateway(options);return gateway;};start();
  t.after(async()=>{if(gateway)await gateway.app.close();rmSync(dir,{recursive:true,force:true});});
  const request=async(method,url,payload,token=admin)=>{const r=await gateway.app.inject({method,url,headers:{authorization:'Bearer '+token},...(payload?{payload}:{})});assert.ok(r.statusCode<300,method+' '+url+' '+r.statusCode);return r.json();};
  const principal='local-research-person';
  const key=(await request('GET','/v1/keys')).keys[0];
  const grant=await request('POST','/v1/grants',{principal,agent:'local-test-agent',tools:['crm.read','crm.delete'],data_scopes:['demo'],expires_at:new Date(base+180000).toISOString(),budget_minor:20,currency:'USD'});
  const action={tool:'crm.delete',data_scope:'demo',arguments:{record_id:'demo-1'},idempotency_key:'delete-fixture',correlation_id:'research-fixture',dry_run:false};
  const hold=(dry=false)=>request('POST','/v1/invoke',{...action,dry_run:dry},grant.token);
  const approve=(id,decision='approve')=>request('POST','/v1/approvals/'+id,{decision,reason:'Local synthetic fixture'});
  const snapshot=async()=>({receipts:(await request('GET','/v1/receipts?principal='+principal)).receipts,checkpoint:await request('GET','/v1/checkpoints?principal='+principal)});
  const open=()=>new GatewayReceiptProjection(join(dir,'observer.sqlite'),{principal,pinnedKey:key});
  const restart=async()=>{await gateway.app.close();gateway=null;start();};
  return {dir,key,principal,hold,approve,snapshot,open,restart};
}
test('actual gateway HOLD is independently retained; approval after both restarts resolves exactly once',async t=>{
  const f=await fixture(t);const h=await f.hold();assert.equal(h.decision,'HOLD');
  let observer=f.open();const pending=await f.snapshot(); const p=observer.ingest(pending.receipts,pending.checkpoint);assert.equal(p.sequence,1);assert.equal(p.operations[0].state,'PENDING_APPROVAL');observer.close();
  await f.restart();observer=f.open();t.after(()=>observer.close());assert.equal(observer.read().head,p.head);
  const restored=await f.snapshot();assert.deepEqual(observer.ingest(restored.receipts,restored.checkpoint),p);
  const approved=await f.approve(h.invocation_id);assert.equal(approved.decision,'APPROVE');
  const complete=await f.snapshot(),final=observer.ingest(complete.receipts,complete.checkpoint);assert.equal(final.operations[0].state,'SUCCEEDED');assert.deepEqual(final.operations[0].history.map(x=>x.decision),['HOLD','APPROVE','OUTCOME']);
  // Reading again is idempotent; it never calls invoke or approval.
  assert.deepEqual(observer.ingest(complete.receipts,complete.checkpoint),final);
  assert.deepEqual(await f.snapshot(),complete);
});
test('a previously accepted checkpoint remains retained when an earlier snapshot is supplied',async t=>{
  const f=await fixture(t),observer=f.open();t.after(()=>observer.close());const h=await f.hold(),old=await f.snapshot();observer.ingest(old.receipts,old.checkpoint);
  await f.approve(h.invocation_id);const latest=await f.snapshot(),retained=observer.ingest(latest.receipts,latest.checkpoint);
  assert.throws(()=>observer.ingest(old.receipts,old.checkpoint),/CHECKPOINT_ROLLBACK/);assert.deepEqual(observer.read(),retained);
});
test('an incomplete delivery does not erase the retained snapshot',async t=>{
  const f=await fixture(t),observer=f.open();t.after(()=>observer.close());const h=await f.hold(),old=await f.snapshot();const retained=observer.ingest(old.receipts,old.checkpoint);
  await f.approve(h.invocation_id);const latest=await f.snapshot();assert.throws(()=>observer.ingest(latest.receipts.slice(0,-1),latest.checkpoint),/CHECKPOINT_COUNT_MISMATCH/);assert.deepEqual(observer.read(),retained);
  assert.equal(observer.ingest(latest.receipts,latest.checkpoint).operations[0].state,'SUCCEEDED');
});
test('opening the same retained audit database with a different principal is refused',async t=>{
  const f=await fixture(t);let observer=f.open();const old=await f.snapshot();observer.ingest(old.receipts,old.checkpoint);observer.close();
  assert.throws(()=>new GatewayReceiptProjection(join(f.dir,'observer.sqlite'),{principal:'other-identity',pinnedKey:f.key}),/RETAINED_IDENTITY_MISMATCH/);
});

test('denied approval is preserved as denied rather than an outcome',async t=>{
  const f=await fixture(t),observer=f.open();t.after(()=>observer.close());const h=await f.hold();
  await f.approve(h.invocation_id,'deny');const latest=await f.snapshot();const result=observer.ingest(latest.receipts,latest.checkpoint);
  assert.equal(result.operations[0].state,'DENIED');assert.deepEqual(result.operations[0].history.map(x=>x.decision),['HOLD','DENY']);
});
test('approved dry run is represented as simulated, never as an actual successful effect',async t=>{
  const f=await fixture(t),observer=f.open();t.after(()=>observer.close());const h=await f.hold(true);await f.approve(h.invocation_id);
  const latest=await f.snapshot();const result=observer.ingest(latest.receipts,latest.checkpoint);assert.equal(result.operations[0].state,'SIMULATED');
});

test('corrupted local observation is reported rather than presented as verified',async t=>{
  const f=await fixture(t);const h=await f.hold();let observer=f.open();const original=await f.snapshot();observer.ingest(original.receipts,original.checkpoint);observer.close();
  const fixtureDb=new DatabaseSync(join(f.dir,'observer.sqlite'));
  fixtureDb.prepare('UPDATE retained SET snapshot=? WHERE id=1').run('[]');fixtureDb.close();
  observer=f.open();t.after(()=>observer.close());assert.throws(()=>observer.read(),/CHECKPOINT_COUNT_MISMATCH/);
});
