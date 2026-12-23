import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { Adapter } from '../src/bridge.mjs';
import { createGateway } from '../../gateway/src/server.ts';

test('actual gateway HTTP + adapter verifies read, held deletion, admin approval, exact replay and revocation',{timeout:60000},async t=>{
  const admin=randomBytes(32).toString('base64url');
  const {app,store}=createGateway({adminToken:admin,path:':memory:',approver:'integration-admin',holdMs:60000});
  await app.listen({host:'127.0.0.1',port:0});
  t.after(()=>app.close());
  const origin='http://127.0.0.1:'+app.server.address().port;
  const post=async(route,body,token=admin)=>{
    const r=await fetch(origin+route,{method:'POST',headers:{'Authorization':'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(body)});
    assert.ok(r.ok,route+' status '+r.status);return r.json();
  };
  const grant=await post('/v1/grants',{principal:'adapter-test',agent:'local-agent',tools:['crm.read','crm.delete'],data_scopes:['demo'],expires_at:new Date(Date.now()+120000).toISOString(),budget_minor:15,currency:'USD'});
  const config=JSON.parse(await readFile(new URL('../examples/local-crm.json',import.meta.url),'utf8'));
  const adapter=new Adapter({origin,token:grant.token,jwk:store.receiptKeys.jwk,config});
  assert.equal((await adapter.list()).length,2);
  const read=await adapter.invoke('crm_read',{record_id:'demo-1'},{idempotency_key:'read-real'});
  assert.equal(read.decision,'ALLOW');assert.equal(read.result.record_id,'demo-1');
  const hold=await adapter.invoke('crm_delete',{record_id:'demo-1'},{idempotency_key:'held-real'});
  assert.equal(hold.decision,'HOLD');assert.equal(hold.result,undefined);
  const existing=await adapter.invoke('crm_read',{record_id:'demo-1'},{idempotency_key:'confirm-held'});
  assert.equal(existing.result.record_id,'demo-1');assert.ok(existing.result.name);
  await post('/v1/approvals/'+hold.invocation_id,{decision:'approve',reason:'Synthetic CRM fixture integration test'});
  const outcome=await adapter.invoke('crm_delete',{record_id:'demo-1'},{idempotency_key:'held-real'});
  assert.equal(outcome.decision,'APPROVE');assert.equal(outcome.result.deleted,true);
  assert.equal((await adapter.invoke('crm_delete',{record_id:'demo-1'},{idempotency_key:'held-real'})).receipt.receipt_id,outcome.receipt.receipt_id);
  const deleted=await adapter.invoke('crm_read',{record_id:'demo-1'},{idempotency_key:'confirm-deleted'});
  assert.equal(deleted.result.found,false);
  await post('/v1/revoke',{grant_id:grant.grant_id});
  const denied=await adapter.invoke('crm_read',{record_id:'demo-2'},{idempotency_key:'revoked-real'});
  assert.equal(denied.decision,'DENY');assert.equal(denied.result,undefined);
});
