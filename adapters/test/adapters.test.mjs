import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { mkdtemp, writeFile, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { Adapter, canonical, digest, validateConfig, validateOrigin } from '../src/bridge.mjs';
import { McpSession } from '../src/mcp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)), root=path.dirname(here), CLI=path.join(root,'src/cli.mjs');
const CONFIG=JSON.parse(await readFile(path.join(root,'examples/local-crm.json'),'utf8'));
const CAPABILITIES=CONFIG.mappings.map(({name,data_scope,...m})=>({...m,data_scopes:[data_scope],description:'Synthetic fixture'}));
const IDENTITY={principal:'test-principal',agent:'test-agent',grant_id:'test-grant'};
const b64=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
const TOKEN=b64({alg:'EdDSA'})+'.'+b64({iss:'oaap-gateway',aud:'oaap/v1',sub:IDENTITY.principal,act:{sub:IDENTITY.agent},jti:IDENTITY.grant_id,grant_id:IDENTITY.grant_id,exp:9999999999,scope:['crm.read','crm.delete']})+'.'+Buffer.alloc(64).toString('base64url');
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const kid=createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('hex');
const JWK={...publicKey.export({format:'jwk'}),kid};
const seal=b=>({body:b,receipt_id:digest(b),signature:sign(null,Buffer.from(canonical(b)),privateKey).toString('base64url'),kid});
function response(r,decision=r.tool==='crm.delete'?'HOLD':'ALLOW'){
  const body={version:'oaap/0.1',...IDENTITY,invocation_id:'invocation-test',idempotency_key:r.idempotency_key,tool:r.tool,argument_digest:digest(r.arguments),correlation_id:r.correlation_id,data_scope:r.data_scope,action_digest:digest(r),dry_run:r.dry_run,decision,reason:decision==='ALLOW'?'OK':'APPROVAL_REQUIRED',sequence:1,previous_receipt_id:null,created_at:'2026-01-01T00:00:00.000Z'};
  const receipt=seal(body);
  const out={invocation_id:body.invocation_id,receipt,decision};
  if(decision==='ALLOW'){
    out.result={record_id:r.arguments.record_id,name:'Synthetic'};
    out.outcome_receipt=seal({...body,decision:'OUTCOME',sequence:2,previous_receipt_id:receipt.receipt_id,outcome:'SUCCEEDED',result_digest:digest(out.result)});
  }
  return out;
}
async function fake(t,opts={}){
  let calls=0; const requests=[];
  const srv=createServer(async(req,res)=>{
    const send=(v,status=200)=>{res.writeHead(status,{'Content-Type':'application/json'});res.end(JSON.stringify(v));};
    if(req.url==='/v1/manifest') return send({version:'oaap/0.1',capabilities:opts.capabilities??CAPABILITIES});
    if(req.url!=='/v1/invoke'||req.method!=='POST') return send({},404);
    assert.equal(req.headers.authorization,'Bearer '+TOKEN);
    const parts=[];for await(const value of req)parts.push(value);
    const r=JSON.parse(Buffer.concat(parts));calls++;requests.push(r);
    if(opts.redirect){res.writeHead(302,{Location:'/secret'});res.end();return;}
    return send(opts.transform?opts.transform(response(r),r):response(r));
  });
  await new Promise(resolve=>srv.listen(0,'127.0.0.1',resolve));
  t.after(()=>new Promise(resolve=>srv.close(resolve)));
  const origin='http://127.0.0.1:'+srv.address().port;
  return {adapter:new Adapter({origin,token:TOKEN,jwk:JWK,config:CONFIG}),origin,calls:()=>calls,requests};
}
test('canonicalization and safe integer constraints',()=>{
  assert.equal(canonical({'\uffff':2,'😀':1,a:'ok'}),'{"a":"ok","😀":1,"￿":2}');
  for(const value of [1.2,Number.MAX_SAFE_INTEGER+1,'\ud800']) assert.throws(()=>canonical(value));
});
test('literal loopback only, no remote URLs, credentials, paths or redirects',()=>{
  assert.equal(validateOrigin('http://127.0.0.1:8787'),'http://127.0.0.1:8787');
  for(const url of ['https://example.com','http://localhost:8787','http://127.0.0.1:8787/path','http://user@127.0.0.1:8787','http://127.0.0.1:8787?x=1','http://127.0.0.1:99999']) assert.throws(()=>validateOrigin(url));
});
test('rejects mapping widening or unreviewed tool names',()=>{
  for(const update of [{tool:'shell.run'},{data_scope:'prod'},{cost_minor:0},{risk:'low'},{approval_required:false},{name:'***'}]){
    const copy=structuredClone(CONFIG);Object.assign(copy.mappings[1],update);assert.throws(()=>validateConfig(copy));
  }
});
test('reads verified response and exposes only static approved names',async t=>{
  const f=await fake(t);assert.deepEqual((await f.adapter.list()).map(x=>x.name),['crm_read','crm_delete']);
  const out=await f.adapter.invoke('crm_read',{record_id:'demo-1'},{idempotency_key:'read-1'});assert.equal(out.result.name,'Synthetic');assert.equal(f.calls(),1);
  assert.equal(f.requests[0].correlation_id,'read-1');
});
test('HOLD produces no effect result and never invokes alternate handler',async t=>{
  const f=await fake(t);const out=await f.adapter.invoke('crm_delete',{record_id:'demo-2'});assert.equal(out.decision,'HOLD');assert.equal(out.result,undefined);assert.equal(f.calls(),1);
});
test('unknown tool and extra argument fail before POST',async t=>{
  const f=await fake(t);await assert.rejects(f.adapter.invoke('shell_run',{}));await assert.rejects(f.adapter.invoke('crm_read',{record_id:'demo-1',data_scope:'prod'}));assert.equal(f.calls(),0);
});
test('capability mismatches fail closed before POST',async t=>{
  const capabilities=structuredClone(CAPABILITIES);capabilities[1].approval_required=false;
  const f=await fake(t,{capabilities});await assert.rejects(f.adapter.invoke('crm_delete',{record_id:'demo-1'}));assert.equal(f.calls(),0);
});
test('tampered result digest rejected',async t=>{
  const f=await fake(t,{transform:out=>({...out,result:{...out.result,name:'tampered'}})});await assert.rejects(f.adapter.invoke('crm_read',{record_id:'demo-1'}));
});
test('tampered and untrusted receipts rejected',async t=>{
  const f=await fake(t,{transform:out=>({...out,receipt:{...out.receipt,signature:Buffer.alloc(64).toString('base64url')}})});await assert.rejects(f.adapter.invoke('crm_read',{record_id:'demo-1'}));
  assert.throws(()=>new Adapter({origin:f.origin,token:TOKEN,jwk:{...JWK,kid:'0'.repeat(64)},config:CONFIG}));
});
test('effect result on HOLD is rejected even with valid signed hold',async t=>{
  const f=await fake(t,{transform:out=>({...out,result:{deleted:true}})});await assert.rejects(f.adapter.invoke('crm_delete',{record_id:'demo-1'}));
});
test('unapproved ALLOW for destructive target rejected',async t=>{
  const f=await fake(t,{transform:(_out,r)=>response(r,'ALLOW')});await assert.rejects(f.adapter.invoke('crm_delete',{record_id:'demo-1'}));
});
test('missing outcome and mismatched grant binding rejected',async t=>{
  const f=await fake(t,{transform:out=>({...out,outcome_receipt:undefined})});await assert.rejects(f.adapter.invoke('crm_read',{record_id:'demo-1'}));
  const g=await fake(t,{transform:out=>({...out,receipt:seal({...out.receipt.body,principal:'other'})})});await assert.rejects(g.adapter.invoke('crm_read',{record_id:'demo-1'}));
});
test('signed receipt with mismatched data scope or full action is rejected',async t=>{
  const f=await fake(t,{transform:out=>({...out,receipt:seal({...out.receipt.body,data_scope:'foreign'})})});await assert.rejects(f.adapter.invoke('crm_read',{record_id:'demo-1'}));
  const g=await fake(t,{transform:out=>({...out,receipt:seal({...out.receipt.body,action_digest:'0'.repeat(64)})})});await assert.rejects(g.adapter.invoke('crm_read',{record_id:'demo-1'}));
});
test('redirects are not followed',async t=>{
  const f=await fake(t,{redirect:true});await assert.rejects(f.adapter.invoke('crm_read',{record_id:'demo-1'}));
});
test('MCP lifecycle, notification and duplicate-ID fail-closed behavior',async t=>{
  const f=await fake(t);const s=new McpSession(f.adapter);
  const req=(id,method,params)=>({jsonrpc:'2.0',id,method,params});
  const init={protocolVersion:'2025-06-18',clientInfo:{name:'test',version:'1'},capabilities:{}};
  assert.ok((await s.dispatch(req(1,'tools/list'))).error);
  assert.equal((await s.dispatch(req(2,'initialize',init))).result.protocolVersion,'2025-06-18');
  await s.dispatch({jsonrpc:'2.0',method:'notifications/initialized'});
  assert.equal((await s.dispatch(req(3,'tools/list'))).result.tools.length,2);
  const params={name:'crm_read',arguments:{record_id:'demo-1'}};
  assert.equal(await s.dispatch({jsonrpc:'2.0',method:'tools/call',params}),null);
  assert.equal((await s.dispatch(req(4,'tools/call',params))).result.isError,false);
  assert.ok((await s.dispatch(req(4,'tools/call',params))).error);
  assert.equal(f.calls(),1);
});
test('actual stdio MCP child: handshake, tools/list, read, hold, malformed message; no raw token', {timeout:40000},async t=>{
  const f=await fake(t);
  const tmp=await mkdtemp(path.join(tmpdir(),'oaap-adapter-'));
  t.after(()=>rm(tmp,{recursive:true,force:true}));
  const pin=path.join(tmp,'key.json');await writeFile(pin,JSON.stringify(JWK));
  const env={...process.env,OAAP_GATEWAY_URL:f.origin,OAAP_GRANT_TOKEN:TOKEN,OAAP_TRUSTED_KEY_FILE:pin,OAAP_ADAPTER_CONFIG:path.join(root,'examples/local-crm.json')};
  const child=spawn(process.execPath,[CLI,'mcp'],{env,stdio:['pipe','pipe','pipe']});
  t.after(()=>{if(child.exitCode===null)child.kill();});
  let stderr='',wire='';
  child.stderr.on('data',x=>stderr+=x);child.stdout.on('data',x=>wire+=x);
  const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
  const send=async(v,expect=true)=>{child.stdin.write((typeof v==='string'?v:JSON.stringify(v))+'\n');if(expect){const msg=await lines.next();assert.equal(msg.done,false);return JSON.parse(msg.value);}};
  assert.equal((await send({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'test',version:'1'}}})).result.protocolVersion,'2025-06-18');
  await send({jsonrpc:'2.0',method:'notifications/initialized'},false);
  assert.equal((await send({jsonrpc:'2.0',id:2,method:'tools/list'})).result.tools.length,2);
  const result=await send({jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'crm_read',arguments:{record_id:'demo-1'}}});
  assert.equal(result.result.isError,false);
  const hold=await send({jsonrpc:'2.0',id:4,method:'tools/call',params:{name:'crm_delete',arguments:{record_id:'demo-1'}}});
  assert.equal(hold.result.isError,true);assert.equal(JSON.parse(hold.result.content[0].text).decision,'HOLD');
  assert.equal((await send('{bad')).error.code,-32700);
  const exited=once(child,'exit');child.stdin.end();assert.equal((await exited)[0],0);
  assert.equal(stderr.includes(TOKEN)||wire.includes(TOKEN),false);assert.equal(f.calls(),2);
});
