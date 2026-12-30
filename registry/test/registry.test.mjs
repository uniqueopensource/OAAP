import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawn, spawnSync} from 'node:child_process';
import {generateKeyPairSync} from 'node:crypto';
import {jcs,sha256,verifyEnvelope,signEnvelope,publicJwk,parseCanonicalJSON} from '../src/crypto.mjs';
import {idParts,validateEntry,validateSnapshot} from '../src/model.mjs';
import {loadRegistry,mirrorRegistry,createRegistryServer,serverListen} from '../src/registry.mjs';
import {createDemo} from '../scripts/generate-demo.mjs';

const ROOT=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..'), CLI=path.join(ROOT,'src','cli.mjs');
function demo(t) {
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'oaap-registry-'));
  t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
  const dir=path.join(tmp,'demo'), key=path.join(tmp,'trust.json');
  const generated=createDemo(dir,key);
  const registry=loadRegistry(dir,key);
  return {tmp,dir,key,registry,...generated};
}
function overwrite(file,object){fs.writeFileSync(file,jcs(object)+'\n');}
const readFileFor=(dir,kind,slug)=>path.join(dir,'entries',kind,'demo',slug+'.json');

test('JCS subset follows UTF-16 sort, rejects unsafe number and unpaired surrogate',()=>{
  assert.equal(jcs({z:42,'\uE000':1,'𐀀':2,a:[null,true,false,'x']}),'{"a":[null,true,false,"x"],"z":42,"𐀀":2,"\uE000":1}');
  assert.equal(jcs(-0),'0');
  assert.throws(()=>jcs(1.2),/safe integer/);
  assert.throws(()=>jcs(2**53),/safe integer/);
  const sparse=new Array(1);sparse.extra='x';assert.throws(()=>jcs(sparse),/sparse or decorated/);
  assert.throws(()=>jcs('\uD800'),/unpaired surrogate/);
  assert.throws(()=>parseCanonicalJSON(Buffer.from('{"a":1,"a":2}')),/canonical/);
});
test('verify pinned signature and signed registry with three demo entries',t=>{
  const {registry,trustKey}=demo(t);
  assert.equal(registry.all.length,3);
  assert.equal(registry.tools('delete').length,1);
  assert.equal(registry.tools('delete')[0].body.approval_required,true);
  assert.equal(registry.tools('read')[0].body.conformance,'unverified');
  assert.equal(registry.get('agent','demo:crm-agent').body.tools.length,2);
  assert.deepEqual(verifyEnvelope(registry.snapshot,trustKey),registry.snapshot.body);
  assert.throws(()=>{registry.snapshot.body.sequence=5;},/read only/);
});
test('reject tampered entry and recomputed digest without signing key',t=>{
  const {dir,key,registry}=demo(t);
  const env=structuredClone(registry.get('tool','demo:crm.read'));
  env.body.cost_minor=0;
  const file=readFileFor(dir,'tool','crm.read');
  overwrite(file,env);
  assert.throws(()=>loadRegistry(dir,key),/content digest mismatch/);
  env.entry_id=sha256(jcs(env.body));overwrite(file,env);
  assert.throws(()=>loadRegistry(dir,key),/signature verification failed/);
});
test('reject key substitution and independently pinned rollback checkpoints',t=>{
  const {dir,key,registry,tmp}=demo(t);
  const alternate=path.join(tmp,'alternate.json');
  fs.writeFileSync(alternate,jcs(publicJwk(generateKeyPairSync('ed25519').publicKey)));
  assert.throws(()=>loadRegistry(dir,alternate),/not pinned/);
  assert.throws(()=>loadRegistry(dir,key,{minimumSequence:2}),/below independent checkpoint/);
  assert.throws(()=>loadRegistry(dir,key,{expectedSnapshot:'a'.repeat(64)}),/differs from independent checkpoint/);
  assert.equal(loadRegistry(dir,key,{expectedSnapshot:registry.snapshot.entry_id}).all.length,3);
});
test('reject missing entry, rogue file, and symlink',t=>{
  const {dir,key,tmp}=demo(t);
  const file=readFileFor(dir,'agent','crm-agent');
  const contents=fs.readFileSync(file);
  fs.unlinkSync(file);
  assert.throws(()=>loadRegistry(dir,key),/differs from signed snapshot/);
  fs.writeFileSync(file,contents);
  const rogue=readFileFor(dir,'agent','rogue.json');
  fs.writeFileSync(rogue,'{}');
  assert.throws(()=>loadRegistry(dir,key),/differs from signed snapshot/);
  fs.unlinkSync(rogue);
  const rogueDir=path.join(dir,'entries','agent','rogue');fs.mkdirSync(rogueDir);
  assert.throws(()=>loadRegistry(dir,key),/unexpected registry directory/);fs.rmdirSync(rogueDir);
  fs.unlinkSync(file);
  const target=path.join(tmp,'outside.json');fs.writeFileSync(target,contents);
  fs.symlinkSync(target,file);
  assert.throws(()=>loadRegistry(dir,key),/symlink/);
});
test('reject malformed, collision-prone identifiers and unauthorized status claims',t=>{
  const {registry}=demo(t);
  for(const id of ['Demo:x','demo:../x','demo:foo..bar','demo:foo/bar','demo:foo\\bar','demo:%2e%2e','demo:foo:bar','demo:foo.']) {
    assert.throws(()=>idParts(id),/invalid/);
  }
  const agent=structuredClone(registry.get('agent','demo:crm-agent').body);
  assert.throws(()=>validateEntry({...agent,namespace:'other'}),/do not match/);
  assert.throws(()=>validateEntry({...agent,conformance:'L3'}),/self-certified/);
  assert.throws(()=>validateEntry({...agent,publisher_status:'verified'}),/self-certified/);
  assert.throws(()=>validateEntry({...agent,foo:'bar'}),/unknown field/);
  assert.throws(()=>validateEntry({...agent,tools:['demo:crm.read','demo:crm.read']}),/unique and sorted/);
  const high=structuredClone(registry.get('tool','demo:crm.delete').body);
  assert.throws(()=>validateEntry({...high,approval_required:false}),/high-risk/);
  assert.throws(()=>validateEntry({...high,cost_minor:-1}),/invalid cost/);
  assert.throws(()=>validateEntry({...high,deprecation:{deprecated_at:'2025-02-01T00:00:00.000Z',sunset_at:'2025-01-01T00:00:00.000Z',reason:'retired'}}),/sunset must follow/);
  assert.equal(validateEntry({...high,deprecation:{deprecated_at:'2025-02-01T00:00:00.000Z',sunset_at:'2026-02-01T00:00:00.000Z',reason:'retired',replacement:'demo:crm.read'}}).deprecation.reason,'retired');
});
test('snapshot rejects duplicate namespace ID across kinds and bad predecessor',t=>{
  const {registry}=demo(t);
  const snap=structuredClone(registry.snapshot.body);
  assert.throws(()=>validateSnapshot({...snap,entries:[{kind:'agent',id:'demo:crm.read',entry_id:'a'.repeat(64)},{kind:'tool',id:'demo:crm.read',entry_id:'b'.repeat(64)}]}),/namespace collision/);
  assert.throws(()=>validateSnapshot({...snap,sequence:2}),/invalid predecessor/);
});
test('mirror reproduces signed data, requires original trust pin, never overwrites',t=>{
  const {tmp,key,registry}=demo(t);
  const copy=path.join(tmp,'mirror');
  mirrorRegistry(registry,copy);
  const verified=loadRegistry(copy,key,{expectedSnapshot:registry.snapshot.entry_id});
  assert.equal(verified.snapshot.entry_id,registry.snapshot.entry_id);
  assert.deepEqual(verified.all,registry.all);
  assert.throws(()=>mirrorRegistry(registry,copy),/EEXIST/);
});
test('HTTP read-only catalog, strict filtering and query/route validation',async t=>{
  const {registry}=demo(t);
  const server=createRegistryServer(registry);
  t.after(()=>new Promise(resolve=>{server.close(resolve);server.closeAllConnections();}));
  const addr=await serverListen(server,0);
  const base='http://127.0.0.1:'+addr.port;
  const response=await fetch(base+'/agents/demo%3Acrm-agent');
  assert.equal(response.status,200);
  assert.equal(response.headers.get('x-content-type-options'),'nosniff');
  assert.equal((await response.json()).body.namespace,'demo');
  assert.equal((await (await fetch(base+'/tools?capability=delete')).json()).entries.length,1);
  assert.equal((await (await fetch(base+'/agents')).json()).entries.length,1);
  assert.equal((await (await fetch(base+'/v1/tools?capability=crm')).json()).entries.length,2);
  assert.equal((await (await fetch(base+'/tools?capability=unknown')).json()).entries.length,0);
  assert.equal((await fetch(base+'/agents/demo:missing')).status,404);
  assert.equal((await fetch(base+'/tools?capability=crm&capability=read')).status,400);
  assert.equal((await fetch(base+'/tools?other=read')).status,400);
  assert.equal((await fetch(base+'/agents/demo%3A..%2Fbad')).status,400);
  assert.equal((await fetch(base+'/agents/demo%3Acrm-agent?foo=1')).status,400);
  assert.equal((await fetch(base+'/tools',{method:'POST',body:'{}'})).status,405);
  assert.equal((await (await fetch(base+'/snapshot')).json()).entry_id,registry.snapshot.entry_id);
  assert.equal((await (await fetch(base+'/healthz')).json()).status,'ok');
  assert.throws(()=>serverListen(server,0,'0.0.0.0'),/loopback only/);
});
test('actual CLI verifies, mirrors, refuses invalid checkpoint or options',t=>{
  const {dir,key,tmp,registry}=demo(t);
  const execute=(...args)=>spawnSync(process.execPath,[CLI,...args],{encoding:'utf8',timeout:10000});
  const opts=['--dir',dir,'--trust-key',key];
  const output=execute('verify',...opts);
  assert.equal(output.status,0,output.stderr);
  assert.equal(JSON.parse(output.stdout).entry_count,3);
  assert.equal(execute('verify',...opts,'--minimum-sequence','2').status,1);
  assert.equal(execute('verify',...opts,'--dir',dir).status,1);
  const copy=path.join(tmp,'cli-mirror');
  const result=execute('mirror',...opts,'--out',copy);
  assert.equal(result.status,0,result.stderr);
  assert.equal(loadRegistry(copy,key).snapshot.entry_id,registry.snapshot.entry_id);
});
test('actual CLI serves signed demo and supports graceful shutdown',async t=>{
  const {dir,key,registry}=demo(t);
  const child=spawn(process.execPath,[CLI,'serve','--dir',dir,'--trust-key',key,'--port','0'],{stdio:['ignore','pipe','pipe']});
  t.after(()=>child.kill('SIGKILL'));
  const addr=await new Promise((resolve,reject)=>{
    let buffer='',errors='';
    const timer=setTimeout(()=>reject(new Error('CLI start timeout')),10000);
    child.stderr.on('data',b=>errors+=b.toString());
    child.once('exit',code=>{clearTimeout(timer);reject(new Error('CLI exited '+code+': '+errors));});
    child.stdout.on('data',b=>{
      buffer+=b.toString();const end=buffer.indexOf('\n');
      if(end!==-1){clearTimeout(timer);try{resolve(JSON.parse(buffer.slice(0,end)));}catch(err){reject(err);}}
    });
  });
  assert.equal(addr.verified,true);
  const body=await (await fetch('http://127.0.0.1:'+addr.port+'/snapshot')).json();
  assert.equal(body.entry_id,registry.snapshot.entry_id);
  const exited=new Promise(resolve=>child.once('exit',resolve));child.kill('SIGTERM');
  // Windows has no SIGTERM: the process is ended at once and reports no exit code.
  assert.equal(await exited,process.platform==='win32'?null:0);
});
