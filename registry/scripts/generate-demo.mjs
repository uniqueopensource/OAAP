#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {generateKeyPairSync} from 'node:crypto';
import {jcs,publicJwk,signEnvelope} from '../src/crypto.mjs';
import {VERSION,validateEntry,validateSnapshot,idParts,descriptorKey} from '../src/model.mjs';

export function createDemo(output,keyPath,options={}) {
  // New signing key for each demo. Private material remains in memory; never write it to disk.
  const registryPair=generateKeyPairSync('ed25519'), agentPair=generateKeyPairSync('ed25519');
  const trustKey=publicJwk(registryPair.publicKey), agentKey=publicJwk(agentPair.publicKey);
  const issuedAt=options.issuedAt??'2025-01-01T00:00:00.000Z';
  const base={version:VERSION,namespace:'demo',issued_at:issuedAt,conformance:'unverified',publisher_status:'unverified'};
  const entries=[
    {...base,kind:'agent',id:'demo:crm-agent',display_name:'Local demonstration agent',description:'Invented sample agent for a local, synthetic CRM.',public_key:agentKey,tools:['demo:crm.delete','demo:crm.read']},
    {...base,kind:'tool',id:'demo:crm.read',display_name:'Read synthetic CRM record',description:'Read by record identifier in the demo data scope only.',tool:'crm.read',capabilities:['crm','read'],data_scopes:['demo'],risk:'low',cost_minor:1,currency:'USD',approval_required:false},
    {...base,kind:'tool',id:'demo:crm.delete',display_name:'Delete synthetic CRM record',description:'Delete a synthetic record only after approval in the reference gateway.',tool:'crm.delete',capabilities:['crm','delete'],data_scopes:['demo'],risk:'high',cost_minor:5,currency:'USD',approval_required:true},
  ].map(body=>signEnvelope(validateEntry(body),registryPair.privateKey,trustKey));
  entries.sort((a,b)=>descriptorKey(a.body)<descriptorKey(b.body)?-1:1);
  const snapshotBody={version:VERSION,kind:'registry.snapshot',sequence:1,issued_at:issuedAt,previous_snapshot_id:null,entries:entries.map(({body,entry_id})=>({kind:body.kind,id:body.id,entry_id}))};
  const snapshot=signEnvelope(validateSnapshot(snapshotBody),registryPair.privateKey,trustKey);
  // Exclusive creation, never regenerate in-place over a previously pinned public key.
  fs.mkdirSync(output,{mode:0o700});
  fs.mkdirSync(path.join(output,'entries'),{mode:0o700});
  for(const env of entries) {
    const [ns,slug]=idParts(env.body.id);
    const dest=path.join(output,'entries',env.body.kind,ns,slug+'.json');
    fs.mkdirSync(path.dirname(dest),{recursive:true,mode:0o700});
    fs.writeFileSync(dest,jcs(env)+'\n',{flag:'wx',mode:0o600});
  }
  fs.writeFileSync(path.join(output,'snapshot.json'),jcs(snapshot)+'\n',{flag:'wx',mode:0o600});
  fs.writeFileSync(keyPath,jcs(trustKey)+'\n',{flag:'wx',mode:0o600});
  return {snapshot,keyPath,trustKey};
}
if (process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
  const args=process.argv.slice(2);
  try {
    if(args.length!==0&&args.length!==2) throw new Error('usage: generate-demo.mjs [output-directory trust-key-file]');
    const [output,key]=args.length===2?args:[path.join(root,'fixtures','demo'),path.join(root,'fixtures','demo-trust-key.json')];
    if(args.length===0)fs.mkdirSync(path.join(root,'fixtures'),{recursive:true});
    const {snapshot,trustKey}=createDemo(output,key);
    console.log(JSON.stringify({snapshot_id:snapshot.entry_id,kid:trustKey.kid,output,trust_key:key}));
  } catch(error) {console.error(error.message);process.exitCode=1;}
}
