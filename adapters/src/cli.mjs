#!/usr/bin/env node
import { pathToFileURL, fileURLToPath } from 'node:url';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { loadAdapter, readJson, validateConfig, VERSION } from './bridge.mjs';
import { runStdio } from './mcp.mjs';

const config={version:VERSION,mappings:[
  {name:'crm_read',tool:'crm.read',data_scope:'demo',risk:'low',cost_minor:1,currency:'USD',approval_required:false},
  {name:'crm_delete',tool:'crm.delete',data_scope:'demo',risk:'high',cost_minor:5,currency:'USD',approval_required:true}
]};
function usage(){console.log('oaap-adapter mcp | list | invoke <mapped-tool> --record <fixture-id> [--idempotency-key <id>] [--dry-run] | init <new-config.json> | validate <config.json> | gen-manifest <openapi.json|yaml> [--review <approved.json>]');}
async function main(args){
  const [command,...rest]=args;
  if(command==='help'||command==='--help'||!command){usage();return;}
  if(command==='init'&&rest.length===1){writeFileSync(resolve(rest[0]),JSON.stringify(config,null,2)+'\n',{flag:'wx',mode:0o600});console.log('Local CRM mapping configuration created. Review before using. No grant issued.');return;}
  if(command==='validate'&&rest.length===1){validateConfig(readJson(resolve(rest[0])));console.log('Configuration valid for local synthetic CRM profile. No grant issued.');return;}
  if(command==='gen-manifest'&&(rest.length===1||rest.length===3&&rest[1]==='--review')){
    const child=spawnSync('python3',[fileURLToPath(new URL('openapi.py',import.meta.url)),...rest],{stdio:['ignore','inherit','inherit'],shell:false});
    process.exitCode=child.status??2;return;
  }
  if(command==='mcp'&&rest.length===0){await runStdio(loadAdapter());return;}
  if(command==='list'&&rest.length===0){console.log(JSON.stringify(await loadAdapter().list(),null,2));return;}
  if(command==='invoke'&&rest.length>=3){
    const [tool,...options]=rest;const values={};const seen=new Set();
    for(let i=0;i<options.length;i++){
      const flag=options[i];if(seen.has(flag)||!['--record','--idempotency-key','--dry-run'].includes(flag)) throw new Error('Invalid options');
      seen.add(flag);
      if(flag==='--dry-run'){values.dry_run=true;continue;}
      if(i+1>=options.length||options[i+1].startsWith('--')) throw new Error('Missing option value');
      values[flag==='--record'?'record_id':'idempotency_key']=options[++i];
    }
    if(!values.record_id) throw new Error('Missing record');
    const key=values.idempotency_key??randomUUID();
    // Retain this explicit idempotency key before sending, in case the response is lost.
    console.error('Invocation key: '+key.replace(/[^A-Za-z0-9_.:@-]/g,'?').slice(0,128));
    let result;
    try{result=await loadAdapter().invoke(tool,{record_id:values.record_id},{idempotency_key:key,dry_run:values.dry_run??false});}
    catch{console.error('No verified result; outcome may be unknown. Inspect gateway audit before retrying with the same key.');process.exitCode=5;return;}
    console.log(JSON.stringify(result,null,2));
    process.exitCode=result.decision==='HOLD'?3:['DENY','EXPIRE'].includes(result.decision)?4:0;
    return;
  }
  throw new Error('Invalid usage');
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url) main(process.argv.slice(2)).catch(()=>{console.error('OAAP adapter error. Check command, local mapping, trusted key, and grant configuration.');process.exitCode=2;});
