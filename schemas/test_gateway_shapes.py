#!/usr/bin/env python3
"""Validate actual in-memory gateway HTTP response shapes against bundled schemas.

Requires gateway/npm ci and a supported Node runtime; no network requests are
performed. This complements the gateway behavioral suite, not a crypto audit.
"""
from pathlib import Path
import json
import subprocess
from test_schemas import validator

ROOT = Path(__file__).resolve().parent.parent
CODE = r"""
import {createGateway} from './src/server.ts';
const admin='schema_test_admin_credential_1234567890';
const {app}=createGateway({path:':memory:',adminToken:admin,approver:'schema-admin',holdMs:60000});
const samples=[];
const adminHeaders={authorization:'Bearer '+admin};
async function send(schema,method,url,payload,headers={},expected=200) {
  const response=await app.inject({method,url,payload,headers});
  if(response.statusCode!==expected) throw new Error(method+' '+url+' returned '+response.statusCode+' expected '+expected+' '+response.body);
  const body=response.json(); samples.push({schema,body});return body;
}
try {
  await send('authority-manifest','GET','/v1/manifest');
  await send('key-set','GET','/v1/keys');
  await send('checkpoint','GET','/v1/checkpoints?principal=schema-human',undefined,adminHeaders);
  const grant={principal:'schema-human',agent:'schema-agent',tools:['crm.read','crm.delete'],data_scopes:['demo'],
    expires_at:new Date(Date.now()+300000).toISOString(),budget_minor:20,currency:'USD'};
  samples.push({schema:'grant-request',body:grant});
  const g=await send('grant-response','POST','/v1/grants',grant,adminHeaders,201);
  const claims=JSON.parse(Buffer.from(g.token.split('.')[1],'base64url').toString('utf8'));
  samples.push({schema:'delegation-token',body:claims});
  samples.push({schema:'compact-token',body:g.token});
  const agentHeaders={authorization:'Bearer '+g.token};
  const action={tool:'crm.delete',data_scope:'demo',arguments:{record_id:'record-1'},idempotency_key:'schema-1',correlation_id:'schema-workflow'};
  samples.push({schema:'invoke-request',body:action});
  samples.push({schema:'crm-arguments',body:action.arguments});
  const hold=await send('invoke-response','POST','/v1/invoke',action,agentHeaders);
  if(hold.decision!=='HOLD') throw new Error('expected hold');
  await send('approval-status','GET','/v1/approvals/'+hold.invocation_id,undefined,adminHeaders);
  const approval={decision:'approve',reason:'Synthetic fixture only'};
  samples.push({schema:'approval-request',body:approval});
  const done=await send('invoke-response','POST','/v1/approvals/'+hold.invocation_id,approval,adminHeaders);
  if(done.decision!=='APPROVE') throw new Error('expected approve');
  const read={...action,tool:'crm.read',idempotency_key:'schema-2',dry_run:true};
  await send('invoke-response','POST','/v1/invoke',read,agentHeaders);
  const invalid={...read,idempotency_key:'schema-3',arguments:{extra:'bad'}};
  const denied=await send('invoke-response','POST','/v1/invoke',invalid,agentHeaders);
  if(denied.decision!=='DENY') throw new Error('expected deny');
  const revoke={grant_id:g.grant_id};
  samples.push({schema:'revocation-request',body:revoke});
  await send('revocation-response','POST','/v1/revoke',revoke,adminHeaders);
  await send('invoke-response','POST','/v1/invoke',{...read,idempotency_key:'schema-4'},agentHeaders);
  await send('receipt-list','GET','/v1/receipts?principal=schema-human',undefined,adminHeaders);
  await send('checkpoint','GET','/v1/checkpoints?principal=schema-human',undefined,adminHeaders);
  await send('error-response','POST','/v1/grants',{...grant,cnf:{jkt:'A'.repeat(43)}},adminHeaders,400);
  await send('error-response','POST','/v1/grants',grant,agentHeaders,401);
  console.log(JSON.stringify(samples));
} finally {
  await app.close();
}
"""
def main():
    result = subprocess.run(
        ["node", "--experimental-strip-types", "--input-type=module", "-e", CODE],
        cwd=ROOT/"gateway", check=True, capture_output=True, text=True, timeout=45)
    samples = json.loads(result.stdout)
    for item in samples:
        try:
            validator(item["schema"]).validate(item["body"])
        except Exception as exc:
            # Samples include a test grant token; do not print the actual token.
            raise AssertionError(f"Response failed {item['schema']} validation: {exc.message}") from None
    names = {item["schema"] for item in samples}
    print(f"PASS: {len(samples)} actual request/response fixtures across {len(names)} schema types (in-memory HTTP injection)")
if __name__ == "__main__":
    main()
