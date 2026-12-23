/** The gateway, never an unprotected upstream, is the only effect handler. */
import { createHash, createPublicKey, verify, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const VERSION = 'oaap/0.1';
const pattern = /^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$/;
const hex = /^[a-f0-9]{64}$/;
const own = (x, k) => Object.hasOwn(x, k);
export const obj = v => v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
export const identifier = v => typeof v === 'string' && pattern.test(v);
const SUPPORTED = Object.freeze({
  'crm.read': {risk:'low',cost_minor:1,approval_required:false},
  'crm.delete': {risk:'high',cost_minor:5,approval_required:true}
});
const argsSchema = Object.freeze({type:'object',properties:{record_id:{type:'string',pattern:'^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$',maxLength:128}},required:['record_id'],additionalProperties:false});
const safeDescriptions = {'crm.read':'Read a synthetic local CRM record through OAAP.', 'crm.delete':'Request deletion of a synthetic local CRM record. The gateway always requires separate administrator approval.'};

export function canonical(v, depth=0){
  if(depth>32) throw new Error('JSON depth limit');
  if(v===null || typeof v==='boolean') return String(v);
  if(typeof v==='number' && Number.isSafeInteger(v)) return JSON.stringify(v);
  if(typeof v==='string'){
    if(v.isWellFormed ? !v.isWellFormed() : /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(v)) throw new Error('Invalid unicode');
    return JSON.stringify(v);
  }
  if(Array.isArray(v)) return '['+v.map(x=>canonical(x,depth+1)).join(',')+']';
  if(obj(v)) return '{'+Object.keys(v).sort().map(k=>canonical(k,depth+1)+':'+canonical(v[k],depth+1)).join(',')+'}';
  throw new Error('Unsupported JSON value');
}
export const digest = v => createHash('sha256').update(canonical(v),'utf8').digest('hex');
const bytes = v => {
  if(typeof v!=='string' || !/^[A-Za-z0-9_-]+$/.test(v)) throw new Error('Invalid encoding');
  const b=Buffer.from(v,'base64url');
  if(b.toString('base64url')!==v) throw new Error('Invalid encoding');
  return b;
};
function strictKeys(v, required, allowed=required){
  return obj(v) && required.every(k=>own(v,k)) && Object.keys(v).every(k=>allowed.includes(k));
}

export function readJson(file,max=256*1024){
  const b=readFileSync(file);
  if(b.length>max) throw new Error('File too large');
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b));
}
export function validateConfig(config){
  if(!strictKeys(config,['version','mappings']) || config.version!==VERSION || !Array.isArray(config.mappings) || !config.mappings.length || config.mappings.length>2) throw new Error('Invalid adapter configuration');
  const aliases=new Set(), targets=new Set();
  return config.mappings.map(m=>{
    if(!strictKeys(m,['name','tool','data_scope','risk','cost_minor','currency','approval_required']) || !identifier(m.name) || !own(SUPPORTED,m.tool) || m.data_scope!=='demo' || m.currency!=='USD') throw new Error('Unverified tool mapping');
    const expected=SUPPORTED[m.tool];
    if(m.risk!==expected.risk || m.cost_minor!==expected.cost_minor || m.approval_required!==expected.approval_required || aliases.has(m.name) || targets.has(m.tool)) throw new Error('Unverified tool mapping');
    aliases.add(m.name); targets.add(m.tool);
    return Object.freeze({...m});
  });
}
export function validateOrigin(raw){
  // No DNS lookup, redirects, remote targets, URL-embedded credentials, path or query.
  if(typeof raw!=='string' || !/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/?$/.test(raw)) throw new Error('Gateway must use an explicit local loopback origin');
  const u=new URL(raw); if(!u.port || Number(u.port)>65535) throw new Error('Invalid local port');
  return u.origin;
}
export function trustKey(jwk){
  if(!strictKeys(jwk,['kty','crv','x','kid'],['kty','crv','x','kid','alg','use','key_ops','ext']) || jwk.kty!=='OKP' || jwk.crv!=='Ed25519' || !hex.test(jwk.kid) || bytes(jwk.x).length!==32 || (jwk.alg && jwk.alg!=='EdDSA')) throw new Error('Invalid pinned public key');
  const key=createPublicKey({key:jwk,format:'jwk'});
  if(createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex')!==jwk.kid) throw new Error('Pinned key identifier mismatch');
  return {key,kid:jwk.kid};
}
function grantIdentity(token){
  if(typeof token!=='string' || token.length>8192) throw new Error('Missing scoped grant token');
  const parts=token.split('.');
  if(parts.length!==3) throw new Error('Missing scoped grant token');
  // Claims are not trusted to grant authority; the gateway authenticates every call.
  // Match the independently verified receipt to the supplied token's asserted identity.
  const h=JSON.parse(bytes(parts[0]).toString('utf8')), p=JSON.parse(bytes(parts[1]).toString('utf8'));
  bytes(parts[2]);
  if(h.alg!=='EdDSA' || p.iss!=='oaap-gateway' || p.aud!=='oaap/v1' || !identifier(p.sub) || !identifier(p.act?.sub) || !identifier(p.grant_id) || p.jti!==p.grant_id || !Number.isSafeInteger(p.exp) || !Array.isArray(p.scope) || !p.scope.every(identifier)) throw new Error('Not an OAAP scoped grant token');
  return {principal:p.sub,agent:p.act.sub,grant_id:p.grant_id,scope:new Set(p.scope)};
}
function verifiedBody(receipt,pin,identity,request,invocationId,decision){
  const required=['version','principal','agent','grant_id','invocation_id','idempotency_key','tool','argument_digest','correlation_id','data_scope','action_digest','dry_run','decision','reason','sequence','previous_receipt_id','created_at'];
  if(!strictKeys(receipt,['body','receipt_id','kid','signature']) || receipt.kid!==pin.kid || !hex.test(receipt.receipt_id) || !strictKeys(receipt.body,required,[...required,'outcome','result_digest','approver','approval_reason_digest'])) throw new Error('Invalid receipt envelope');
  const b=receipt.body;
  if(b.version!==VERSION || b.principal!==identity.principal || b.agent!==identity.agent || b.grant_id!==identity.grant_id || b.invocation_id!==invocationId || b.idempotency_key!==request.idempotency_key || b.tool!==request.tool || b.argument_digest!==digest(request.arguments) || b.correlation_id!==request.correlation_id || b.data_scope!==request.data_scope || b.action_digest!==digest(request) || b.dry_run!==request.dry_run || b.decision!==decision || !identifier(b.reason) || !Number.isSafeInteger(b.sequence) || b.sequence<1 || !(b.previous_receipt_id===null || hex.test(b.previous_receipt_id)) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(b.created_at) || !Number.isFinite(Date.parse(b.created_at))) throw new Error('Receipt does not bind intended call');
  const content=Buffer.from(canonical(b),'utf8'), signature=bytes(receipt.signature);
  if(receipt.receipt_id!==digest(b) || signature.length!==64 || !verify(null,content,pin.key,signature)) throw new Error('Receipt verification failed');
  return b;
}
async function jsonResponse(res){
  if(!res.headers.get('content-type')?.toLowerCase().startsWith('application/json')) throw new Error('Invalid gateway response');
  const reader=res.body?.getReader();
  if(!reader) throw new Error('Empty gateway response');
  let len=0; const chunks=[];
  try{
    for(;;){
      const {done,value}=await reader.read(); if(done) break;
      len+=value.byteLength; if(len>128*1024){await reader.cancel(); throw new Error('Gateway response limit');}
      chunks.push(Buffer.from(value));
    }
  }finally{reader.releaseLock();}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
}
export class Adapter {
  #token; #identity; #origin; #pin; #mappings;
  constructor({origin,token,jwk,config}){
    this.#origin=validateOrigin(origin);
    this.#identity=grantIdentity(token);
    this.#token=token;
    this.#pin=trustKey(jwk);
    this.#mappings=validateConfig(config).filter(m=>this.#identity.scope.has(m.tool));
    if(!this.#mappings.length) throw new Error('No matching grant scopes');
  }
  async #manifest(){
    const r=await fetch(this.#origin+'/v1/manifest',{redirect:'error',signal:AbortSignal.timeout(5000)});
    if(!r.ok) throw new Error('Gateway unavailable');
    const data=await jsonResponse(r);
    if(!obj(data)||data.version!==VERSION||!Array.isArray(data.capabilities)||data.capabilities.length>32) throw new Error('Invalid manifest');
    for(const m of this.#mappings){
      const matches=data.capabilities.filter(c=>obj(c)&&c.tool===m.tool);
      if(matches.length!==1) throw new Error('Unverified capability');
      const cap=matches[0];
      // Description is always local static text, never upstream instruction.
      if(cap.risk!==m.risk||cap.cost_minor!==m.cost_minor||cap.currency!==m.currency||cap.approval_required!==m.approval_required||!Array.isArray(cap.data_scopes)||!cap.data_scopes.includes(m.data_scope)) throw new Error('Capability metadata mismatch');
    }
  }
  async list(){
    await this.#manifest();
    return this.#mappings.map(m=>({name:m.name,description:safeDescriptions[m.tool],inputSchema:argsSchema}));
  }
  async invoke(name,args,{idempotency_key=randomUUID(),correlation_id=idempotency_key,dry_run=false}={}){
    const mapping=this.#mappings.find(m=>m.name===name);
    if(!mapping || !strictKeys(args,['record_id']) || !identifier(args.record_id) || !identifier(idempotency_key) || !identifier(correlation_id) || typeof dry_run!=='boolean') throw new Error('Unknown tool or invalid arguments');
    await this.#manifest();
    const request={tool:mapping.tool,data_scope:mapping.data_scope,arguments:{record_id:args.record_id},idempotency_key,correlation_id,dry_run};
    const r=await fetch(this.#origin+'/v1/invoke',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+this.#token},body:JSON.stringify(request),redirect:'error',signal:AbortSignal.timeout(8000)});
    if(!r.ok) throw new Error('Gateway refused or unavailable');
    const response=await jsonResponse(r);
    if(!strictKeys(response,['invocation_id','decision','receipt'],['invocation_id','decision','receipt','result','outcome_receipt']) || !identifier(response.invocation_id) || !['ALLOW','APPROVE','DENY','HOLD','EXPIRE'].includes(response.decision)) throw new Error('Invalid gateway decision');
    const b=verifiedBody(response.receipt,this.#pin,this.#identity,request,response.invocation_id,response.decision);
    if(response.decision==='ALLOW' || response.decision==='APPROVE'){
      if(mapping.approval_required && (response.decision!=='APPROVE' || !identifier(b.approver) || !hex.test(b.approval_reason_digest))) throw new Error('Required approval evidence missing');
      const out=verifiedBody(response.outcome_receipt,this.#pin,this.#identity,request,response.invocation_id,'OUTCOME');
      if(out.sequence!==b.sequence+1 || out.previous_receipt_id!==response.receipt.receipt_id) throw new Error('Outcome not bound to decision');
      if(dry_run){
        if(out.outcome!=='SIMULATED' || own(response,'result')) throw new Error('Simulation mismatch');
      }else{
        if(out.outcome!=='SUCCEEDED' || !own(response,'result') || out.result_digest!==digest(response.result)) throw new Error('Verified successful outcome required');
        const result=response.result;
        if(mapping.tool==='crm.delete' && (!strictKeys(result,['record_id','deleted'])||typeof result.deleted!=='boolean'||result.record_id!==args.record_id)) throw new Error('Unexpected result');
        if(mapping.tool==='crm.read' && !(strictKeys(result,['record_id','name'])&&typeof result.name==='string'&&result.record_id===args.record_id || strictKeys(result,['record_id','found'])&&result.record_id===args.record_id&&result.found===false)) throw new Error('Unexpected result');
      }
    } else if(own(response,'result')||own(response,'outcome_receipt')||own(b,'outcome')) throw new Error('Denied/held action contained effect data');
    if(JSON.stringify(response).includes(this.#token)) throw new Error('Sensitive gateway response');
    return response;
  }
}
export function loadAdapter(env=process.env){
  return new Adapter({origin:env.OAAP_GATEWAY_URL??'http://127.0.0.1:8787',token:env.OAAP_GRANT_TOKEN,jwk:readJson(env.OAAP_TRUSTED_KEY_FILE,16384),config:readJson(env.OAAP_ADAPTER_CONFIG,65536)});
}
