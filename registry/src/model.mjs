import { assert, strictShape, verifyPublicJwk, hexDigest, validText } from './crypto.mjs';
export const VERSION='oaap/0.1';
export const namespacePattern=/^[a-z][a-z0-9-]{0,62}$/;
export const slugPattern=/^[a-z][a-z0-9._-]{0,95}$/;
export const capabilityPattern=/^[a-z][a-z0-9._-]{0,95}$/;
export function idParts(id) {
  assert(typeof id === 'string' && id.length <= 160,'invalid entry ID');
  const p=id.split(':');
  assert(p.length===2 && namespacePattern.test(p[0]) && slugPattern.test(p[1]) &&
    !p[1].includes('..') && !p[1].endsWith('.'),'invalid namespaced entry ID');
  return p;
}
export function iso(value,label) {
  assert(typeof value==='string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value),label+' must be UTC ISO-8601 with milliseconds');
  assert(!Number.isNaN(Date.parse(value)) && new Date(value).toISOString()===value,label+' is invalid');
  return value;
}
function text(value,label,min,max) {
  assert(typeof value==='string' && value.length>=min && value.length<=max,label+' has invalid length');
  validText(value);
  assert(!/[\u0000-\u001f\u007f]/.test(value),label+' contains control characters');
}
function sortedUnique(array, label, check) {
  assert(Array.isArray(array) && array.length<=100,label+' invalid');
  array.forEach(check);
  const sorted=[...new Set(array)].sort();
  assert(sorted.length===array.length && sorted.every((s,i)=>s===array[i]),label+' must be unique and sorted');
}
function checkDeprecation(dep,body) {
  strictShape(dep,['deprecated_at','reason'],['sunset_at','replacement']);
  iso(dep.deprecated_at,'deprecated_at');
  assert(Date.parse(dep.deprecated_at)>=Date.parse(body.issued_at),'deprecation precedes issuance');
  text(dep.reason,'deprecation reason',1,500);
  if (Object.hasOwn(dep,'sunset_at')) {
    iso(dep.sunset_at,'sunset_at');
    assert(Date.parse(dep.sunset_at)>Date.parse(dep.deprecated_at),'sunset must follow deprecation');
  }
  if (Object.hasOwn(dep,'replacement')) {
    idParts(dep.replacement);
    assert(dep.replacement!==body.id,'replacement cannot reference itself');
  }
}
export function validateEntry(body) {
  const common=['version','kind','id','namespace','display_name','description','issued_at','conformance','publisher_status'];
  const optional=['deprecation'];
  assert(body?.kind==='agent'||body?.kind==='tool','invalid entry kind');
  strictShape(body,common.concat(body.kind==='agent'?['public_key','tools']:['tool','capabilities','data_scopes','risk','cost_minor','currency','approval_required']),optional);
  assert(body.version===VERSION,'unsupported entry version');
  const [ns]=idParts(body.id);
  assert(body.namespace===ns,'namespace and ID do not match');
  text(body.display_name,'display name',1,120);
  text(body.description,'description',1,1000);
  iso(body.issued_at,'issued_at');
  assert(body.conformance==='unverified','conformance may not be self-certified');
  assert(body.publisher_status==='unverified','publisher identity may not be self-certified');
  if (body.kind==='agent') {
    verifyPublicJwk(body.public_key);
    sortedUnique(body.tools,'tools',value=>idParts(value));
  } else {
    assert(typeof body.tool==='string' && capabilityPattern.test(body.tool),'invalid tool name');
    sortedUnique(body.capabilities,'capabilities',v=>assert(typeof v==='string' && capabilityPattern.test(v),'invalid capability'));
    sortedUnique(body.data_scopes,'data_scopes',v=>assert(typeof v==='string' && capabilityPattern.test(v),'invalid data scope'));
    assert(body.capabilities.length>0 && body.data_scopes.length>0,'capabilities and scopes required');
    assert(['low','medium','high'].includes(body.risk),'invalid risk');
    assert(Number.isSafeInteger(body.cost_minor) && body.cost_minor>=0,'invalid cost');
    assert(body.currency==='USD','unsupported currency in draft registry profile');
    assert(typeof body.approval_required==='boolean','invalid approval_required');
    assert(body.risk!=='high'||body.approval_required,'high-risk tools must mark approval required');
  }
  if (Object.hasOwn(body,'deprecation')) checkDeprecation(body.deprecation,body);
  return body;
}
export function descriptorKey(d) {return d.kind+':'+d.id;}
export function validateSnapshot(body) {
  strictShape(body,['version','kind','sequence','issued_at','previous_snapshot_id','entries']);
  assert(body.version===VERSION && body.kind==='registry.snapshot','invalid snapshot kind or version');
  assert(Number.isSafeInteger(body.sequence) && body.sequence>0,'invalid snapshot sequence');
  iso(body.issued_at,'snapshot issued_at');
  assert(body.sequence===1?body.previous_snapshot_id===null:typeof body.previous_snapshot_id==='string' && hexDigest.test(body.previous_snapshot_id),'invalid predecessor');
  assert(Array.isArray(body.entries) && body.entries.length<=1000,'invalid entry list');
  let last='';
  const ids=new Set();
  for (const d of body.entries) {
    strictShape(d,['kind','id','entry_id']);
    assert(['agent','tool'].includes(d.kind),'invalid descriptor kind');
    idParts(d.id);
    assert(typeof d.entry_id==='string' && hexDigest.test(d.entry_id),'invalid descriptor digest');
    const k=descriptorKey(d);
    assert(k>last,'duplicate or unsorted snapshot descriptor');
    assert(!ids.has(d.id),'namespace collision across entry types');
    ids.add(d.id);last=k;
  }
  return body;
}
