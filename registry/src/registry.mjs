import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import {assert, jcs, parseCanonicalJSON, sha256, verifyEnvelope,verifyPublicJwk,hexDigest} from './crypto.mjs';
import {validateEntry,validateSnapshot,idParts,descriptorKey,capabilityPattern} from './model.mjs';

const MAX_FILE=256*1024, MAX_TOTAL=32*1024*1024;
function realDir(folder) {
  const absolute=path.resolve(folder);
  const stat=fs.lstatSync(absolute);
  assert(stat.isDirectory() && !stat.isSymbolicLink(),'expected a real registry directory: '+absolute);
  return fs.realpathSync(absolute);
}
function readFileSafe(file) {
  const flags=fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  const before=fs.lstatSync(file);
  assert(before.isFile() && !before.isSymbolicLink(),'expected a regular file: '+file);
  const fd=fs.openSync(file,flags);
  try {
    const stats=fs.fstatSync(fd);
    assert(stats.isFile() && stats.dev===before.dev && stats.ino===before.ino,'unsafe or replaced file');
    assert(stats.size>0 && stats.size<=MAX_FILE,'registry file exceeds size limit');
    const b=Buffer.alloc(stats.size+1);
    const n=fs.readSync(fd,b,0,b.length,null);
    assert(n===stats.size && fs.fstatSync(fd).size===stats.size,'file changed while reading');
    return b.subarray(0,n);
  } finally {fs.closeSync(fd);}
}
function safePath(root, relative) {
  const parts=relative.split('/');
  assert(parts.every(p=>p && p!=='.' && p!=='..' && !p.includes('\\')),'unsafe path');
  let file=root;
  for (const p of parts.slice(0,-1)) {
    file=path.join(file,p);
    const s=fs.lstatSync(file);
    assert(s.isDirectory()&&!s.isSymbolicLink(),'unsafe registry directory: '+file);
  }
  return path.join(file,parts.at(-1));
}
function entryPath(d) {
  const [ns,name]=idParts(d.id);
  assert(['agent','tool'].includes(d.kind),'invalid descriptor kind');
  return 'entries/'+d.kind+'/'+ns+'/'+name+'.json';
}
// Scan only the signed snapshot's data tree. Unexpected files/paths are rejected rather than ignored.
function scanTree(dir, expectedDirectories, relative='entries', depth=0) {
  assert(depth<=3,'unexpected directory nesting');
  const out=[];
  for (const d of fs.readdirSync(dir,{withFileTypes:true})) {
    assert(!d.isSymbolicLink(),'symlink in registry data');
    const p=path.join(dir,d.name), rel=relative+'/'+d.name;
    if (d.isDirectory()) {
      assert(expectedDirectories.has(rel),'unexpected registry directory');
      out.push(...scanTree(p,expectedDirectories,rel,depth+1));
    }
    else {
      assert(d.isFile(),'non-regular file in registry data');
      out.push(rel);
    }
    assert(out.length<=1000,'too many registry files');
  }
  return out;
}
function readonly(value) {
  if (typeof value==='object'&&value!==null) {
    for (const v of Object.values(value)) readonly(v);
    Object.freeze(value);
  }
  return value;
}
export function loadRegistry(directory, trustedPublicKeyPath, options={}) {
  assert(trustedPublicKeyPath!==undefined,'a trusted public key path is required');
  const trustedKey=parseCanonicalJSON(readFileSafe(path.resolve(trustedPublicKeyPath)));
  verifyPublicJwk(trustedKey);
  const root=realDir(directory);
  const snapshot=parseCanonicalJSON(readFileSafe(safePath(root,'snapshot.json')));
  validateSnapshot(verifyEnvelope(snapshot,trustedKey));
  assert(Date.parse(snapshot.body.issued_at)<=Date.now()+300000,'snapshot has a future issue time');
  const minimum=options.minimumSequence??1;
  assert(Number.isSafeInteger(minimum)&&minimum>0,'invalid minimum sequence');
  assert(snapshot.body.sequence>=minimum,'snapshot sequence below independent checkpoint');
  if (options.expectedSnapshot!==undefined) {
    assert(typeof options.expectedSnapshot==='string'&&hexDigest.test(options.expectedSnapshot),'invalid expected snapshot ID');
    assert(snapshot.entry_id===options.expectedSnapshot,'snapshot ID differs from independent checkpoint');
  }
  const entryDirectory=safePath(root,'entries/.check');
  const expected=snapshot.body.entries.map(entryPath).sort();
  const expectedDirectories=new Set(expected.flatMap(p=>{const parts=p.split('/'); return [parts.slice(0,2).join('/'),parts.slice(0,3).join('/')];}));
  const actual=scanTree(path.dirname(entryDirectory),expectedDirectories).sort();
  assert(actual.length===expected.length && actual.every((p,i)=>p===expected[i]),'entry tree differs from signed snapshot');
  const entries=new Map();
  let total=0;
  for (const d of snapshot.body.entries) {
    const raw=readFileSafe(safePath(root,entryPath(d)));
    assert((total+=raw.length)<=MAX_TOTAL,'registry entries exceed aggregate size limit');
    const env=parseCanonicalJSON(raw);
    validateEntry(verifyEnvelope(env,trustedKey));
    assert(d.entry_id===env.entry_id&&d.id===env.body.id&&d.kind===env.body.kind,'descriptor mismatch with entry');
    assert(Date.parse(env.body.issued_at)<=Date.parse(snapshot.body.issued_at),'entry is newer than snapshot');
    entries.set(descriptorKey(d),readonly(env));
  }
  for (const env of entries.values()) {
    const {body}=env;
    if(body.kind==='agent') for(const id of body.tools) assert(entries.has('tool:'+id),'agent references an unknown tool');
    if(body.deprecation?.replacement) assert(entries.has(body.kind+':'+body.deprecation.replacement),'replacement not in catalog');
  }
  const all=Object.freeze([...entries.values()]);
  return Object.freeze({
    trustedKey:readonly(trustedKey), snapshot:readonly(snapshot), all,
    get(kind,id) {idParts(id);return entries.get(kind+':'+id);},
    tools(capability) {
      if(capability!==undefined) assert(typeof capability==='string'&&capabilityPattern.test(capability),'invalid capability filter');
      return all.filter(e=>e.body.kind==='tool'&&(capability===undefined||e.body.capabilities.includes(capability)));
    }
  });
}

export function mirrorRegistry(registry, target) {
  const dest=path.resolve(target);
  // Exclusive mkdir; never overwrite or delete pre-existing user directories.
  fs.mkdirSync(dest,{mode:0o700});
  try {
    fs.mkdirSync(path.join(dest,'entries'),{mode:0o700});
    for(const env of registry.all) {
      const file=path.join(dest,entryPath(env.body));
      fs.mkdirSync(path.dirname(file),{recursive:true,mode:0o700});
      fs.writeFileSync(file,jcs(env)+'\n',{flag:'wx',mode:0o600});
    }
    // Write the snapshot last so incomplete copies never verify.
    fs.writeFileSync(path.join(dest,'snapshot.json'),jcs(registry.snapshot)+'\n',{flag:'wx',mode:0o600});
    return dest;
  } catch(error) {
    // Keep only the incomplete newly created output; never delete files potentially changed by another process.
    throw new Error('mirror incomplete; no valid snapshot was guaranteed: '+error.message);
  }
}
const headers={
  'Content-Type':'application/json; charset=utf-8','X-Content-Type-Options':'nosniff',
  'Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'",
};
function send(res,status,body,extra={}) {
  const content=Buffer.from(JSON.stringify(body),'utf8');
  res.writeHead(status,{...headers,...extra,'Content-Length':content.length});
  res.end(content);
}
function getId(encoded) {
  let value;
  try{value=decodeURIComponent(encoded);}catch{throw new Error('invalid URL encoding');}
  idParts(value);return value;
}
export function createRegistryServer(registry) {
  const server=http.createServer({maxHeaderSize:8192,requestTimeout:5000,headersTimeout:4000,keepAliveTimeout:1000},(req,res)=>{
    // Reject non-origin-form requests and dot segments before URL normalization.
    if(!req.url||req.url.length>2048||!req.url.startsWith('/')||req.url.startsWith('//')||
      /(?:^|\/)(?:\.|%2e){1,2}(?:\/|\?|$)/i.test(req.url)||req.url.includes('\\')) {
      return send(res,400,{error:'INVALID_URL'});
    }
    if(req.method!=='GET') return send(res,405,{error:'METHOD_NOT_ALLOWED'},{Allow:'GET'});
    if(req.headers['transfer-encoding']!==undefined|| (req.headers['content-length']!==undefined&&req.headers['content-length']!=='0')) {
      return send(res,400,{error:'REQUEST_BODY_NOT_ALLOWED'},{Connection:'close'});
    }
    try{
      const url=new URL(req.url,'http://localhost');
      const route=url.pathname.startsWith('/v1/')?url.pathname.slice(3):url.pathname;
      if(route==='/tools') {
        const names=[...url.searchParams.keys()];
        assert(names.length<=1&&names.every(n=>n==='capability'),'unknown or repeated query');
        return send(res,200,{entries:registry.tools(url.searchParams.has('capability')?url.searchParams.get('capability'):undefined),snapshot_id:registry.snapshot.entry_id});
      }
      assert(url.search==='','unexpected query');
      if(route==='/agents') return send(res,200,{entries:registry.all.filter(e=>e.body.kind==='agent'),snapshot_id:registry.snapshot.entry_id});
      if(route==='/healthz') return send(res,200,{status:'ok',sequence:registry.snapshot.body.sequence});
      if(route==='/snapshot') return send(res,200,registry.snapshot);
      const match=/^\/(agents|tools)\/([^/]+)$/.exec(route);
      if(match) {
        const entry=registry.get(match[1]==='agents'?'agent':'tool',getId(match[2]));
        return entry?send(res,200,entry):send(res,404,{error:'NOT_FOUND'});
      }
      return send(res,404,{error:'NOT_FOUND'});
    }catch {
      return send(res,400,{error:'INVALID_QUERY_OR_ID'});
    }
  });
  server.maxHeadersCount=50;
  server.maxConnections=100;
  server.requestTimeout=5000;
  return server;
}
export function serverListen(server,port=8788,host='127.0.0.1') {
  assert(host==='127.0.0.1'||host==='::1','registry binds to loopback only; add a separately configured TLS reverse proxy for deployment');
  assert(Number.isSafeInteger(port)&&port>=0&&port<=65535,'invalid listen port');
  return new Promise((resolve,reject)=>{
    const error=e=>reject(e);
    server.once('error',error);
    server.listen(port,host,()=>{server.off('error',error);resolve(server.address());});
  });
}
