import Fastify, { type FastifyRequest } from 'fastify';
import limiter from '@fastify/rate-limit';
import { pathToFileURL } from 'node:url';
import { CAPABILITIES, VERSION, sameSecret } from './protocol.ts';
import { AuthorityStore, AuthorityError, type StoreOptions } from './store.ts';
import { grantSchema, invokeSchema, approvalSchema, revokeSchema, principalQuerySchema, invocationParamsSchema } from './schemas.ts';
import type { z } from 'zod';
import {parseStrictJson} from './strict-json.ts';

type GatewayOptions = StoreOptions & { adminToken: string; rateLimit?: number };
function requireParsed<S extends z.ZodType>(schema: S, input: unknown): z.output<S> {
  const parsed = schema.safeParse(input);
  if (!parsed.success) throw new AuthorityError(400,'INVALID_REQUEST');
  return parsed.data;
}
function bearer(req: FastifyRequest): string {
  const h=req.headers.authorization;
  if (!h || !/^Bearer [A-Za-z0-9_.~+\/-]+=*$/.test(h) || h.length>8192) throw new AuthorityError(401,'UNAUTHORIZED');
  return h.slice(7);
}
export function createGateway(options: GatewayOptions) {
  if (typeof options.adminToken!=='string' || options.adminToken.length<32 || !/^[A-Za-z0-9_.~+\/-]+=*$/.test(options.adminToken)) throw new Error('OAAP_ADMIN_TOKEN requires at least 32 URL-safe characters');
  if (!/^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$/.test(options.approver)) throw new Error('Invalid approver ID');
  if (!Number.isSafeInteger(options.holdMs) || options.holdMs<1 || options.holdMs>86400000) throw new Error('Invalid approval TTL');
  if (options.denyTools?.some(t=>!CAPABILITIES.some(c=>c.tool===t))) throw new Error('Invalid deny tool setting');
  const rateLimit=options.rateLimit ?? 10000;
  if (!Number.isSafeInteger(rateLimit)||rateLimit<1||rateLimit>1000000) throw new Error('Invalid rate limit');
  const store=new AuthorityStore(options);
  const app=Fastify({logger:false,bodyLimit:16384,requestTimeout:15000,connectionTimeout:15000,trustProxy:false});
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser('application/json',{parseAs:'buffer'},(_req,body,done)=>{
    try {
      const payload=typeof body==='string'?body:new TextDecoder('utf-8',{fatal:true}).decode(body);
      done(null,parseStrictJson(payload));
    } catch {done(new AuthorityError(400,'INVALID_REQUEST'),undefined);}
  });
  // One fixed window for all requests together. No token is ever used as a key.
  app.register(limiter,{max:rateLimit,timeWindow:60000,keyGenerator:()=>'all',errorResponseBuilder:()=>new AuthorityError(429,'RATE_LIMITED'),
    addHeaders:{'x-ratelimit-limit':false,'x-ratelimit-remaining':false,'x-ratelimit-reset':false,'retry-after':true},
    addHeadersOnExceeding:{'x-ratelimit-limit':false,'x-ratelimit-remaining':false,'x-ratelimit-reset':false}});
  app.addHook('onSend',async (_req,reply,payload)=>{
    reply.header('Cache-Control','no-store').header('X-Content-Type-Options','nosniff');
    return payload;
  });
  function admin(req:FastifyRequest) {
    if (!sameSecret(bearer(req),options.adminToken)) throw new AuthorityError(401,'UNAUTHORIZED');
  }
  app.setErrorHandler((error, _req,reply)=>{
    if (error instanceof AuthorityError) return reply.code(error.status).send({error:error.code});
    const status = (error as {statusCode?:unknown})?.statusCode;
    if (typeof status==='number' && status>=400 && status<500) {
      return reply.code(status).send({error:'INVALID_REQUEST'});
    }
    // No stack traces, token bytes, invocation arguments or private keys go to clients or logs.
    return reply.code(503).send({error:'POLICY_UNAVAILABLE'});
  });
  // The routes load after the limiter, so it covers every one of them.
  app.register(async app=>{
    app.setNotFoundHandler({preHandler:app.rateLimit()},(_req,reply)=>reply.code(404).send({error:'NOT_FOUND'}));
    app.get('/healthz',()=>({status:'ok'}));
    app.get('/readyz',(_req,reply)=>{if(!store.ready())return reply.code(503).send({status:'unavailable'});return {status:'ready'};});
    app.get('/metrics',(_req,reply)=>reply.type('text/plain; version=0.0.4').send(store.metrics()));
    app.get('/v1/manifest',()=>({version:VERSION,capabilities:CAPABILITIES}));
    app.get('/v1/keys',()=>({keys:[store.receiptKeys.jwk]}));
    app.post('/v1/grants',async (req,reply)=>{
      admin(req); return reply.code(201).send(store.issue(requireParsed(grantSchema,req.body)));
    });
    app.post('/v1/invoke',async req=>{
      const grantId=await store.authenticate(bearer(req));
      return store.invoke(grantId,requireParsed(invokeSchema,req.body));
    });
    app.get('/v1/approvals/:invocation_id', req=>{
      admin(req); return store.approvalDetails(requireParsed(invocationParamsSchema,req.params).invocation_id);
    });
    app.post('/v1/approvals/:invocation_id', req=>{
      admin(req); return store.approve(requireParsed(invocationParamsSchema,req.params).invocation_id,requireParsed(approvalSchema,req.body));
    });
    app.post('/v1/revoke', req=>{
      admin(req); return store.revoke(requireParsed(revokeSchema,req.body).grant_id);
    });
    app.get('/v1/receipts', req=>{
      admin(req); return {receipts:store.receipts(requireParsed(principalQuerySchema,req.query).principal)};
    });
    app.get('/v1/checkpoints',req=>{
      admin(req);return store.checkpoint(requireParsed(principalQuerySchema,req.query).principal);
    });
  });
  const sweep=setInterval(()=>{try {store.sweep();} catch { /* Next request still rechecks the wall clock. */ }},Math.min(options.holdMs,1000));
  sweep.unref();
  app.addHook('onClose',async()=>{clearInterval(sweep);store.close();});
  return {app,store};
}
async function main() {
  const port=Number(process.env.OAAP_PORT??'8787');
  if (!Number.isSafeInteger(port)||port<1||port>65535) throw new Error('Invalid OAAP_PORT');
  if (!process.env.OAAP_ADMIN_TOKEN) throw new Error('OAAP_ADMIN_TOKEN must be set');
  process.umask(0o077);
  const {app}=createGateway({
    adminToken:process.env.OAAP_ADMIN_TOKEN,
    path:process.env.OAAP_DB_PATH??'./oaap.sqlite',
    approver:process.env.OAAP_APPROVER_ID??'local-admin',
    holdMs:Number(process.env.OAAP_APPROVAL_TTL_MS??60000),
    denyTools:process.env.OAAP_DENY_TOOLS?.split(',').filter(Boolean),
    rateLimit:Number(process.env.OAAP_RATE_LIMIT??10000),
  });
  await app.listen({host:'127.0.0.1',port});
  console.log('OAAP local gateway listening on http://127.0.0.1:'+port);
  const shutdown=async()=>{await app.close();};
  process.once('SIGINT',shutdown); process.once('SIGTERM',shutdown);
}
if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) main().catch(e=>{console.error('Unable to start OAAP gateway:',e instanceof Error?e.message:'configuration error');process.exitCode=1;});
