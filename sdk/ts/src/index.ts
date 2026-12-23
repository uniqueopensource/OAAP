import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import type { JsonWebKey } from "node:crypto";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type Decision = "ALLOW" | "DENY" | "HOLD" | "APPROVE" | "EXPIRE" | "OUTCOME";
export interface ReceiptBody {
  version: "oaap/0.1"; principal: string; agent: string; grant_id: string;
  invocation_id: string; idempotency_key: string; tool: string;
  argument_digest: string; correlation_id: string; data_scope: string; dry_run: boolean; action_digest: string; decision: Decision;
  reason: string; sequence: number; previous_receipt_id: string | null;
  created_at: string; outcome?: "SUCCEEDED" | "FAILED" | "UNKNOWN" | "SIMULATED";
  result_digest?: string; approver?: string; approval_reason_digest?: string;
}
export interface Receipt { body: ReceiptBody; receipt_id: string; signature: string; kid: string }
export interface TrustedKey extends JsonWebKey { kty: "OKP"; crv: "Ed25519"; x: string; kid: string }
export interface Checkpoint { principal: string; sequence: number; receipt_id: string | null }
export interface SignedCheckpoint {
  body: {version:"oaap/0.1"; principal:string; sequence:number; head_receipt_id:string|null; issued_at:string};
  checkpoint_id:string; signature:string; kid:string;
}
export interface Capability {
  tool: string; description: string; data_scopes: string[]; risk: "low" | "medium" | "high";
  cost_minor: number; currency: "USD"; approval_required: boolean;
}
export interface Manifest { version: "oaap/0.1"; capabilities: Capability[] }
export interface Invocation {
  tool: string; data_scope: string; arguments: Record<string, Json>;
  idempotency_key: string; correlation_id: string; dry_run?: boolean;
}
export interface InvocationResult {
  invocation_id: string; decision: Decision; receipt: Receipt;
  result?: Json; outcome_receipt?: Receipt;
}
export interface GrantRequest {
  principal: string; agent: string; tools: string[]; data_scopes: string[];
  expires_at: string; budget_minor: number; currency: "USD"; parent_grant_id?: string; cnf?: { jkt: string };
}
export interface GrantResponse { grant_id: string; token: string; [key: string]: unknown }
export class OAAPError extends Error {
  constructor(readonly code: string, message: string, readonly status?: number, readonly detail?: unknown) {
    super(message); this.name = "OAAPError";
  }
}

function assertUnicode(s: string): void {
  for (let i=0; i<s.length; i++) {
    const n = s.charCodeAt(i);
    if (n >= 0xd800 && n <= 0xdbff) {
      if (++i >= s.length || s.charCodeAt(i) < 0xdc00 || s.charCodeAt(i) > 0xdfff)
        throw new TypeError("Lone surrogate");
    } else if (n >= 0xdc00 && n <= 0xdfff) throw new TypeError("Lone surrogate");
  }
}
function quote(s: string): string { assertUnicode(s); return JSON.stringify(s); }
/** RFC 8785 subset for I-JSON safe-integer application values; no normalization. */
export function canonicalize(value: unknown): string {
  const active = new Set<object>();
  function encode(v: unknown, depth=0): string {
    if (depth>128) throw new TypeError("JSON too deeply nested");
    if (v === null) return "null";
    if (typeof v === "string") return quote(v);
    if (typeof v === "boolean") return String(v);
    if (typeof v === "number") {
      if (!Number.isSafeInteger(v)) throw new TypeError("Only safe integer JSON numbers are supported");
      return JSON.stringify(v);
    }
    if (typeof v !== "object") throw new TypeError("Not a JSON value");
    if (active.has(v)) throw new TypeError("Cyclic JSON value");
    active.add(v);
    try {
      if (Array.isArray(v)) {
        if (Object.getOwnPropertySymbols(v).length || Object.keys(v).length !== v.length) throw new TypeError("Non-JSON array");
        const values: string[] = [];
        for (let i = 0; i < v.length; i++) {
          const d = Object.getOwnPropertyDescriptor(v, String(i));
          if (!d || !("value" in d) || !d.enumerable) throw new TypeError("Non-JSON array");
          values.push(encode(d.value,depth+1));
        }
        return "[" + values.join(",") + "]";
      }
      if (Object.getPrototypeOf(v) !== Object.prototype && Object.getPrototypeOf(v) !== null)
        throw new TypeError("Only plain JSON objects are supported");
      if (Object.getOwnPropertySymbols(v).length) throw new TypeError("Non-JSON object symbol");
      // ECMAScript default sort compares UTF-16 code units, exactly JCS order.
      const obj = v as Record<string, unknown>;
      const entries = Object.getOwnPropertyNames(obj).sort().map(key => {
        const d = Object.getOwnPropertyDescriptor(obj, key)!;
        if (!d.enumerable || !("value" in d)) throw new TypeError("Non-JSON object property");
        return quote(key) + ":" + encode(d.value,depth+1);
      });
      return "{" + entries.join(",") + "}";
    } finally { active.delete(v); }
  }
  return encode(value);
}
/** Parse bounded-profile wire JSON, rejecting duplicate fields before parsing changes their meaning. */
export function parseJson(text: string): Json {
  let at=0;
  const skip=()=>{while(at<text.length && (text[at]===" " || text[at]==="\n" || text[at]==="\r" || text[at]==="\t")) at++;};
  const consume=(char:string)=>{skip();if(text[at++]!==char) throw new TypeError("Invalid JSON");};
  function str(): string {
    skip();const begin=at;if(text[at++]!=='"') throw new TypeError("Invalid JSON string");
    while(at<text.length) {
      const char=text[at++];
      if(char==="\\") {at++;continue;}
      if(char==='"') {
        const value=JSON.parse(text.slice(begin,at));
        assertUnicode(value);
        return value;
      }
    }
    throw new TypeError("Unterminated JSON string");
  }
  function val(depth:number):Json {
    if(depth>128) throw new TypeError("JSON too deeply nested");
    skip();const char=text[at];
    if(char==='"') return str();
    if(char==="{") {
      at++;const object:Record<string,Json>={};const keys=new Set<string>();skip();
      if(text[at]==="}") {at++;return object;}
      for(;;) {
        const key=str();if(keys.has(key)) throw new TypeError("Duplicate JSON field");keys.add(key);consume(":");
        Object.defineProperty(object,key,{value:val(depth+1),enumerable:true,writable:true,configurable:true});skip();
        if(text[at]==="}") {at++;return object;}
        consume(",");
      }
    }
    if(char==="[") {
      at++;const array:Json[]=[];skip();if(text[at]==="]") {at++;return array;}
      for(;;) {array.push(val(depth+1));skip();if(text[at]==="]"){at++;return array;}consume(",");}
    }
    for(const [literal,value] of [["true",true],["false",false],["null",null]] as const) {
      if(text.startsWith(literal,at)) {at+=literal.length;return value;}
    }
    const m=/-?(?:0|[1-9][0-9]*)/y;m.lastIndex=at;const match=m.exec(text);
    if(!match) throw new TypeError("Invalid JSON value");
    at=m.lastIndex;const number=Number(match[0]);if(!Number.isSafeInteger(number)) throw new TypeError("Unsafe integer");
    return number;
  }
  const parsed=val(0);skip();if(at!==text.length) throw new TypeError("Trailing invalid JSON");
  return parsed;
}
export function digest(value: unknown): string {
  return createHash("sha256").update(canonicalize(value), "utf8").digest("hex");
}
const hex = /^[0-9a-f]{64}$/;
const id = (v: unknown): v is string => typeof v === "string" && v.length > 0;
function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function exactKeys(value: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): boolean {
  const all = new Set([...required,...optional]);
  return required.every(k => Object.hasOwn(value,k)) && Object.keys(value).every(k => all.has(k));
}
function fail(message: string): never { throw new OAAPError("INVALID_RECEIPT",message); }
function base64url(value: unknown, length: number): Buffer {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) fail("Invalid base64url");
  const bytes = Buffer.from(value,"base64url");
  if (bytes.length !== length || bytes.toString("base64url") !== value) fail("Invalid base64url length/encoding");
  return bytes;
}
const required = ["version","principal","agent","grant_id","invocation_id","idempotency_key","tool","argument_digest","correlation_id","data_scope","dry_run","action_digest","decision","reason","sequence","previous_receipt_id","created_at"];
const optional = ["outcome","result_digest","approver","approval_reason_digest"];
function validateBody(b: unknown): asserts b is ReceiptBody {
  if (!isObject(b) || !exactKeys(b,required,optional) || b.version!=="oaap/0.1") fail("Invalid receipt body fields");
  for (const key of ["principal","agent","grant_id","invocation_id","idempotency_key","tool","correlation_id","data_scope","reason"])
    if (!id(b[key])) fail("Invalid receipt body " + key);
  if (!id(b.argument_digest) || !hex.test(b.argument_digest)) fail("Invalid argument digest");
  if (!id(b.action_digest) || !hex.test(b.action_digest) || typeof b.dry_run!=="boolean") fail("Invalid action binding");
  if ("approval_reason_digest" in b && (!id(b.approval_reason_digest) || !hex.test(b.approval_reason_digest))) fail("Invalid approval reason digest");
  if (!Number.isSafeInteger(b.sequence) || (b.sequence as number)<1) fail("Invalid sequence");
  if (!(b.previous_receipt_id===null || (id(b.previous_receipt_id) && hex.test(b.previous_receipt_id)))) fail("Invalid previous receipt ID");
  if ((b.sequence===1)!==(b.previous_receipt_id===null)) fail("Invalid genesis link");
  if (!id(b.created_at) || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(b.created_at) || !Number.isFinite(Date.parse(b.created_at))) fail("Invalid UTC timestamp");
  if (!["ALLOW","DENY","HOLD","APPROVE","EXPIRE","OUTCOME"].includes(b.decision as string)) fail("Invalid decision");
  if ("outcome" in b && !["SUCCEEDED","FAILED","UNKNOWN","SIMULATED"].includes(b.outcome as string)) fail("Invalid outcome");
  if (b.decision==="OUTCOME" && !("outcome" in b)) fail("Missing outcome");
  if ("result_digest" in b && (!id(b.result_digest) || !hex.test(b.result_digest))) fail("Invalid result digest");
  if ("approver" in b && !id(b.approver)) fail("Invalid approver");
}
export function verifyReceipt(receipt: unknown, key: TrustedKey): Receipt {
  try {
    if (!isObject(receipt) || !exactKeys(receipt,["body","receipt_id","signature","kid"])) fail("Malformed envelope");
    const {body,receipt_id,signature,kid} = receipt;
    if (!id(kid) || !key || key.kid!==kid || key.kty!=="OKP" || key.crv!=="Ed25519" || "d" in key || (key.alg!==undefined && key.alg!=="EdDSA")) fail("Untrusted key");
    base64url(key.x,32);
    if (!id(receipt_id) || !hex.test(receipt_id)) fail("Invalid receipt ID");
    validateBody(body);
    const payload = Buffer.from(canonicalize(body),"utf8");
    if (createHash("sha256").update(payload).digest("hex") !== receipt_id) fail("Receipt ID mismatch");
    const publicKey = createPublicKey({key:{kty:key.kty,crv:key.crv,x:key.x},format:"jwk"});
    if (createHash("sha256").update(publicKey.export({format:"der",type:"spki"})).digest("hex")!==kid) fail("Wrong key fingerprint");
    if (!verifySignature(null,payload,publicKey,base64url(signature,64))) fail("Invalid Ed25519 signature");
    return receipt as unknown as Receipt;
  } catch (error) {
    if (error instanceof OAAPError) throw error;
    throw new OAAPError("INVALID_RECEIPT","Receipt verification failed");
  }
}
function validCheckpoint(c: Checkpoint): boolean {
  return id(c.principal) && Number.isSafeInteger(c.sequence) && c.sequence >= 0 &&
    (c.sequence === 0 ? c.receipt_id === null : id(c.receipt_id) && hex.test(c.receipt_id));
}
/** Verify a signed head snapshot before retaining it outside the gateway. */
export function verifyCheckpoint(value: unknown, key: TrustedKey): Checkpoint {
  try {
    if (!isObject(value) || !exactKeys(value,["body","checkpoint_id","signature","kid"]) || value.kid!==key.kid || key.kty!=="OKP" || key.crv!=="Ed25519" || "d" in key || (key.alg!==undefined && key.alg!=="EdDSA")) fail("Invalid signed checkpoint");
    if (!isObject(value.body) || !exactKeys(value.body,["version","principal","sequence","head_receipt_id","issued_at"]) || value.body.version!=="oaap/0.1" || typeof value.body.issued_at!=="string" || !Number.isFinite(Date.parse(value.body.issued_at))) fail("Invalid checkpoint body");
    const cp = {principal:value.body.principal,sequence:value.body.sequence,receipt_id:value.body.head_receipt_id} as Checkpoint;
    if (!validCheckpoint(cp)) fail("Invalid checkpoint head");
    base64url(key.x,32);
    const pub=createPublicKey({key:{kty:key.kty,crv:key.crv,x:key.x},format:"jwk"});
    if (createHash("sha256").update(pub.export({type:"spki",format:"der"})).digest("hex")!==key.kid) fail("Wrong key fingerprint");
    const payload=Buffer.from("OAAP-CHECKPOINT-V1\0"+canonicalize(value.body),"utf8");
    if (createHash("sha256").update(payload).digest("hex")!==value.checkpoint_id || !verifySignature(null,payload,pub,base64url(value.signature,64))) fail("Wrong checkpoint ID or signature");
    return cp;
  } catch (error) {
    if (error instanceof OAAPError) throw error;
    throw new OAAPError("INVALID_RECEIPT","Checkpoint verification failed");
  }
}
/** Validate the exact invocation binding after verifying the signature. */
export function verifyAction(receipt: unknown, key: TrustedKey, request: Invocation): Receipt {
  const r=verifyReceipt(receipt,key);
  const normalized={tool:request.tool,data_scope:request.data_scope,arguments:request.arguments,idempotency_key:request.idempotency_key,correlation_id:request.correlation_id,dry_run:request.dry_run??false};
  if (r.body.tool!==normalized.tool || r.body.data_scope!==normalized.data_scope || r.body.idempotency_key!==normalized.idempotency_key ||
      r.body.correlation_id!==normalized.correlation_id || r.body.dry_run!==normalized.dry_run || r.body.argument_digest!==digest(normalized.arguments) || r.body.action_digest!==digest(normalized)) fail("Invocation binding mismatch");
  return r;
}
/** Verify continuity from independently held start and optionally match independently held expected head. */
export function verifyChain(receipts: unknown[], keys: ReadonlyMap<string,TrustedKey>, start: Checkpoint, expectedHead?: Checkpoint): Checkpoint {
  if (!validCheckpoint(start) || (expectedHead && (!validCheckpoint(expectedHead) || expectedHead.principal!==start.principal))) fail("Invalid checkpoint");
  let head = {...start};
  for (const candidate of receipts) {
    if (!isObject(candidate) || typeof candidate.kid!=="string") fail("Missing receipt kid");
    const key = keys.get(candidate.kid);
    if (!key) fail("Unknown key ID");
    const r = verifyReceipt(candidate,key);
    if (r.body.principal!==head.principal || r.body.sequence!==head.sequence+1 || r.body.previous_receipt_id!==head.receipt_id) fail("Receipt chain gap, fork or wrong principal");
    head = {principal:r.body.principal,sequence:r.body.sequence,receipt_id:r.receipt_id};
  }
  if (expectedHead && (head.sequence!==expectedHead.sequence || head.receipt_id!==expectedHead.receipt_id)) fail("Head mismatch; receipt chain incomplete or divergent");
  return head;
}

function validateBase(base: string): URL {
  const url = new URL(base);
  const loopback = ["localhost","127.0.0.1","[::1]"].includes(url.hostname);
  if (!(url.protocol==="https:" || (url.protocol==="http:" && loopback)) || url.username || url.password || url.search || url.hash || !["","/"].includes(url.pathname))
    throw new TypeError("Use an HTTPS origin (loopback HTTP allowed)");
  return url;
}
class Transport {
  private readonly origin: string;
  private readonly credential?: string;
  constructor(baseUrl: string, credential?: string, private readonly timeoutMs=10_000) {
    this.origin=validateBase(baseUrl).origin;
    this.credential=credential;
    if (!Number.isFinite(timeoutMs) || timeoutMs<=0) throw new TypeError("Invalid timeout");
    if (credential!==undefined && (!credential || /[\x00-\x20\x7f]/.test(credential))) throw new TypeError("Invalid credential");
  }
  protected async request<T>(method:string,path:string,body?:unknown,authenticated=true):Promise<T> {
    const headers: Record<string,string> = {accept:"application/json"};
    if (authenticated) {
      if (!this.credential) throw new OAAPError("MISSING_CREDENTIAL","Authentication required");
      headers.authorization = "Bearer " + this.credential;
    }
    if (body!==undefined) headers["content-type"]="application/json";
    const payload = body===undefined ? undefined : canonicalize(body);
    let res: Response;
    try { res=await fetch(this.origin+path,{method,headers,body:payload,redirect:"error",signal:AbortSignal.timeout(this.timeoutMs)}); }
    catch { throw new OAAPError("TRANSPORT_ERROR","OAAP gateway request failed; outcome may be unknown"); }
    // Read response incrementally so a compromised gateway cannot allocate unbounded payloads.
    let data: unknown;
    try {
      const reader=res.body?.getReader();
      let length=0;
      const chunks: Uint8Array[]=[];
      if (reader) for (;;) {
        const {value,done}=await reader.read();
        if (done) break;
        length+=value.byteLength;
        if (length>4_194_304) { await reader.cancel(); throw new Error("Too large"); }
        chunks.push(value);
      }
      const decoded=new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks));
      data=parseJson(decoded);
    } catch { throw new OAAPError("INVALID_RESPONSE","Gateway response is not bounded valid JSON",res.status); }
    if (!res.ok) {
      const e=isObject(data)?data:{};
      const nested=isObject(e.error)?e.error:e;
      const candidate=typeof e.error==="string"?e.error:nested.code;
      const code=typeof candidate==="string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(candidate)?candidate:"HTTP_"+res.status;
      // Do not include arbitrary server descriptions that might echo credentials or arguments.
      throw new OAAPError(code,"OAAP gateway rejected request",res.status);
    }
    return data as T;
  }
  manifest():Promise<Manifest> { return this.request("GET","/v1/manifest",undefined,false); }
  /** Discovery only; pin a key out of band before verification. */
  discoverKeys():Promise<{keys:TrustedKey[]}> { return this.request("GET","/v1/keys",undefined,false); }
}
export class AgentClient extends Transport {
  invoke(input: Invocation):Promise<InvocationResult> { return this.request("POST","/v1/invoke",input); }
}
export class AdminClient extends Transport {
  grant(input: GrantRequest):Promise<GrantResponse> { return this.request("POST","/v1/grants",input); }
  approvalDetails(invocationId:string):Promise<unknown> { return this.request("GET","/v1/approvals/"+encodeURIComponent(invocationId)); }
  approve(invocationId:string, decision:"approve"|"deny", reason:string):Promise<InvocationResult> {
    return this.request("POST","/v1/approvals/"+encodeURIComponent(invocationId),{decision,reason});
  }
  revoke(grantId:string):Promise<unknown> { return this.request("POST","/v1/revoke",{grant_id:grantId}); }
  checkpoint(principal:string):Promise<SignedCheckpoint> { return this.request("GET","/v1/checkpoints?principal="+encodeURIComponent(principal)); }
  receipts(principal:string):Promise<{receipts:Receipt[]}> { return this.request("GET","/v1/receipts?principal="+encodeURIComponent(principal)); }
}
