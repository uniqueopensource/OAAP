import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, timingSafeEqual, type JsonWebKey, type KeyObject } from 'node:crypto';

export const VERSION = 'oaap/0.1' as const;
export const CAPABILITIES = [
  { tool: 'crm.read', description: 'Read a synthetic local CRM record', data_scopes: ['demo'], risk: 'low', cost_minor: 1, currency: 'USD', approval_required: false },
  { tool: 'crm.delete', description: 'Delete a synthetic local CRM record', data_scopes: ['demo'], risk: 'high', cost_minor: 5, currency: 'USD', approval_required: true },
] as const;

export type Json = null | boolean | string | number | Json[] | { [key: string]: Json };
export type Decision = 'ALLOW' | 'DENY' | 'HOLD' | 'APPROVE' | 'EXPIRE' | 'OUTCOME';
export type ReceiptBody = {
  version: typeof VERSION; principal: string; agent: string; grant_id: string;
  invocation_id: string; idempotency_key: string; tool: string; argument_digest: string;
  correlation_id: string; data_scope: string; action_digest: string; dry_run: boolean; decision: Decision; reason: string; sequence: number;
  previous_receipt_id: string | null; created_at: string; outcome?: 'SUCCEEDED' | 'FAILED' | 'UNKNOWN' | 'SIMULATED';
  result_digest?: string; approver?: string; approval_reason_digest?: string;
};
export type CheckpointBody = {version: typeof VERSION; principal:string;sequence:number;head_receipt_id:string|null;issued_at:string};
export type Checkpoint = {body:CheckpointBody;checkpoint_id:string;signature:string;kid:string};
export type Receipt = { body: ReceiptBody; receipt_id: string; signature: string; kid: string };
export type SigningKeys = { privateKey: KeyObject; publicKey: KeyObject; kid: string; jwk: JsonWebKey & { kid: string } };

function validString(value: string) {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = value.charCodeAt(++i);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error('Lone surrogate');
    } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error('Lone surrogate');
  }
}
/** RFC 8785 canonicalization restricted to the protocol's safe-integer JSON profile. */
export function canonical(value: unknown): string {
  if (value === null || typeof value === 'boolean') return String(value);
  if (typeof value === 'string') { validString(value); return JSON.stringify(value); }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('Expected safe integer');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (typeof value === 'object' && value !== null && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return '{' + Object.keys(value).sort().map(key => {
      validString(key); return JSON.stringify(key) + ':' + canonical((value as Record<string, unknown>)[key]);
    }).join(',') + '}';
  }
  throw new Error('Not canonical JSON');
}
export const sha256 = (value: string | Uint8Array) => createHash('sha256').update(value).digest('hex');
export const digest = (value: unknown) => sha256(canonical(value));

export function keysFromPem(pem: string): SigningKeys {
  const privateKey = createPrivateKey(pem);
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Expected Ed25519');
  const publicKey = createPublicKey(privateKey);
  const jwk = publicKey.export({ format: 'jwk' });
  const kid = sha256(publicKey.export({ type: 'spki', format: 'der' }));
  return { privateKey, publicKey, kid, jwk: { ...jwk, kid } };
}
export function newPrivatePem(): string {
  return generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}
export function seal(body: ReceiptBody, keys: SigningKeys): Receipt {
  const bytes = Buffer.from(canonical(body), 'utf8');
  return { body, receipt_id: sha256(bytes), signature: sign(null, bytes, keys.privateKey).toString('base64url'), kid: keys.kid };
}
export function verifyReceipt(receipt: Receipt, trusted: JsonWebKey & { kid: string }): boolean {
  try {
    if (receipt.kid !== trusted.kid || trusted.kty !== 'OKP' || trusted.crv !== 'Ed25519' || !/^[A-Za-z0-9_-]{86}$/.test(receipt.signature)) return false;
    const key = createPublicKey({ key: trusted, format: 'jwk' });
    if (sha256(key.export({ type: 'spki', format: 'der' })) !== trusted.kid) return false;
    const bytes = Buffer.from(canonical(receipt.body), 'utf8');
    const signature = Buffer.from(receipt.signature, 'base64url');
    return signature.toString('base64url') === receipt.signature && receipt.receipt_id === sha256(bytes) && verify(null, bytes, key, signature);
  } catch { return false; }
}
function checkpointBytes(body:CheckpointBody): Buffer {return Buffer.from('OAAP-CHECKPOINT-V1\0'+canonical(body),'utf8');}
export function signCheckpoint(body:CheckpointBody,keys:SigningKeys):Checkpoint {
  const bytes=checkpointBytes(body);
  return {body,checkpoint_id:sha256(bytes),signature:sign(null,bytes,keys.privateKey).toString('base64url'),kid:keys.kid};
}
export function verifyCheckpoint(checkpoint:Checkpoint,trusted:JsonWebKey&{kid:string}) {
  try {
    if (checkpoint.kid!==trusted.kid || trusted.kty!=='OKP' || trusted.crv!=='Ed25519' || !/^[A-Za-z0-9_-]{86}$/.test(checkpoint.signature)) return false;
    const key=createPublicKey({key:trusted,format:'jwk'});
    if (sha256(key.export({type:'spki',format:'der'}))!==trusted.kid) return false;
    const sig=Buffer.from(checkpoint.signature,'base64url'),bytes=checkpointBytes(checkpoint.body);
    return sig.toString('base64url')===checkpoint.signature && checkpoint.checkpoint_id===sha256(bytes)&&verify(null,bytes,key,sig);
  } catch {return false;}
}
export const encode = (value: unknown) => Buffer.from(canonical(value), 'utf8').toString('base64url');
export const parseJsonSegment = (value: string): unknown => {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid encoding');
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw new Error('Noncanonical encoding');
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
};
export function sameSecret(value: string, expected: string): boolean {
  return timingSafeEqual(createHash('sha256').update(value).digest(), createHash('sha256').update(expected).digest());
}
