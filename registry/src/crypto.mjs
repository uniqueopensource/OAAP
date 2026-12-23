import { createHash, createPublicKey, sign, verify } from 'node:crypto';

export function assert(condition, message) {
  if (!condition) throw new Error(message);
}
export function validText(value) {
  // JSON strings cannot contain unpaired UTF-16 surrogates under I-JSON/JCS.
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      assert(i + 1 < value.length, 'unpaired surrogate');
      const next = value.charCodeAt(++i);
      assert(next >= 0xdc00 && next <= 0xdfff, 'unpaired surrogate');
    } else assert(c < 0xdc00 || c > 0xdfff, 'unpaired surrogate');
  }
}
export function jcs(value, depth = 0) {
  assert(depth <= 64, 'JSON nesting too deep');
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') { validText(value); return JSON.stringify(value); }
  if (typeof value === 'number') {
    assert(Number.isSafeInteger(value), 'only safe integer JSON numbers are permitted');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    assert(Object.keys(value).length === value.length && Object.keys(value).every((key,i)=>key===String(i)),
      'sparse or decorated array');
    return '[' + value.map(v => jcs(v, depth + 1)).join(',') + ']';
  }
  assert(typeof value === 'object' && (Object.getPrototypeOf(value) === Object.prototype ||
    Object.getPrototypeOf(value) === null), 'invalid JSON object');
  const keys = Object.keys(value).sort();
  return '{' + keys.map(k => { validText(k); return JSON.stringify(k) + ':' + jcs(value[k], depth + 1); }).join(',') + '}';
}

export function sha256(data) { return createHash('sha256').update(data).digest('hex'); }
export const hexDigest = /^[0-9a-f]{64}$/;
export function base64url(value, bytes, label) {
  assert(typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value), label + ' is not base64url');
  const b = Buffer.from(value, 'base64url');
  assert(b.length === bytes && b.toString('base64url') === value, label + ' has invalid encoding or length');
  return b;
}
export function strictShape(object, required, optional = []) {
  assert(object !== null && typeof object === 'object' && !Array.isArray(object), 'expected object');
  const keys = Object.keys(object);
  assert(required.every(k => Object.hasOwn(object, k)), 'missing required field');
  assert(keys.every(k => required.includes(k) || optional.includes(k)), 'unknown field');
}
export function publicJwk(keyObject) {
  const {kty, crv, x} = keyObject.export({format:'jwk'});
  return {kty, crv, x, kid: sha256(jcs({crv, kty, x}))};
}
export function verifyPublicJwk(key) {
  strictShape(key, ['kty','crv','x','kid']);
  assert(key.kty === 'OKP' && key.crv === 'Ed25519', 'only Ed25519 public keys supported');
  base64url(key.x, 32, 'public key');
  assert(key.kid === sha256(jcs({crv:key.crv,kty:key.kty,x:key.x})), 'key fingerprint mismatch');
  return createPublicKey({key: {kty:key.kty,crv:key.crv,x:key.x},format:'jwk'});
}
export function signEnvelope(body, privateKey, key) {
  verifyPublicJwk(key);
  const serialized = Buffer.from(jcs(body), 'utf8');
  return {body, entry_id:sha256(serialized), signature:sign(null,serialized,privateKey).toString('base64url'), kid:key.kid};
}
export function verifyEnvelope(envelope, trustedKey) {
  strictShape(envelope, ['body','entry_id','signature','kid']);
  const publicKey = verifyPublicJwk(trustedKey);
  assert(envelope.kid === trustedKey.kid, 'envelope key is not pinned');
  const serialized = Buffer.from(jcs(envelope.body), 'utf8');
  assert(hexDigest.test(envelope.entry_id) && sha256(serialized) === envelope.entry_id, 'content digest mismatch');
  assert(verify(null,serialized,publicKey,base64url(envelope.signature,64,'signature')), 'signature verification failed');
  return envelope.body;
}

// Exact canonical file format rejects duplicate keys, alternative numeric encodings, and parser ambiguities.
export function parseCanonicalJSON(raw) {
  const text = new TextDecoder('utf-8',{fatal:true}).decode(raw);
  const value = JSON.parse(text);
  assert(text === jcs(value) || text === jcs(value) + '\n', 'file is not canonical JSON');
  return value;
}
