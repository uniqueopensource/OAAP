import { z } from 'zod';
import { canonical } from './protocol.ts';
const value = z.string().min(1).max(128).refine(s => { try { canonical(s); return true; } catch { return false; } }, 'Invalid Unicode');
const identifier = value.regex(/^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$/);
const uniqueList = z.array(identifier).min(1).max(32).refine(x => new Set(x).size === x.length, 'Duplicate');
const date = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/).refine(s => !Number.isNaN(Date.parse(s)) && new Date(s).toISOString().replace('.000Z', 'Z') === s.replace('.000Z','Z'), 'Invalid UTC timestamp');
export const grantSchema = z.strictObject({
  principal: identifier, agent: identifier, tools: uniqueList, data_scopes: uniqueList,
  expires_at: date, budget_minor: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
  currency: z.literal('USD'), parent_grant_id: identifier.optional(),
  cnf: z.strictObject({ jkt: value }).optional(),
});
export const invokeSchema = z.strictObject({
  tool: identifier, data_scope: identifier, arguments: z.record(z.string(), z.unknown()).refine(a => { try { canonical(a); return true; } catch { return false; } }, 'Arguments not in safe JSON profile'),
  idempotency_key: identifier, correlation_id: identifier, dry_run: z.boolean().optional(),
});
export const crmArgsSchema = z.strictObject({record_id: identifier});
export const approvalSchema = z.strictObject({decision: z.enum(['approve','deny']), reason: z.string().trim().min(1).max(500).refine(s => { try { canonical(s); return true; } catch { return false; } })});
export const revokeSchema = z.strictObject({grant_id: identifier});
export const principalQuerySchema = z.strictObject({principal: identifier});
export const invocationParamsSchema = z.strictObject({invocation_id: identifier});
export const jwtSchema = z.strictObject({
  iss: z.literal('oaap-gateway'), aud: z.literal('oaap/v1'), sub: identifier, act: z.strictObject({sub: identifier}),
  jti: identifier, exp: z.number().int(), grant_id: identifier, scope: uniqueList,
});
export type GrantRequest = z.infer<typeof grantSchema>;
export type InvocationRequest = z.infer<typeof invokeSchema>;
