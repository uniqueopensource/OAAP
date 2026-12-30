import { DatabaseSync } from 'node:sqlite';
import { chmodSync, existsSync, lstatSync, openSync, closeSync } from 'node:fs';
import { randomUUID, sign } from 'node:crypto';
import { compactVerify } from 'jose';
import { CAPABILITIES, VERSION, canonical, digest, encode, keysFromPem, newPrivatePem, parseJsonSegment, seal, verifyReceipt, signCheckpoint, type Receipt, type ReceiptBody, type SigningKeys } from './protocol.ts';
import { crmArgsSchema, jwtSchema, type GrantRequest, type InvocationRequest } from './schemas.ts';

export class AuthorityError extends Error {
  status: number; code: string;
  constructor(status: number, code: string) { super(code); this.status = status; this.code = code; }
}
type Grant = {
  id: string; principal: string; agent: string; tools: string[]; data_scopes: string[]; exp: number;
  budget_minor: number; spent_minor: number; currency: 'USD'; parent_grant_id: string | null; revoked: boolean;
};
type InvocationRow = {id: string; grant_id: string; idem: string; action_hash: string; request: string; response: string; approval_deadline: number | null};
type DecisionResponse = {invocation_id: string; decision: ReceiptBody['decision']; receipt: Receipt; result?: unknown; outcome_receipt?: Receipt};
type Context = { grant: Grant; id: string; request: InvocationRequest };
export type StoreOptions = { path: string; approver: string; holdMs: number; denyTools?: string[]; now?: () => number; beforeCommit?: () => void };

export class AuthorityStore {
  readonly db: DatabaseSync;
  readonly receiptKeys: SigningKeys;
  readonly tokenKeys: SigningKeys;
  readonly approver: string;
  readonly holdMs: number;
  readonly denyTools: ReadonlySet<string>;
  readonly now: () => number;
  readonly beforeCommit?: () => void;
  constructor(opts: StoreOptions) {
    // Restrict file permissions before SQLite first creates the file. Use a trusted, owner-only
    // directory in deployment; SQLite WAL/SHM files follow the database's permissions.
    if (opts.path !== ':memory:') {
      if (!existsSync(opts.path)) { try { closeSync(openSync(opts.path, 'wx', 0o600)); } catch (e: any) { if (e?.code !== 'EEXIST') throw e; } }
      const stat = lstatSync(opts.path);
      if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('Database path must be a regular file');
      chmodSync(opts.path, 0o600);
    }
    this.db = new DatabaseSync(opts.path);
    this.db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
    this.approver = opts.approver; this.holdMs = opts.holdMs; this.denyTools = new Set(opts.denyTools ?? []); this.now = opts.now ?? Date.now; this.beforeCommit = opts.beforeCommit;
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS grants (
        id TEXT PRIMARY KEY, principal TEXT NOT NULL, agent TEXT NOT NULL, tools TEXT NOT NULL, data_scopes TEXT NOT NULL,
        exp INTEGER NOT NULL, budget_minor INTEGER NOT NULL CHECK(budget_minor>=0),
        spent_minor INTEGER NOT NULL DEFAULT 0 CHECK(spent_minor>=0 AND spent_minor<=budget_minor), currency TEXT NOT NULL,
        parent_grant_id TEXT REFERENCES grants(id), revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
      );
      CREATE TABLE IF NOT EXISTS receipts (
        principal TEXT NOT NULL, sequence INTEGER NOT NULL, receipt_id TEXT UNIQUE NOT NULL, envelope TEXT NOT NULL,
        PRIMARY KEY(principal, sequence)
      );
      CREATE TRIGGER IF NOT EXISTS receipts_immutable_update BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END;
      CREATE TRIGGER IF NOT EXISTS receipts_immutable_delete BEFORE DELETE ON receipts BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END;
      CREATE TABLE IF NOT EXISTS invocations (
        id TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES grants(id), idem TEXT NOT NULL, action_hash TEXT NOT NULL,
        request TEXT NOT NULL, response TEXT NOT NULL, approval_deadline INTEGER, UNIQUE(grant_id,idem)
      );
      CREATE TABLE IF NOT EXISTS crm_members(id TEXT PRIMARY KEY, content TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS held_deadline ON invocations(approval_deadline);
    `);
    const keys = this.transaction(() => {
      const receipt = this.getOrCreateKey('receipt_key');
      const token = this.getOrCreateKey('token_key');
      if (!this.db.prepare("SELECT value FROM meta WHERE key='seeded'").get()) {
        this.db.prepare('INSERT INTO crm_members VALUES (?,?)').run('record-1', canonical({ record_id: 'record-1', name: 'Synthetic record one' }));
        this.db.prepare('INSERT INTO crm_members VALUES (?,?)').run('record-2', canonical({ record_id: 'record-2', name: 'Synthetic record two' }));
        this.db.prepare('INSERT INTO crm_members VALUES (?,?)').run('demo-1', canonical({ record_id: 'demo-1', name: 'Synthetic demo record' }));
        this.db.prepare('INSERT INTO crm_members VALUES (?,?)').run('demo-2', canonical({ record_id: 'demo-2', name: 'Synthetic demo record two' }));
        this.db.prepare('INSERT INTO crm_members VALUES (?,?)').run('demo-3', canonical({ record_id: 'demo-3', name: 'Synthetic demo record three' }));
        this.db.prepare("INSERT INTO meta VALUES('seeded','true')").run();
      }
      return [receipt, token] as const;
    }, false);
    [this.receiptKeys, this.tokenKeys] = keys;
    // Windows keeps the file locked until the connection is closed.
    try { this.checkIntegrity(); } catch (e) { this.db.close(); throw e; }
  }
  private checkIntegrity() {
    const checks = this.db.prepare('PRAGMA quick_check').all() as Record<string,unknown>[];
    if (checks.some(row=>!Object.values(row).includes('ok')) || this.db.prepare('PRAGMA foreign_key_check').all().length) throw new Error('Database integrity check failed');
    let principal: string|undefined, prev: Receipt|undefined;
    const rows=this.db.prepare('SELECT principal,sequence,receipt_id,envelope FROM receipts ORDER BY principal,sequence').iterate() as Iterable<{principal:string;sequence:number;receipt_id:string;envelope:string}>;
    for (const row of rows) {
      if (row.principal!==principal) {principal=row.principal;prev=undefined;}
      const r=JSON.parse(row.envelope) as Receipt;
      if (r.body.principal!==row.principal || r.body.sequence!==row.sequence || r.body.sequence!==(prev?.body.sequence??0)+1 || r.body.previous_receipt_id!==(prev?.receipt_id??null) || r.receipt_id!==row.receipt_id || !verifyReceipt(r,this.receiptKeys.jwk)) throw new Error('Receipt chain failed integrity check');
      prev=r;
    }
  }
  private transaction<T>(fn: () => T, inject = true): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      if (inject) this.beforeCommit?.();
      this.db.exec('COMMIT');
      return result;
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  private getOrCreateKey(name: string): SigningKeys {
    let row = this.db.prepare('SELECT value FROM meta WHERE key=?').get(name) as { value: string } | undefined;
    if (!row) {
      row = { value: newPrivatePem() };
      this.db.prepare('INSERT INTO meta VALUES(?,?)').run(name, row.value);
    }
    return keysFromPem(row.value);
  }
  private grant(id: string): Grant | undefined {
    const row = this.db.prepare('SELECT * FROM grants WHERE id=?').get(id) as any;
    return row ? {...row, tools: JSON.parse(row.tools), data_scopes: JSON.parse(row.data_scopes), revoked: row.revoked === 1} : undefined;
  }
  private chain(grant: Grant): Grant[] {
    const chain = [grant];
    const seen = new Set([grant.id]);
    let parent = grant.parent_grant_id;
    while (parent) {
      if (seen.has(parent) || chain.length >= 32) throw new AuthorityError(503,'POLICY_UNAVAILABLE');
      const item = this.grant(parent);
      if (!item) throw new AuthorityError(503,'POLICY_UNAVAILABLE');
      chain.push(item); seen.add(parent); parent = item.parent_grant_id;
    }
    return chain;
  }
  private inactive(chain: Grant[]): string | null {
    if (chain.some(g => g.revoked)) return 'REVOKED';
    if (chain.some(g => g.exp <= Math.floor(this.now()/1000))) return 'EXPIRED';
    return null;
  }
  issue(input: GrantRequest) {
    return this.transaction(() => {
      if (input.cnf) throw new AuthorityError(400, 'UNSUPPORTED_CONFIRMATION');
      if (input.agent === input.principal || input.agent === this.approver) throw new AuthorityError(400,'ATTENUATION_VIOLATION');
      const exp = Math.floor(Date.parse(input.expires_at)/1000);
      if (exp <= Math.floor(this.now()/1000)) throw new AuthorityError(400,'EXPIRED');
      if (input.tools.some(t => !CAPABILITIES.some(c => c.tool === t)) || input.data_scopes.some(s => !CAPABILITIES.some(c => (c.data_scopes as readonly string[]).includes(s)))) throw new AuthorityError(400,'DENIED_SCOPE');
      if (input.parent_grant_id) {
        const parent = this.grant(input.parent_grant_id);
        if (!parent) throw new AuthorityError(400, 'ATTENUATION_VIOLATION');
        const chain = this.chain(parent);
        if (chain.length >= 32 || this.inactive(chain) || chain.some(g => g.principal !== input.principal || g.currency !== input.currency ||
          input.tools.some(t => !g.tools.includes(t)) || input.data_scopes.some(s => !g.data_scopes.includes(s)) ||
          g.exp < exp || g.budget_minor - g.spent_minor < input.budget_minor || g.agent === input.agent)) throw new AuthorityError(400,'ATTENUATION_VIOLATION');
      }
      const id = randomUUID();
      this.db.prepare('INSERT INTO grants(id,principal,agent,tools,data_scopes,exp,budget_minor,currency,parent_grant_id) VALUES(?,?,?,?,?,?,?,?,?)')
        .run(id,input.principal,input.agent,canonical(input.tools),canonical(input.data_scopes),exp,input.budget_minor,input.currency,input.parent_grant_id ?? null);
      const header = {alg:'EdDSA',typ:'JWT',kid:this.tokenKeys.kid};
      const payload = {iss:'oaap-gateway',aud:'oaap/v1',sub:input.principal,act:{sub:input.agent},jti:id,exp,grant_id:id,scope:input.tools};
      const signingInput = encode(header)+'.'+encode(payload);
      const token = signingInput+'.'+sign(null,Buffer.from(signingInput),this.tokenKeys.privateKey).toString('base64url');
      return { grant_id:id, token, principal: input.principal, agent: input.agent, tools: input.tools, data_scopes: input.data_scopes, expires_at: new Date(exp*1000).toISOString(), budget_minor:input.budget_minor, currency:input.currency, parent_grant_id:input.parent_grant_id ?? null };
    });
  }
  async authenticate(token: string) {
    if (token.length > 8192) throw new AuthorityError(401,'INVALID_TOKEN');
    try {
      const parts = token.split('.');
      if (parts.length !== 3 || !/^[A-Za-z0-9_-]{86}$/.test(parts[2])) throw new Error('Malformed signature');
      const protectedHeader = parseJsonSegment(parts[0]) as Record<string,unknown>;
      if (protectedHeader.alg !== 'EdDSA' || protectedHeader.typ !== 'JWT' || protectedHeader.kid !== this.tokenKeys.kid || Object.keys(protectedHeader).length !== 3) throw new Error('Malformed header');
      await compactVerify(token, this.tokenKeys.publicKey, {algorithms:['EdDSA']});
      const claims = jwtSchema.parse(parseJsonSegment(parts[1]));
      if (claims.jti !== claims.grant_id) throw new Error('Inconsistent token');
      const g = this.grant(claims.grant_id);
      if (!g || claims.sub !== g.principal || claims.act.sub !== g.agent || claims.exp !== g.exp || canonical(claims.scope)!==canonical(g.tools)) throw new Error('Inconsistent stored authority');
      // Expired/revoked tokens still prove identity but never authorize execution or return prior results.
      return g.id;
    } catch { throw new AuthorityError(401,'INVALID_TOKEN'); }
  }
  private append(ctx: Context, decision: ReceiptBody['decision'], reason: string, details: Partial<Pick<ReceiptBody,'outcome'|'result_digest'|'approver'|'approval_reason_digest'>> = {}): Receipt {
    const prev = this.db.prepare('SELECT sequence,receipt_id FROM receipts WHERE principal=? ORDER BY sequence DESC LIMIT 1').get(ctx.grant.principal) as {sequence:number;receipt_id:string} | undefined;
    const sequence = (prev?.sequence ?? 0) + 1;
    if (!Number.isSafeInteger(sequence)) throw new AuthorityError(503,'POLICY_UNAVAILABLE');
    const receipt = seal({version:VERSION, principal:ctx.grant.principal, agent:ctx.grant.agent,grant_id:ctx.grant.id,invocation_id:ctx.id,
      idempotency_key: ctx.request.idempotency_key, tool:ctx.request.tool, argument_digest:digest(ctx.request.arguments), correlation_id:ctx.request.correlation_id,
      data_scope:ctx.request.data_scope,action_digest:digest({...ctx.request,dry_run:ctx.request.dry_run??false}),dry_run:ctx.request.dry_run??false,
      decision, reason, sequence, previous_receipt_id:prev?.receipt_id ?? null,created_at:new Date(this.now()).toISOString(), ...details},this.receiptKeys);
    this.db.prepare('INSERT INTO receipts VALUES(?,?,?,?)').run(ctx.grant.principal,sequence,receipt.receipt_id,canonical(receipt));
    return receipt;
  }
  private reply(ctx: Context, decision: ReceiptBody['decision'], reason: string, approver?: string, approvalReason?:string): DecisionResponse {
    return {invocation_id:ctx.id,decision,receipt:this.append(ctx,decision,reason,approver ? {approver,...(approvalReason===undefined?{}:{approval_reason_digest:digest(approvalReason)})} : {})};
  }
  private evaluate(grant: Grant, request: InvocationRequest) {
    const chain = this.chain(grant);
    const inactive = this.inactive(chain);
    if (inactive) return {reason:inactive};
    const capability = CAPABILITIES.find(c=>c.tool===request.tool);
    if (!capability) return {reason:'TOOL_NOT_FOUND'};
    if (this.denyTools.has(request.tool)) return {reason:'POLICY_DENIED'};
    if (chain.some(g => !g.tools.includes(request.tool) || !g.data_scopes.includes(request.data_scope)) || !(capability.data_scopes as readonly string[]).includes(request.data_scope)) return {reason:'DENIED_SCOPE'};
    if (!crmArgsSchema.safeParse(request.arguments).success) return {reason:'INVALID_ARGUMENTS'};
    if (chain.some(g => g.budget_minor-g.spent_minor < capability.cost_minor)) return {reason:'DENIED_BUDGET'};
    return {chain, capability};
  }
  private perform(ctx: Context, check: ReturnType<AuthorityStore['evaluate']>, approved = false, approvalReason?: string): DecisionResponse {
    if ('reason' in check && check.reason) return this.reply(ctx, 'DENY', check.reason, approved?this.approver:undefined, approvalReason);
    const {chain, capability} = check;
    if (!chain || !capability) throw new AuthorityError(503,'POLICY_UNAVAILABLE');
    if (capability.approval_required && !approved) return this.reply(ctx,'HOLD','APPROVAL_REQUIRED');
    const result = this.reply(ctx,approved?'APPROVE':'ALLOW','OK',approved?this.approver:undefined, approvalReason);
    if (ctx.request.dry_run) {
      result.outcome_receipt = this.append(ctx,'OUTCOME','DRY_RUN',{outcome:'SIMULATED'});
      return result;
    }
    for (const g of chain) {
      const changed = this.db.prepare('UPDATE grants SET spent_minor=spent_minor+? WHERE id=? AND spent_minor<=budget_minor-?').run(capability.cost_minor,g.id,capability.cost_minor);
      if (changed.changes!==1) throw new Error('Budget reservation invariant failed');
    }
    const {record_id} = crmArgsSchema.parse(ctx.request.arguments);
    if (ctx.request.tool === 'crm.read') {
      const row = this.db.prepare('SELECT content FROM crm_members WHERE id=?').get(record_id) as {content:string}|undefined;
      result.result = row ? JSON.parse(row.content) : {record_id,found:false};
    } else if (ctx.request.tool === 'crm.delete') {
      result.result = {record_id,deleted:this.db.prepare('DELETE FROM crm_members WHERE id=?').run(record_id).changes===1};
    } else throw new Error('No local effect handler');
    result.outcome_receipt = this.append(ctx,'OUTCOME','OK',{outcome:'SUCCEEDED',result_digest:digest(result.result)});
    return result;
  }
  invoke(grantId: string, request: InvocationRequest): DecisionResponse {
    return this.transaction(()=>{
      const grant = this.grant(grantId);
      if (!grant) throw new AuthorityError(401,'INVALID_TOKEN');
      const normalized = {...request,dry_run:request.dry_run??false};
      const prior = this.db.prepare('SELECT * FROM invocations WHERE grant_id=? AND idem=?').get(grantId,normalized.idempotency_key) as InvocationRow|undefined;
      const ctx: Context = {grant,id:randomUUID(),request:normalized};
      const inactivity = this.inactive(this.chain(grant));
      if (inactivity && prior) return this.reply(ctx,'DENY',inactivity); // don't leak prior result after revocation
      const actionHash = digest(normalized);
      if (prior) {
        if (prior.action_hash!==actionHash) return this.reply(ctx,'DENY','IDEMPOTENCY_CONFLICT');
        if (this.denyTools.has(normalized.tool)) return this.reply(ctx,'DENY','POLICY_DENIED');
        if (prior.approval_deadline !== null && prior.approval_deadline<=this.now()) return this.expireRow(prior,grant);
        return JSON.parse(prior.response);
      }
      const result = this.perform(ctx, this.evaluate(grant,normalized));
      const deadline = result.decision==='HOLD' ? Math.min(this.now()+this.holdMs,...this.chain(grant).map(g=>g.exp*1000)) : null;
      this.db.prepare('INSERT INTO invocations VALUES(?,?,?,?,?,?,?)').run(ctx.id,grantId,normalized.idempotency_key,actionHash,canonical(normalized),canonical(result),deadline);
      return result;
    });
  }
  private expireRow(row: InvocationRow, grant: Grant) {
    const ctx: Context={grant,id:row.id,request:JSON.parse(row.request)};
    const result=this.reply(ctx,'EXPIRE','APPROVAL_TIMEOUT');
    this.db.prepare('UPDATE invocations SET response=?,approval_deadline=NULL WHERE id=?').run(canonical(result),row.id);
    return result;
  }
  sweep() {
    return this.transaction(()=>{
      const rows=this.db.prepare('SELECT * FROM invocations WHERE approval_deadline IS NOT NULL AND approval_deadline<=?').all(this.now()) as InvocationRow[];
      for (const row of rows) { const grant = this.grant(row.grant_id); if (!grant) throw new Error('Missing grant'); this.expireRow(row,grant); }
      return rows.length;
    },false);
  }
  approvalDetails(id:string) {
    return this.transaction(()=>{
      const row=this.db.prepare('SELECT * FROM invocations WHERE id=?').get(id) as InvocationRow|undefined;
      if (!row) throw new AuthorityError(404,'INVOCATION_NOT_FOUND');
      if (row.approval_deadline!==null && row.approval_deadline<=this.now()) {
        const grant = this.grant(row.grant_id);
        if (!grant) throw new AuthorityError(503,'POLICY_UNAVAILABLE');
        return {invocation_id:id,request:JSON.parse(row.request),response:this.expireRow(row,grant),expires_at:null};
      }
      return {invocation_id:id,request:JSON.parse(row.request),response:JSON.parse(row.response),expires_at:row.approval_deadline===null?null:new Date(row.approval_deadline).toISOString()};
    });
  }
  approve(id:string, approval:{decision:'approve'|'deny';reason:string}): DecisionResponse {
    return this.transaction(()=>{
      const row=this.db.prepare('SELECT * FROM invocations WHERE id=?').get(id) as InvocationRow|undefined;
      if (!row) throw new AuthorityError(404,'INVOCATION_NOT_FOUND');
      if (row.approval_deadline===null) return JSON.parse(row.response); // immutable terminal resolution
      const grant=this.grant(row.grant_id);
      if (!grant) throw new AuthorityError(503,'POLICY_UNAVAILABLE');
      if (row.approval_deadline<=this.now()) return this.expireRow(row,grant);
      const ctx: Context={grant,id,request:JSON.parse(row.request)};
      if (digest(ctx.request)!==row.action_hash) throw new AuthorityError(503,'POLICY_UNAVAILABLE');
      const result=approval.decision==='deny'?this.reply(ctx,'DENY','APPROVAL_REJECTED',this.approver,approval.reason):this.perform(ctx,this.evaluate(grant,ctx.request),true,approval.reason);
      // Retain only a digest of the submitted explanation for local operator correlation, never raw PII.
      this.db.prepare('INSERT INTO meta(key,value) VALUES(?,?)').run('approval_reason:'+id,digest(approval.reason));
      this.db.prepare('UPDATE invocations SET response=?,approval_deadline=NULL WHERE id=?').run(canonical(result),id);
      return result;
    });
  }
  revoke(grantId:string) {
    return this.transaction(()=>{
      const row=this.grant(grantId);
      if (!row) throw new AuthorityError(404,'GRANT_NOT_FOUND');
      this.db.prepare('UPDATE grants SET revoked=1 WHERE id=?').run(grantId);
      return {grant_id:grantId,revoked:true};
    });
  }
  receipts(principal:string) {
    const envelopes=this.db.prepare('SELECT envelope FROM receipts WHERE principal=? ORDER BY sequence').all(principal) as {envelope:string}[];
    return envelopes.map(row=> JSON.parse(row.envelope) as Receipt);
  }
  checkpoint(principal:string) {
    const row=this.db.prepare('SELECT sequence,receipt_id FROM receipts WHERE principal=? ORDER BY sequence DESC LIMIT 1').get(principal) as {sequence:number;receipt_id:string}|undefined;
    return signCheckpoint({version:VERSION,principal,sequence:row?.sequence??0,head_receipt_id:row?.receipt_id??null,issued_at:new Date(this.now()).toISOString()},this.receiptKeys);
  }
  metrics() {
    const totals=this.db.prepare('SELECT COUNT(*) count FROM receipts').get() as {count:number};
    const holds=this.db.prepare('SELECT COUNT(*) count FROM invocations WHERE approval_deadline IS NOT NULL').get() as {count:number};
    return 'oaap_receipts_total '+totals.count+'\noaap_approvals_pending '+holds.count+'\n';
  }
  ready() { this.db.prepare('SELECT 1').get(); return true; }
  close() { this.db.close(); }
}
