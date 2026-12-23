/** Read-only, local research observer. Never invokes a tool or approves, retries, or compensates an action. */
import { DatabaseSync } from 'node:sqlite';
import { canonical, verifyReceipt, verifyCheckpoint } from '../../gateway/src/protocol.ts';
const allowedDecisions = new Set(['ALLOW','DENY','HOLD','APPROVE','EXPIRE','OUTCOME']);
const allowedOutcomes = new Set(['SUCCEEDED','FAILED','UNKNOWN','SIMULATED']);
const binding = b => canonical([b.principal,b.agent,b.grant_id,b.invocation_id,b.idempotency_key,b.tool,b.data_scope,b.argument_digest,b.action_digest,b.correlation_id,b.dry_run]);
const require = (condition, code) => { if(!condition) throw new Error(code); };
const hash = value => typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
export class GatewayReceiptProjection {
  constructor(path,{principal,pinnedKey}) {
    require(typeof principal==='string'&&principal.length>0,'PRINCIPAL_REQUIRED');
    require(pinnedKey?.kty==='OKP'&&pinnedKey?.crv==='Ed25519'&&pinnedKey?.d===undefined&&hash(pinnedKey.kid),'PUBLIC_PIN_REQUIRED');
    this.principal=principal;this.key=structuredClone(pinnedKey);
    this.db=new DatabaseSync(path);
    this.db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS retained (id INTEGER PRIMARY KEY CHECK(id=1), principal TEXT NOT NULL, pin TEXT NOT NULL, sequence INTEGER NOT NULL, head TEXT, checkpoint TEXT NOT NULL, snapshot TEXT NOT NULL)');
    const old=this.db.prepare('SELECT principal,pin FROM retained WHERE id=1').get();
    if(old&&(old.principal!==principal||old.pin!==pinnedKey.kid)){this.db.close();throw new Error('RETAINED_IDENTITY_MISMATCH');}
  }
  read() {
    const old=this.db.prepare('SELECT sequence,head,checkpoint,snapshot FROM retained WHERE id=1').get();
    if(!old)return {sequence:0,head:null,operations:[]};
    const checkpoint=JSON.parse(old.checkpoint), receipts=JSON.parse(old.snapshot);
    const checked=this.project(receipts,checkpoint);
    require(checked.sequence===old.sequence&&checked.head===old.head,'RETAINED_CHECKPOINT_MISMATCH');
    return checked;
  }
  // Expect complete principal history and authenticated checkpoint from an independently retained channel.
  // The caller can use a read-only exported snapshot; no gateway credential or remote URL is accepted.
  project(receipts,checkpoint) {
    require(Array.isArray(receipts)&&receipts.length<=100000,'INVALID_BATCH');
    require(checkpoint&&verifyCheckpoint(checkpoint,this.key),'INVALID_CHECKPOINT');
    const cp=checkpoint.body;
    require(cp.version==='oaap/0.1'&&cp.principal===this.principal&&Number.isSafeInteger(cp.sequence)&&cp.sequence===receipts.length,'CHECKPOINT_COUNT_MISMATCH');
    require(cp.head_receipt_id===(receipts.at(-1)?.receipt_id??null),'CHECKPOINT_HEAD_MISMATCH');
    let prev=null;const operations=new Map();
    for (let i=0;i<receipts.length;i++) {
      const receipt=receipts[i],b=receipt?.body;
      require(b&&verifyReceipt(receipt,this.key),'INVALID_RECEIPT');
      require(b.version==='oaap/0.1'&&b.principal===this.principal&&b.sequence===i+1&&b.previous_receipt_id===prev,'CHAIN_MISMATCH');
      require(allowedDecisions.has(b.decision)&&typeof b.invocation_id==='string'&&hash(b.action_digest)&&hash(b.argument_digest),'INVALID_DECISION');
      const op=operations.get(b.invocation_id);
      if(op)require(op.binding===binding(b),'INVOCATION_BINDING_CHANGED');
      const item=op??{invocation_id:b.invocation_id,action_digest:b.action_digest,binding:binding(b),state:'UNRESOLVED',last_receipt_id:null,history:[]};
      switch(b.decision){
        case 'HOLD': require(!op,'INVALID_TRANSITION');item.state='PENDING_APPROVAL';break;
        case 'ALLOW': require(!op,'INVALID_TRANSITION');item.state='AWAITING_OUTCOME';break;
        case 'APPROVE': require(op?.state==='PENDING_APPROVAL','INVALID_TRANSITION');item.state='AWAITING_OUTCOME';break;
        case 'DENY':case 'EXPIRE': require(!op||op.state==='PENDING_APPROVAL','INVALID_TRANSITION');item.state=b.decision==='EXPIRE'?'EXPIRED':'DENIED';break;
        case 'OUTCOME': require(op&&['AWAITING_OUTCOME','UNKNOWN'].includes(op.state)&&allowedOutcomes.has(b.outcome),'INVALID_TRANSITION');item.state=b.outcome;break;
      }
      item.last_receipt_id=receipt.receipt_id;item.history.push({decision:b.decision,outcome:b.outcome??null,receipt_id:receipt.receipt_id,sequence:b.sequence});
      operations.set(b.invocation_id,item);prev=receipt.receipt_id;
    }
    return {sequence:cp.sequence,head:cp.head_receipt_id,operations:[...operations.values()].map(({binding,...op})=>op)};
  }
  ingest(receipts,checkpoint) {
    const next=this.project(receipts,checkpoint),cp=checkpoint.body;
    // Store the signed original evidence; re-derive the observation on every read, including after restart.
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const old=this.read();require(cp.sequence>=old.sequence,'CHECKPOINT_ROLLBACK');
      if(old.sequence>0)require(receipts[old.sequence-1]?.receipt_id===old.head,'RETAINED_HEAD_MISMATCH');
      this.db.prepare('INSERT INTO retained VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET sequence=excluded.sequence,head=excluded.head,checkpoint=excluded.checkpoint,snapshot=excluded.snapshot').run(this.principal,this.key.kid,cp.sequence,cp.head_receipt_id,canonical(checkpoint),canonical(receipts));
      this.db.exec('COMMIT');return next;
    } catch(e){this.db.exec('ROLLBACK');throw e;}
  }
  close(){this.db.close();}
}
