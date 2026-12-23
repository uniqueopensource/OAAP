import { once } from 'node:events';
import { obj } from './bridge.mjs';

const VERSION='2025-06-18';
const maxLine=64*1024;
const rpcError=(id,code,message)=>({jsonrpc:'2.0',id,error:{code,message}});
const answer=(id,result)=>({jsonrpc:'2.0',id,result});
const toolError=(message)=>({content:[{type:'text',text:message}],isError:true});
const idOK=id=>typeof id==='string' && id.length>0&&id.length<=128 || Number.isSafeInteger(id);
const emptyParams=p=>p===undefined||obj(p)&&Object.keys(p).length===0;

/** Narrow MCP server, not a general transparent upstream proxy. */
export class McpSession {
  constructor(adapter){
    this.adapter=adapter; this.phase='new'; this.ids=new Set();
  }
  async dispatch(message){
    if(!obj(message)||message.jsonrpc!=='2.0'||typeof message.method!=='string'||message.method.length>128||!Object.keys(message).every(k=>['jsonrpc','id','method','params'].includes(k))) return rpcError(null,-32600,'Invalid Request');
    const method=message.method, id=message.id, p=message.params;
    if(!Object.hasOwn(message,'id')){
      if(method==='notifications/initialized'&&this.phase==='negotiated'&&emptyParams(p)) this.phase='ready';
      // Notifications never call the effect handler, even if named tools/call.
      return null;
    }
    if(!idOK(id)) return rpcError(null,-32600,'Invalid request ID');
    const key=typeof id+':'+String(id);
    if(this.ids.has(key)) return rpcError(id,-32600,'Request ID already used');
    if(this.ids.size>=10000) return rpcError(id,-32000,'Session request limit reached; reconnect');
    this.ids.add(key);
    if(method==='ping'&&emptyParams(p)) return answer(id,{});
    if(method==='initialize'){
      if(this.phase!=='new'||!obj(p)||typeof p.protocolVersion!=='string'||!obj(p.capabilities)||!obj(p.clientInfo)||typeof p.clientInfo.name!=='string'||typeof p.clientInfo.version!=='string') return rpcError(id,-32602,'Invalid initialization');
      this.phase='negotiated';
      return answer(id,{protocolVersion:VERSION,capabilities:{tools:{listChanged:false}},serverInfo:{name:'oaap-local-authority-adapter',version:'0.1.0'},instructions:'This server exposes only explicitly mapped synthetic OAAP gateway tools. A HOLD is not permission to execute.'});
    }
    if(this.phase!=='ready') return rpcError(id,-32002,'Initialization not complete');
    if(method==='tools/list'){
      if(!emptyParams(p)) return rpcError(id,-32602,'Pagination is not supported');
      try{return answer(id,{tools:await this.adapter.list()});}catch{return rpcError(id,-32000,'Gateway capability verification failed');}
    }
    if(method==='tools/call'){
      if(!obj(p)||!Object.keys(p).every(k=>['name','arguments'].includes(k))||typeof p.name!=='string'||!obj(p.arguments)) return rpcError(id,-32602,'Invalid tool arguments');
      try{
        const result=await this.adapter.invoke(p.name,p.arguments);
        const isError=!['ALLOW','APPROVE'].includes(result.decision);
        const text=isError ? JSON.stringify({decision:result.decision,invocation_id:result.invocation_id,receipt:result.receipt,message:result.decision==='HOLD'?'Pending separate gateway administrator approval; no tool result returned.':'No effect authorized by this decision.'}) : JSON.stringify(result);
        return answer(id,{content:[{type:'text',text}],isError});
      }catch{
        // A lost/malformed response is not a denial: it may have committed.
        return answer(id,toolError('OAAP call not verified. Outcome may be unknown; inspect gateway audit records before retrying. No result accepted.'));
      }
    }
    return rpcError(id,-32601,'Method not found');
  }
}

/** Bounded UTF-8 newline framed messages; stdout is reserved for JSON-RPC. */
export async function runStdio(adapter,{input=process.stdin,output=process.stdout}={}){
  const session=new McpSession(adapter);
  let parts=[],length=0,discard=false;
  const write=async v=>{
    if(v!==null&&!output.write(JSON.stringify(v)+'\n')) await once(output,'drain');
  };
  const flush=async()=>{
    if(discard){discard=false;parts=[];length=0;await write(rpcError(null,-32700,'Message exceeds size limit'));return;}
    const data=Buffer.concat(parts,length);parts=[];length=0;
    if(!data.length) return;
    let req;try{req=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(data));}catch{await write(rpcError(null,-32700,'Parse error'));return;}
    await write(await session.dispatch(req));
  };
  for await(const value of input){
    const chunk=Buffer.isBuffer(value)?value:Buffer.from(value);
    let start=0;
    for(let i=0;i<chunk.length;i++){
      if(chunk[i]!==10) continue;
      const part=chunk.subarray(start,i);start=i+1;
      if(!discard){
        length+=part.length;
        if(length>maxLine){discard=true;parts=[];} else parts.push(part);
      }
      await flush();
    }
    if(start<chunk.length&&!discard){
      const part=chunk.subarray(start);length+=part.length;
      if(length>maxLine){discard=true;parts=[];}else parts.push(part);
    }
  }
  // Incomplete frames on EOF are not executed.
  if(length||discard) await write(rpcError(null,-32700,'Incomplete message'));
}
