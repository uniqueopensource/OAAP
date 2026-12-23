#!/usr/bin/env node
import {loadRegistry,mirrorRegistry,createRegistryServer,serverListen} from './registry.mjs';
import {assert} from './crypto.mjs';
const HELP=`oaap-registry <verify|serve|mirror> --dir <registry> --trust-key <public.json>
  verify [--minimum-sequence <number>] [--expected-snapshot <sha256>]
  serve  [--port <number>] [--host 127.0.0.1|::1] [--minimum-sequence <number>] [--expected-snapshot <sha256>]
  mirror --out <new-directory> [--minimum-sequence <number>] [--expected-snapshot <sha256>]
  Signature verification requires a separately pinned public key. By default service is loopback/read-only.
`;
function parse(args) {
  const [command,...rest]=args;
  if (command==='--help'||command==='-h'||command===undefined) return {command:'help'};
  assert(['verify','serve','mirror'].includes(command),'unknown command');
  const allowed=['--dir','--trust-key','--minimum-sequence','--expected-snapshot',...(command==='serve'?['--port','--host']:command==='mirror'?['--out']:[])];
  assert(rest.length%2===0,'missing option value');
  const options={};
  for(let i=0;i<rest.length;i+=2) {
    const name=rest[i],value=rest[i+1];
    assert(allowed.includes(name)&&!Object.hasOwn(options,name)&&value&&!value.startsWith('--'),'unknown, missing or repeated option');
    options[name]=value;
  }
  assert(options['--dir']&&options['--trust-key'],'--dir and --trust-key required');
  assert(command!=='mirror'||options['--out'],'--out required');
  const integer=(key,fallback)=>{
    const v=options[key];
    if(v===undefined)return fallback;
    assert(/^\d+$/.test(v),'invalid '+key);
    return Number(v);
  };
  return {command,options,minimumSequence:integer('--minimum-sequence',1),port:integer('--port',8788)};
}
try {
  const {command,options,minimumSequence,port}=parse(process.argv.slice(2));
  if(command==='help') {console.log(HELP);}
  else {
    const registry=loadRegistry(options['--dir'],options['--trust-key'],{minimumSequence,expectedSnapshot:options['--expected-snapshot']});
    const result={verified:true,snapshot_id:registry.snapshot.entry_id,sequence:registry.snapshot.body.sequence,entry_count:registry.all.length};
    if(command==='verify') console.log(JSON.stringify(result));
    if(command==='mirror') console.log(JSON.stringify({...result,mirrored_to:mirrorRegistry(registry,options['--out'])}));
    if(command==='serve') {
      const server=createRegistryServer(registry);
      const addr=await serverListen(server,port,options['--host']??'127.0.0.1');
      console.log(JSON.stringify({...result,host:addr.address,port:addr.port}));
      function stop(){server.close(()=>process.exit(0));server.closeIdleConnections();}
      process.on('SIGINT',stop); process.on('SIGTERM',stop);
    }
  }
} catch(error) {
  console.error('oaap-registry: '+error.message);
  process.exitCode=1;
}
