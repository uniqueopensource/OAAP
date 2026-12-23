import {canonical} from './protocol.ts';
/** Reject duplicate decoded object keys and unsafe JSON numbers before semantic validation. */
export function parseStrictJson(text:string):unknown {
  let i=0;
  const whitespace=()=>{while(i<text.length&&/[ \t\r\n]/.test(text[i])) i++;};
  function string() {
    const start=i++;
    while(i<text.length) {
      if(text[i]==='\\') {i+=2;continue;}
      if(text[i++]==='"') {
        const decoded=JSON.parse(text.slice(start,i)) as string;
        canonical(decoded);
        return decoded;
      }
    }
    throw Error('Unterminated JSON string');
  }
  function value(depth:number):void {
    if(depth>64) throw Error('JSON nesting limit');
    whitespace();
    const c=text[i];
    if(c==='"') {string();return;}
    if(c==='{') {
      i++;whitespace();
      const keys=new Set<string>();
      if(text[i]==='}') {i++;return;}
      while(i<text.length) {
        if(text[i]!=='"') throw Error('Object key expected');
        const key=string();
        if(keys.has(key)||key==='__proto__'||key==='constructor'||key==='prototype') throw Error('Duplicate or reserved object key');
        keys.add(key);whitespace();
        if(text[i++]!==':') throw Error('Missing colon');
        value(depth+1);whitespace();
        if(text[i]==='}') {i++;return;}
        if(text[i++]!==',') throw Error('Comma expected');
        whitespace();
      }
      throw Error('Unterminated object');
    }
    if(c==='[') {
      i++;whitespace();
      if(text[i]===']'){i++;return;}
      while(i<text.length) {
        value(depth+1);whitespace();
        if(text[i]===']'){i++;return;}
        if(text[i++]!==',') throw Error('Comma expected');
      }
      throw Error('Unterminated array');
    }
    for(const literal of ['true','false','null']){
      if(text.startsWith(literal,i)){i+=literal.length;return;}
    }
    const n=text.slice(i).match(/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/);
    if(n){if(!Number.isSafeInteger(Number(n[0])))throw Error('Unsafe JSON number');i+=n[0].length;return;}
    throw Error('Invalid JSON value');
  }
  value(0);whitespace();
  if(i!==text.length)throw Error('Trailing JSON content');
  return JSON.parse(text);
}
