'use strict';
const $=id=>document.getElementById(id);
const csrf=document.querySelector('meta[name="csrf-token"]').content;
let busy=false, current=null, spentDelete=false, usedRead=false;
async function api(path, action) {
  const res=await fetch(path,{method:action?'POST':'GET',headers:action?{'Content-Type':'application/json','X-OAAP-CSRF':csrf}:{},body:action?JSON.stringify({action}):undefined});
  const data=await res.json();
  if(!res.ok) throw new Error(data.error||'Demo request rejected');
  return data;
}
function cell(row,value,className='') {const c=document.createElement('td');c.textContent=value??'—';c.className=className;row.appendChild(c);}
function render(data) {
  current=data.pending||null;
  if(data.decision) {
    $('status').textContent=data.decision;
    $('status').className='pill '+(data.decision==='HOLD'?'hold':data.decision==='DENY'||data.decision==='EXPIRE'?'deny':'good');
  }
  $('details').hidden=!current;
  $('decision-info').hidden=Boolean(current);
  if(current) {$('digest').textContent=current.argument_digest;$('invocation').textContent=current.invocation_id;}
  else if(data.decision) {
    const h=$('decision-info').querySelector('h3');
    h.textContent=data.decision==='APPROVE'?'Action authorized':data.decision==='DENY'?'Action blocked':data.decision==='EXPIRE'?'Approval expired':'Action processed';
    $('decision-info').querySelector('p').textContent=data.outcome?'Verified outcome: '+data.outcome:'Check the signed receipt below.';
  }
  if(data.finished) spentDelete=true;
  if(data.read_done) usedRead=true;
  $('receipts').replaceChildren();
  for(const r of data.receipts||[]) {
    const row=document.createElement('tr');
    cell(row,r.sequence);cell(row,r.decision);cell(row,r.reason);cell(row,r.outcome);cell(row,r.receipt_id.slice(0,20)+'…','mono');cell(row,'✓ Verified','signature');
    $('receipts').appendChild(row);
  }
  $('chain-status').textContent=(data.receipts||[]).length+' VERIFIED';
  $('message').textContent=data.message||'';
  buttons();
}
function buttons() {$('simulate').disabled=busy||Boolean(current)||spentDelete;$('read').disabled=busy||Boolean(current)||spentDelete||usedRead;$('approve').disabled=busy||!current;$('deny').disabled=busy||!current;}
async function act(action) {if(busy)return;busy=true;buttons();try{render(await api('/api/action',action));}catch(e){$('message').textContent=e.message;}finally{busy=false;buttons();}}
$('simulate').onclick=()=>act('request');$('read').onclick=()=>act('read');$('approve').onclick=()=>act('approve');$('deny').onclick=()=>act('deny');
api('/api/state').then(render).catch(e=>{$('message').textContent=e.message;spentDelete=true;buttons();});
