'use strict';
if(el('scopeSelect')) {
  el('scopeSelect').onchange=e=>location.assign(location.pathname+(e.target.value?'?project='+e.target.value:''));
  el('filters').onsubmit=e=>{
    e.preventDefault();
    const url=new URL(location.href);
    for(const key of ['page','upload']) url.searchParams.delete(key);
    for(const [k,v] of new FormData(e.target)) {
      if(v) url.searchParams.set(k,v);
      else url.searchParams.delete(k);
    }
    location.assign(url);
  };
  fetch('/connection').then(r=>r.json()).then(data=>el('offline').hidden=data.connected)
    .catch(()=>el('offline').hidden=false);
}
async function call(path,data) {
  const response=await fetch(path,data ? {
    method:'POST',headers:{'Content-Type':'application/json','X-SecAudit':'1'},
    body:JSON.stringify(data),redirect:'error'
  } : {redirect:'error'});
  if(response.status===401) return location.replace('/');
  if(!response.ok) throw new Error(String(response.status));
  return response.json();
}
for(const form of document.querySelectorAll('.attest')) {
  form.onsubmit=async event=>{
    event.preventDefault();
    const button=form.querySelector('button');
    button.disabled=true;
    try {
      const finished=Math.floor(new Date(form.querySelector('input').value).getTime()/1000);
      await call('/uploads/'+form.dataset.id+'/coverage/confirm',
        {confirm:true,finished,asset:form.dataset.asset,scope:JSON.parse(form.dataset.scope)});
      location.reload();
    } catch {
      form.querySelector('[role=alert]').textContent='Check that the finish time is within the last 30 days and reload before retrying.';
      button.disabled=false;
    }
  };
}
for(const section of document.querySelectorAll('.recovery')) {
  const check=section.querySelector('.inspect'), form=section.querySelector('form');
  const msg=section.querySelector('.response'), select=form.querySelector('select');
  const path='/uploads/'+section.dataset.id;
  const choices={link:'Link existing test',retry:'Prepare retry',discard:'Set aside attempt'};
  select.onchange=()=>form.querySelector('input').checked=false;
  let receipt;
  check.onclick=async()=>{
    check.disabled=true;
    form.hidden=true;
    form.reset();
    select.length=1;
    msg.textContent='Checking the assigned engagement…';
    try {
      const data=await call(path+'/reconcile');
      receipt=data.receipt;
      const count=data.tests.reduce((n,t)=>n+t.count,0);
      msg.textContent='Expected records: '+data.expected_records+' · Candidate tests: '+data.tests.length+
        ' · Findings received: '+count+' · '+(data.match==='identified'?'Matched by import reference.':'No verified match.');
      for(const action of data.actions) select.add(new Option(choices[action],action));
      if(data.actions.length) form.hidden=false;
      else msg.textContent+=' The evidence is ambiguous. No action is available.';
    } catch { msg.textContent='Unable to verify this import. Reconnect and check again. No action was taken.'; }
    finally {check.disabled=false;}
  };
  form.onsubmit=async event=>{
    event.preventDefault();
    form.hidden=true;
    check.disabled=true;
    try {
      const result=await call(path+'/resolve',{action:select.value,receipt,processing_finished:true,confirm:true});
      location.assign('/history?project='+section.dataset.project+'&upload='+result.id);
    } catch {
      msg.textContent='The evidence changed or the connection was interrupted. Reload and check the import again.';
      check.disabled=false;
    }
  };
}
