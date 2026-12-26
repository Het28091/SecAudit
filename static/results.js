'use strict';
el('scopeSelect').onchange = e => location.assign('/results' + (e.target.value ? '?project='+e.target.value : ''));
if (el('filters')) {
  el('filters').onsubmit = e => {
    e.preventDefault();
    const url = new URL(location.href);
    url.searchParams.delete('page');
    for (const [k,v] of new FormData(e.target)) {
      if (v) url.searchParams.set(k,v);
      else url.searchParams.delete(k);
    }
    location.assign(url);
  };
}
const decision = el('decision');
if (decision) {
  const action = el('action');
  action.value='';
  action.onchange = () => {
    el('reasonLabel').textContent=action.value==='Mark fixed'?'Evidence of the fix':'Reason for this decision';
    el('priorityField').hidden=action.value!=='Override priority';
    el('agree').checked=false;
  };
  action.onchange();
  decision.oninput = e => { if(e.target!==el('agree')) el('agree').checked=false; };
  decision.onsubmit = async e => {
    e.preventDefault();
    const button = decision.querySelector('button');
    const warning = decision.querySelector('[role=alert]');
    button.disabled=true;
    try {
      const response=await fetch(decision.dataset.url, {
        method:'POST',redirect:'error',headers:{'X-SecAudit':'1','Content-Type':'application/json'},
        body:JSON.stringify({action:action.value,reason:el('reason').value,confirm:el('agree').checked,
          priority:el('rank').value,upload:Number(decision.dataset.upload),revision:Number(decision.dataset.revision)})
      });
      if (response.status===401) return location.replace('/');
      if (response.ok) return location.reload();
      warning.textContent=(await response.json()).error || 'Reload and review the decision.';
    } catch {warning.textContent='Reload and check decision history before trying again.';}
    finally {button.disabled=false;}
  };
}
