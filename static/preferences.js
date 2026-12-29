'use strict';
const warning = document.querySelector('[role=alert]');
async function updateSetting(path, payload) {
  try {
    const res = await fetch('/settings/' + path, {method:'POST', headers:{'X-SecAudit':'1','Content-Type':'application/json'}, body:JSON.stringify(payload)});
    if (res.status === 401 || (res.ok && path === 'password')) return location.replace('/');
    if (!res.ok) throw Error((await res.json()).error || 'Check your selection.');
    location.reload();
  } catch (error) {
    warning.textContent = error.message;
    warning.scrollIntoView();
  }
}
if (el('health')) {
  el('report-folder').onsubmit = e => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.target));
    updateSetting('report-folder', {...data, minutes:Number(data.minutes), revision:Number(e.target.dataset.revision)});
  };
  fetch('/connection').then(r => r.json()).then(s => {
    el('health').textContent = s.connected ? 'DefectDojo · Connected' : 'DefectDojo · Offline. Local reports remain available.';
  }).catch(() => {el('health').textContent='DefectDojo · Connection unknown';});
  el('change').onsubmit = e => {
    e.preventDefault();
    updateSetting('password', Object.fromEntries(new FormData(e.target)));
    e.target.reset();
  };
  document.querySelectorAll('.visibility').forEach(f => {
    f.onsubmit = e => {
      e.preventDefault();
      const projects = [...f.querySelectorAll(':checked')].map(x => Number(x.value));
      const hidden = f.dataset.hidden === '0';
      if (!projects.length) {warning.textContent='Select at least one test project.'; return;}
      if (confirm((hidden ? 'Hide ' : 'Restore ') + projects.length + ' selected test project(s)? All records will be kept.'))
        updateSetting('visibility',{projects,hidden,confirmed:true});
    };
  });
}
if (el('publish')) {
  const boxes = document.querySelectorAll('[name=include]');
  const details = document.querySelector('[value=findings]');
  const syncLayout = () => {el('layout').disabled = !details.checked;};
  details.addEventListener('change',syncLayout);
  syncLayout();
  el('preset').onchange = e => {
    if (e.target.value !== 'Custom') boxes.forEach(x => {x.checked = e.target.selectedIndex === 0;});
    syncLayout();
  };
  boxes.forEach(x => {x.onchange = () => {el('preset').value='Custom';};});
  el('publish').onsubmit = e => {
    e.preventDefault();
    const q = new URLSearchParams(new FormData(e.target));
    q.set('format',e.submitter.value);
    location.assign('/reports/export?' + q);
  };
}
