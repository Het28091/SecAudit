'use strict';
const el = id => document.getElementById(id);
const theme = el('theme');
try { theme.value = localStorage.getItem('theme') || 'System'; } catch {}
document.documentElement.dataset.theme = theme.value;
theme.onchange = () => {
  document.documentElement.dataset.theme = theme.value;
  try { localStorage.setItem('theme', theme.value); } catch {}
};

async function send(path, data, form, button) {
  const alert = form.querySelector('[role=alert]');
  alert.textContent = '';
  button.disabled = true;
  try {
    const response = await fetch(path, {
      method: 'POST', headers: {'X-SecAudit':'1','Content-Type':'application/json'},
      body: JSON.stringify(data), redirect:'error'
    });
    if (response.status === 401 && path !== '/login') return location.replace('/');
    if (!response.ok) {
      const message = await response.json().catch(() => ({}));
      alert.textContent = path === '/login' ? 'Incorrect password. Please try again.' :
        [409,503].includes(response.status) ? message.error || 'Reload and try again.' :
        'Check the project details and scope. Use valid domains, addresses or CIDR ranges.';
      return;
    }
    const result = response.status === 204 ? {} : await response.json();
    location.replace(result.id ? '/?project=' + result.id : '/');
  } catch {
    alert.textContent = 'Connection interrupted. Reload and check the saved state before retrying.';
  } finally { button.disabled = false; }
}

if (el('inbox')) {
  const pid = el('inbox').dataset.project;
  document.addEventListener('click', event => {
    const button = event.target.closest('[data-operation]');
    if (!button) return;
    const action = button.dataset.operation;
    const question = action === 'start' ?
      'Watch this folder for this project only? New reports will be previewed locally. Nothing will be sent automatically.' :
      action === 'stop' ? 'Stop watching and cancel unfinished jobs? Saved previews will remain.' :
      'Discard this preview? The original file and job history will remain.';
    if (confirm(question)) send('/projects/'+pid+'/inbox/'+action, {confirm:true}, el('inbox'), button);
  });
  async function refreshJobs() {
    if (!el('inbox').querySelector('[data-operation="stop"]')) return;
    try {
      if (!document.hidden && !document.querySelector('dialog[open]')) {
        const response = await fetch(location.href, {redirect:'error'});
        if (!response.ok) throw new Error();
        const doc = new DOMParser().parseFromString(await response.text(), 'text/html');
        for (const id of ['inbox','job-list']) {
          const next = doc.getElementById(id), current = el(id);
          if (next && !current.contains(document.activeElement) && next.innerHTML !== current.innerHTML &&
              !(id==='inbox' && el('watch-error').textContent))
            current.replaceChildren(...next.childNodes);
        }
      }
    } catch { /* A disconnected tab will retry. Processing is independent. */ }
    setTimeout(refreshJobs, 4000);
  }
  setTimeout(refreshJobs, 4000);
}

if (el('authorize')) {
  const form = el('authorize');
  el('record-access').onclick = () => {
    form.reset();
    form.querySelector('[role=alert]').textContent = '';
    el('authorization').showModal();
  };
  el('cancel-access').onclick = () => el('authorization').close();
  form.onsubmit = e => {
    e.preventDefault();
    const payload = Object.fromEntries(new FormData(form));
    send('/projects/' + form.dataset.project + '/report-authorization',
      {...payload, confirmed:form.elements.confirmed.checked, version:Number(form.dataset.version),
       offset:-new Date().getTimezoneOffset()}, form, e.submitter);
  };
}

if (el('login')) {
  el('login').onsubmit = event => {
    event.preventDefault();
    send('/login', {password: el('password').value}, event.target, event.submitter);
    el('password').value = '';
  };
} else {
  el('logout').onclick = () => send('/logout', {}, document, el('logout'));
}
if (el('project')) {
  if (el('switch')) el('switch').onchange = event => location.assign('/?project=' + event.target.value + (el('upload') ? '&view=upload' : ''));
  const form = el('project');
  const dialog = form.closest('dialog');
  const rules = text => [...new Set(text.split(/[,\n]/).map(x => x.trim()).filter(Boolean))];
  const policy = () => ({allow:rules(el('allow').value), exclude:rules(el('exclude').value)});
  const original = policy();
  let editing, stage;
  function show(next) {
    stage = next;
    form.querySelector('[role=alert]').textContent = '';
    for (const id of ['identity','scope','diff']) {
      el(id).hidden = id !== stage;
      for (const input of el(id).querySelectorAll('input,textarea')) input.disabled = id !== stage;
    }
    const first = stage === (editing ? 'scope' : 'identity');
    el('back').hidden = first;
    el('step').textContent = (editing ? 'EDIT SCOPE' : 'NEW PROJECT') + (first ? '   /   1 of 2' : '   /   2 of 2');
    el('heading').textContent = stage === 'identity' ? 'Name your project' :
      stage === 'diff' ? 'Review scope changes' : editing ? 'Edit project scope' : 'Define your scope';
    el('continue').textContent = first ? (editing ? 'Review changes' : 'Next') :
      editing ? 'Save changes' : 'Create project';
    el(stage === 'identity' ? 'name' : stage === 'scope' ? 'allow' : 'back').focus();
  }
  function openProject(edit) {
    editing = edit;
    form.reset();
    if (!edit) el('allow').value = el('exclude').value = '';
    dialog.showModal();
    show(edit ? 'scope' : 'identity');
  }
  if (el('new')) el('new').onclick = () => openProject(false);
  if (el('edit')) el('edit').onclick = () => openProject(true);
  el('close').onclick = () => dialog.close();
  el('back').onclick = () => show(editing ? 'scope' : 'identity');
  form.onsubmit = async event => {
    event.preventDefault();
    if (stage === 'identity') return show('scope');
    const data = policy();
    if (!data.allow.length) {
      form.querySelector('[role=alert]').textContent = 'Add at least one allowed rule.';
      return;
    }
    if ([...data.allow,...data.exclude].some(value => value.includes('/') && !/^[0-9a-f:.]+\/\d+$/i.test(value))) {
      form.querySelector('[role=alert]').textContent = 'Enter the domain without the scheme or path. For example, use demo.example.test. IP ranges can use CIDR.';
      return;
    }
    if (!editing) {
      const submit = el('continue');
      submit.textContent = 'Creating…';
      el('back').disabled = el('close').disabled = true;
      await send('/projects', {...data, name:el('name').value, test:el('test').checked}, form, submit);
      submit.textContent = 'Create project';
      el('back').disabled = el('close').disabled = false;
      return;
    }
    if (stage === 'scope') {
      const changes = el('changes');
      changes.replaceChildren();
      for (const field of ['allow','exclude']) {
        for (const [verb,a,b] of [['Add',data,original],['Remove',original,data]]) {
          for (const value of a[field].filter(x => !b[field].includes(x))) {
            const row = document.createElement('p');
            row.textContent = verb + (field === 'allow' ? ' allowed rule • ' : ' exclusion • ') + value;
            changes.append(row);
          }
        }
      }
      if (!changes.childElementCount) {
        form.querySelector('[role=alert]').textContent = 'No rules have changed.';
        return;
      }
      return show('diff');
    }
    send('/projects/' + form.dataset.id + '/scope', {...data,version:Number(form.dataset.version)},form,el('continue'));
  };
}
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
