'use strict';
(() => {
  const formats = {
    nmap:'Nmap XML', 'zap-xml':'ZAP XML', 'nuclei-json':'Nuclei JSON',
    'nuclei-jsonl':'Nuclei JSONL', 'subfinder-txt':'Subfinder text',
    'subfinder-jsonl':'Subfinder JSONL', semgrep:'Semgrep JSON',
    gitleaks:'Gitleaks JSON', trivy:'Trivy JSON'
  };
  let token, timer, deadline, busy = false, rows = [], page = 0;
  const text = (id, value) => { el(id).textContent = value; };
  const issue = message => text('problem', message);
  const post = (url, body, file=false, keepalive=false) => fetch(url, {
    method:'POST', redirect:'error', keepalive,
    headers: file ? {'X-SecAudit':'1','X-SecAudit-Format':'auto','Content-Type':'application/octet-stream'} :
                    {'X-SecAudit':'1','Content-Type':'application/json'},
    body: file ? body : JSON.stringify(body)
  });
  function lock(value) {
    busy = value;
    for (const id of ['switch','choose','cancel','logout']) el(id).disabled = busy;
    el('confirm').disabled = busy || !token;
  }
  function release() {
    const old = token;
    token = null;
    clearInterval(timer);
    el('confirm').disabled = true;
    if (old) post('/imports/cancel',{preview:old},false,true).catch(() => {});
  }
  function expire() {
    release();
    text('remaining','');
    issue(job ? 'This preview expired. Reopen the report job from Home. Nothing was sent.' :
      'This preview expired. Choose the file again to review it. Nothing was sent.');
  }
  function tick() {
    const left = Math.ceil((deadline - Date.now())/1000);
    if (left <= 0) return expire();
    text('remaining','Preview expires in ' + Math.floor(left/60) + ' min ' + left%60 + ' sec');
  }
  function display() {
    const start = page*10;
    el('records').replaceChildren();
    rows.slice(start,start+10).forEach(([label,detail,kind]) => {
      const row = document.createElement('div');
      row.className = 'record';
      const badge = document.createElement('b');
      badge.className = 'badge ' + kind;
      badge.textContent = label;
      const info = document.createElement('span');
      info.textContent = detail;
      row.append(badge,info);
      el('records').appendChild(row);
    });
    text('range',(start+1)+'–'+Math.min(start+10,rows.length)+' of '+rows.length);
    el('pages').hidden = rows.length <= 10;
    el('prev').disabled = page === 0;
    el('next').disabled = start+10 >= rows.length;
  }
  function review(data) {
    const kind = (data.tool || '').toLowerCase();
    text('format',formats[kind] ? 'Detected tool · '+formats[kind] : 'Format unavailable');
    const counts = data.counts;
    for (const key of ['accepted','excluded','rejected']) text(key,counts[key]);
    rows = [];
    let index=0;
    const skipped = new Map();
    for (const key of ['excluded','rejected']) {
      for (const item of data[key] || []) {
        const line = item.record || 1;
        const reason = item.reason.replace(/^Malformed or unsupported .* record$/, 'Required details are missing or invalid.');
        skipped.set(line,[key==='excluded'?'Excluded':'Rejected',
          'Record '+line+' · '+reason,key==='excluded'?'medium':'high']);
      }
    }
    const accepted = data.details || data.hosts || data.evidence || [];
    for (let i=1;i<=counts.accepted+counts.excluded+counts.rejected;i++) {
      if (skipped.has(i)) { rows.push(skipped.get(i)); continue; }
      const item = accepted[index++];
      const detail = typeof item==='string' ? item : item ?
        [item.rule || item.name || item.VulnerabilityID || item.ID || item.asset,
         item.path || item.target || item.paths?.join(', ') || item.scope?.join(', '),
         item.line ? 'line '+item.line : ''].filter(Boolean).join(' · ') : 'Within project scope';
      rows.push(['Accepted','Record '+i+' · '+detail,'']);
    }
    page=0;
    display();
    el('review').hidden=false;
    text('headingUpload','Review before import');
    const local = kind.startsWith('subfinder');
    text('destination',data.preview ? (local ? 'Save inventory locally only.' :
      'Only accepted records go to DefectDojo.') : 'Nothing can be imported.');
    text('confirm',local?'Save inventory':'Confirm '+counts.accepted+(counts.accepted===1?' record':' records'));
    el('confirm').hidden = !data.preview;
    if (data.preview) {
      token=data.preview;
      deadline=Date.now()+data.expires_in*1000;
      timer=setInterval(tick,1000);
      tick();
    }
    if (!data.preview) text('remaining','Choose another file or cancel.');
  }
  async function preview(files) {
    if (busy) return;
    el('success').hidden=true;
    release();
    issue('');
    text('remaining','');
    text('headingUpload','Choose a report');
    text('fileTitle','Drop one report here');
    text('format','Up to 2 MB');
    el('review').hidden=true;
    el('guide').hidden=false;
    text('status','');
    if (files.length!==1 || !files[0].size || files[0].size>2000000)
      return issue('Choose one non-empty report up to 2 MB.');
    const file=files[0];
    text('fileTitle',file.name);
    text('status','Checking records locally…');
    lock(true);
    try {
      const response=await post(el('upload').dataset.endpoint,file,true);
      if (response.status===401) return location.replace('/');
      const data=await response.json().catch(()=>({}));
      text('status','Nothing has been sent to DefectDojo.');
      if (data.counts) { el('guide').hidden=true; review(data); }
      if (!response.ok) issue(data.error || (data.counts ? 'No accepted records. Check the reasons below.' : 'Unable to preview this report.'));
    } catch {
      text('status','');
      issue('The local workspace is unavailable. Reconnect and choose the report again.');
    } finally { lock(false); }
  }
  el('prev').onclick=()=>{page--; display();};
  el('next').onclick=()=>{page++; display();};
  el('choose').onclick=()=>el('file').click();
  el('file').onchange=event=>{preview(event.target.files); event.target.value='';};
  el('choose').disabled=false;
  el('drop').ondragover=e=>{e.preventDefault();el('drop').classList.add('drag');};
  el('drop').ondragleave=()=>el('drop').classList.remove('drag');
  el('drop').ondrop=e=>{e.preventDefault(); el('drop').classList.remove('drag'); preview(e.dataTransfer.files);};
  const job=el('upload').dataset.job;
  el('cancel').onclick=()=>{
    release();
    if (job) location.assign('/?project='+el('project').dataset.id+'#report-jobs');
    else location.reload();
  };
  if (job) {
    el('drop').hidden=true;
    el('guide').hidden=true;
    lock(true);
    text('status','Opening local preview…');
    post('/projects/'+el('project').dataset.id+'/inbox/'+job+'/preview',{}).then(async response=>{
      const data=await response.json().catch(()=>({}));
      text('status','Local preview · Job #'+job);
      if (data.counts) review(data);
      if (!response.ok) issue(data.error || (data.counts ? 'No accepted records.' : 'Preview unavailable. Return to Home.'));
    }).catch(()=>issue('Could not open the local preview.')).finally(()=>lock(false));
  }
  window.addEventListener('pagehide',release);
  el('confirm').onclick=async()=>{
    if (!token || busy) return;
    if (Date.now()>=deadline) return expire();
    const preview=token;
    token=null;
    clearInterval(timer);
    text('remaining','');
    lock(true);
    text('status','Confirming your import…');
    text('destination','');
    issue('');
    const uncertain='Confirmation was interrupted. Check what arrived before retrying.';
    try {
      const response=await post('/imports/confirm',{preview,confirm:true});
      const result=await response.json().catch(()=>({}));
      if (response.status===401) return location.replace('/');
      text('status','');
      if (response.status===410) return expire();
      if (response.status===404) return issue('This preview expired or was already used. Check previous imports before continuing.');
      if (!response.ok) return issue(result.error || uncertain);
      text('headingUpload',result.reused?'Already imported':'Import complete');
      const nmap=(result.tool||'').toLowerCase()==='nmap';
      text('status',result.hosts ? result.accepted+' inventory entries saved locally.' :
        nmap ? 'One host can have several findings. Open ports alone do not prove a vulnerability.' :
        'Results show the latest local details for the records in this import.');
      if (!result.hosts) {
        text('unit',nmap?'Hosts accepted':'Records accepted');
        text('saved',result.accepted);
        text('returned',Number.isInteger(result.total)?result.total:'Unavailable');
        el('viewResults').href='/results?project='+el('project').dataset.id+'&upload='+result.id;
        el('success').hidden=false;
        el('drop').hidden=true;
        el('steps').hidden=true;
      }
      if (result.warning) issue(result.warning);
      el('review').hidden=true;
    } catch { text('status',''); issue(uncertain); }
    finally {lock(false);}
  };
})();
