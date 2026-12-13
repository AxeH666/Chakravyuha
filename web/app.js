const $ = s => document.querySelector(s);
const screens = {
  overview: ['System overview','Registered infrastructure and protection evidence for the selected incident.'],
  investigation: ['Incident investigation','Inspect the timeline, defensive layers and recorded outcomes for one incident.'],
  'seven-layer': ['Security layers','Seven functional defensive layers. DRONA coordinates analysis; independent services enforce every action.'],
  'rotating-world': ['Rotating World','Verified route bindings and separately observed peer health. Credentials and real datasets do not move with the diagram.'],
  deception: ['Deception Lab','Synthetic assets and observed engagement. Decoy delivery alone is not proof of malicious intent.'],
  drona: ['DRONA Guardian','Untrusted analysis, independent approvals, and the exact recorded containment outcome.'],
  simulation: ['Attack Simulation Lab','Run only owner-configured scenarios against isolated synthetic infrastructure.'],
  vault: ['Vault & Security','Cryptographic authority stays outside DRONA and the dashboard.'],
  'incident-reports': ['Incident Reports','Inspect and export signed historical observations. Missing evidence remains UNKNOWN.']
};
if(document.body.dataset.consoleProfile==='historical'){
  const reportsOnly=new Set(['overview','investigation','seven-layer','drona','incident-reports']);
  for(const name of Object.keys(screens)){
    if(!reportsOnly.has(name)){
      delete screens[name];
      $(`nav a[data-screen="${name}"]`).remove();
    }
  }
  $('.lab-label').textContent='SIGNED HISTORICAL EVIDENCE';
}
const layerNames = ['Poisoned Treasury','Escape Barrier','Pressure Shield','Trap Chamber','Hall of Mirrors','Rotating Gates','Silent Watchman'];
const layerDetailFields = {
  1: [['Session alias','session_alias'],['Data class','data_class'],['Allowed result','evidence.real_status'],['Denied result','evidence.decoy_status'],['Event ID','event_id'],['Producer','producer'],['Packaging status','package_status']],
  2: [['Guarded workload alias','workload_alias'],['Destination class','destination_class'],['Permitted observation','evidence.legitimate_status'],['Blocked observation','evidence.forbidden'],['Guard verification','guard_verification']],
  3: [['Memory limit (bytes)','evidence.memory_limit'],['Observed effect','evidence.oom_kill_observed'],['Limit actor','limit_actor'],['Recovery','evidence.after_status'],['Ordinary-workflow continuity','continuity']],
  4: [['Runtime descriptor alias','runtime_descriptor_alias'],['Observed confinement','evidence.network_mode'],['Lifecycle removal','evidence.removed_action'],['Prohibited result','evidence.network'],['Lifecycle state','lifecycle_state']],
  5: [['Authenticated eligibility','evidence.authenticated'],['Routed result','evidence.decoy_status'],['World version','world_version'],['Expired or broken route','route_state']],
  6: [['Tested scope','tested_scope'],['Lifecycle','lifecycle'],['Expiry/epoch/generation','generation'],['Verified outcome','verified_outcome']],
  7: [['Provenance','provenance_source'],['Event ID','event_id'],['Timestamp','provenance_timestamp'],['Live or replay','mode'],['Integrity','integrity'],['Verification reference','verification_reference']]
};
const clauseStatus = {
  'L1-01':'partial','L1-02':'partial','L1-03':'partial','L1-04':'partial',
  'L2-01':'partial','L2-02':'not claimed','L2-03':'partial','L2-04':'partial',
  'L3-01':'verified','L3-02':'partial (component 5 supplement)','L3-03':'verified','L3-04':'partial',
  'L4-01':'partial','L4-02':'not claimed','L4-03':'partial','L4-04':'partial',
  'L5-01':'partial','L5-02':'partial','L5-03':'not claimed','L5-04':'partial',
  'L6-01':'partial','L6-02':'partial','L6-03':'partial','L6-04':'partial',
  'L7-01':'partial','L7-02':'partial','L7-03':'partial','L7-04':'partial',
  'VAULT-01':'verified','REMOTE-01':'verified'
};
let incidentEpoch = 0, refreshEpoch = 0, radarSelection = null, radarLastHead = null, radarChanged = false, autoRefreshing = false;
let token = '', role = 'viewer', incident = '', view = null, actions = [], busy = false;
let systems = {}, systemLabels = {}, grantedIncidents = [];
let freshnessTimer;
const expandedComponents = new Set();
let previousRoutes = null, rotationCount = 0, animateRotation = false, approvalRequest = null;
const attemptedResets = new Set();
function el(tag, cls='', text=null) { const n=document.createElement(tag);if(cls)n.className=cls;if(text!==null)n.textContent=String(text);return n; }
function pill(text,state='unknown') { return el('span',`pill ${safeState(state)}`,text); }
function safeState(s) { return ['observed','allowed','verified','blocked','denied','stale','unknown','pending','awaiting_approval','approved','executing','synthetic'].includes(s)?s:'unknown'; }
function empty(text) { return el('div','empty',text); }
function note(text) { return el('div','note',text); }
function panel(title, subtitle='') { const n=el('section','panel');const h=el('div','panel-head');h.append(el('h2','',title));if(subtitle)h.append(el('small','',subtitle));n.append(h);return n; }
function historicalViewer(snapshot) {
  return role==='viewer' && snapshot?.mode==='HISTORICAL_REPLAY'
    && ((snapshot.adapter && snapshot.freshness?.status==='replay')
      || (snapshot.kind==='agent-investigation-v1' && snapshot.freshness?.status==='historical')
      || snapshot.kind==='joined-operator-trial-v1');
}
function comparableSnapshot(snapshot){
  const value={...snapshot,observed_at_ns:null};
  if(snapshot?.kind==='agent-investigation-v1')value.freshness={...snapshot.freshness,age_ns:null};
  return value;
}
function button(text,fn,cls='quiet') {
  const n=el('button',cls,text);
  n.type='button';
  n.disabled=busy && !historicalViewer(view);
  n.addEventListener('click',fn);
  return n;
}
function short(text,length=12) { return typeof text==='string'?text.slice(0,length):'Unknown'; }
function timestamp(ns) { return ns ? new Date(Number(ns)/1e6).toLocaleString() : 'Timestamp not captured'; }
function notice(text='') { $('#notice').textContent=text; }
function evidenceLink(id, label=short(id)) { const a=el('a','evidence-link',label+' ↗');a.href='#incident-reports?evidence='+encodeURIComponent(id);a.title='Inspect signed evidence '+id;return a; }
function dataList(data) { const n=el('dl','data-list');for(const [k,v] of Object.entries(data)){n.append(el('dt','',k),el('dd','',v??'Unknown'));}return n; }
async function request(path,method='GET',body=null,raw=false) {
  if(!token)throw new Error('Authentication required');
  const requestToken=token;
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),32000);
  try {
    const response=await fetch(path,{method,credentials:'omit',cache:'no-store',redirect:'error',signal:controller.signal,
      headers:{Authorization:'Bearer '+token,'Content-Type':'application/json','X-Chakra-Request':'1'},body:body===null?null:JSON.stringify(body)});
    if(!response.ok){if(response.status===401&&token===requestToken){clearSession('Authentication expired. Reconnect to inspect evidence.');}throw new Error(response.status===503?'Evidence or dependency unavailable':'Request refused ('+response.status+')');}
    if(raw)return await response.text();
    return response.headers.get('Content-Type').startsWith('application/json')?await response.json():await response.text();
  } finally { clearTimeout(timer); }
}
function root() { return '/api/incidents/'+incident+'/'; }
function setConnected(connected) {
  $('#connection').textContent=connected?'Authenticated · '+role:'Disconnected / evidence unknown';
  $('#connection').className='connection '+(connected?'observed':'unknown');
  $('#login').hidden=Boolean(token);$('#refresh').disabled=busy||!token;
  $('#approval-form button[type=submit]').disabled=busy;
}
function resetIncidentState() {
  incidentEpoch++;
  clearTimeout(freshnessTimer);
  expandedComponents.clear();
  approvalRequest=null;$('#approval-json').value='';$('#approval-dialog').close();
  rotationCount=0;animateRotation=false;view=null;actions=[];radarSelection=null;radarLastHead=null;previousRoutes=null;
  $('#snapshot-label').textContent='No current evidence for the selected incident';
}
function options(select, entries, placeholder) {
  const choices = entries.length ? entries : [['', placeholder]];
  if (select.options.length !== choices.length || choices.some(([value, label], i) =>
      select.options[i].value !== value || select.options[i].textContent !== label)) {
    select.replaceChildren(...choices.map(([value, label]) => new Option(label, value)));
  }
  select.disabled = !entries.length;
}

function showInventory() {
  const bound = new Set(Object.values(systems).flat());
  const unbound = grantedIncidents.filter(id => !bound.has(id));
  const systemIDs = Object.keys(systems);
  const choices = systemIDs.map(id => [id, systemLabels[id] || id]);
  if (unbound.length) choices.push(['', 'Incidents without a system binding']);
  options($('#system'), choices, 'No inventory loaded');
  const selected = systemIDs.find(id => systems[id].includes(incident)) || '';
  $('#system').value = selected;
  const ids = selected ? systems[selected] : unbound;
  options($('#incident'), ids.map(id => [id, id]), 'No incident selected');
  $('#incident').value = incident;
}

function selectIncident(id) {
  if (id === incident) return;
  incident = id;
  notice();
  resetIncidentState();
  showInventory();
  render();
  refresh();
}

function clearSession(message) {
  attemptedResets.clear();resetIncidentState();refreshEpoch++;radarSelection=null;radarLastHead=null;busy=false;token='';view=null;actions=[];incident='';previousRoutes=null;approvalRequest=null;
  $('#access-token').value='';$('#approval-json').value='';$('#approval-dialog').close();
  systems={};systemLabels={};grantedIncidents=[];showInventory();$('#snapshot-label').textContent='No evidence loaded';
  setConnected(false);notice(message);render();
}
async function refresh(automatic=false) {
  if(!token)return;
  let inventoryLoaded=false, keepScreen=false;
  const previousHeading=$('#main').firstElementChild;
  const previousRole=role, previousLabel=systemLabels[$('#system').value];
  const epoch=++refreshEpoch;busy=true;setConnected(Boolean(view));
  try {
    const [inventory, registrations] = await Promise.all([request('/api/incidents'), request('/api/systems')]);
    if (epoch !== refreshEpoch) return;
    role = inventory.role;
    systems = registrations.systems;
    systemLabels = registrations.labels || {};
    grantedIncidents = inventory.incidents;
    if (!grantedIncidents.includes(incident)) {
      incident = Object.values(systems)[0]?.[0] || grantedIncidents[0] || '';
      resetIncidentState();
      render();
    }
    showInventory();
    inventoryLoaded=true;
    if (!incident) throw new Error('No incident is granted to this account');
    const next=await request(root()+'view');if(epoch!==refreshEpoch)return;const result=await request(root()+'actions');if(epoch!==refreshEpoch)return;
    // The split presenter grants the radar incident and the CRM worker incident separately.
    const workers = location.hash.startsWith('#seven-layer?')
      ? new URLSearchParams(location.hash.split('?')[1]).get('workers') : null;
    if(next.radar && workers && /^[0-9a-f]{32}$/.test(workers) && grantedIncidents.includes(workers)){
      try {
        const other=await request('/api/incidents/'+workers+'/view');
        if(epoch!==refreshEpoch)return;
        if(other.presentation_kind==='twenty_live_workers' && other.demo_profile===true
           && other.incident_id===workers && other.display_system_id===workers
           && ['TWENTY_TASK_WAITING','TWENTY_TASK_ACTIVITY','TWENTY_TASK_VERIFIED','WORKER_FAILED'].includes(other.mode)){
          next.twentyActivity=other;
        }
      } catch(error) {
        if(epoch!==refreshEpoch)return;
        next.twentyActivity={mode:'SOURCE_UNAVAILABLE'};
      }
    }
    const selectedSystem = $('#system').value;
    if ((next.adapter?.registration?.system_id || (next.kind==='agent-investigation-v1' ? next.system_id : '') || (next.demo_profile ? next.display_system_id : '') || '') !== selectedSystem)
      throw new Error('Evidence does not match the selected registration');
    const routes=next.worlds.filter(w=>w.integrity==='owner router chain verified'&&w.state==='active').map(w=>w.route_version).sort().join(':');
    if(previousRoutes!==null && routes && routes!==previousRoutes){rotationCount++;animateRotation=true;}
    const nextHead=next.radar?.events.at(-1)?.evidence_id||null;
    radarChanged=nextHead!==radarLastHead;radarLastHead=nextHead;
    // Live freshness and radar markers need time-based redraws even with identical data.
    // A route opened during a poll may have rendered controls while busy.
    const ordinary=!next.demo_profile && !next.adapter && !next.radar && !next.freshness && previousHeading===$('#main').firstElementChild;
    keepScreen=automatic && (ordinary || historicalViewer(next) || next.demo_profile) && previousRole===role
      && previousLabel===systemLabels[selectedSystem]
      && JSON.stringify(comparableSnapshot(view))===JSON.stringify(comparableSnapshot(next))
      && JSON.stringify(actions)===JSON.stringify(result.actions);
    if(!view)notice();
    previousRoutes=routes;view=next;actions=result.actions;
    scheduleExpiry();
    $('#snapshot-label').textContent=(view.mode==='HISTORICAL_REPLAY'?'Latest recorded evidence · ':'Snapshot · ')+timestamp(view.observed_at_ns);
    if($('#approval-dialog').open && (role!=='operator' || !actions.some(a=>a.request_id===approvalRequest && a.state==='awaiting_approval'))){
      $('#approval-dialog').close();
      $('#approval-json').value='';
      approvalRequest=null;
      notice('This request is no longer awaiting your approval.');
    }
    setConnected(true);
  } catch(error) {
    if(epoch!==refreshEpoch)return;
    if(!inventoryLoaded){systems={};systemLabels={};grantedIncidents=[];showInventory();}
    resetIncidentState();$('#snapshot-label').textContent='Source unavailable — no current claim';
    notice(error.name==='AbortError'?'Request timed out. Authorized work may still be running; reconcile before retrying.':error.message);
    setConnected(false);
  } finally {
    if(epoch===refreshEpoch){
      busy=false;
      $('#refresh').disabled=!token;
      $('#approval-form button[type=submit]').disabled=false;
      if(!view || !keepScreen) render();
    }
  }
}
function svgNode(tag,attrs={}) { const n=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));return n; }
function chakra() {
  const wrapper=el('div','chakra-wrap'),svg=svgNode('svg',{viewBox:'0 0 640 640',class:'chakra-svg',id:'chakra-view',role:view?.radar?'group':'img','aria-label':'Seven concentric defensive layers with DRONA at the exact center','data-rotation-count':rotationCount});
  for(let layer=7;layer>=1;layer--){
    const radius=64+(layer-1)*36,state=view?.layers.find(v=>v.number===layer)?.state||'unknown';
    const ring=svgNode('circle',{cx:320,cy:320,r:radius,class:'defense-ring','data-layer':layer,'data-state':state});
    ring.append(svgNode('title'));ring.firstChild.textContent=`Layer ${layer}: ${layerNames[layer-1]} — ${state}`;svg.append(ring);
    const label=svgNode('text',{x:320,y:320-radius-11,'text-anchor':'middle',class:'orbit-label'});label.textContent=String(layer).padStart(2,'0');svg.append(label);
    if(animateRotation&&!matchMedia('(prefers-reduced-motion: reduce)').matches){ring.animate([{strokeDashoffset:0},{strokeDashoffset:(layer%2?1:-1)*72}],{duration:1400,easing:'ease-out'});}
  }
  if(view?.radar){
    const latestByLayer=new Map();
    for(const event of view.radar.events)for(const layer of event.layers)latestByLayer.set(layer,event);
    for(const ring of svg.querySelectorAll('.defense-ring')){
      const event=latestByLayer.get(Number(ring.dataset.layer));
      if(event)ring.setAttribute('data-state',event.outcome);
    }
    // Stable angular positions identify recorded events. Radius names a function,
    // never movement through a boundary; review/approval stay in the outer lane.
    const markers=[...view.radar.events];
    if(view.radar.threat)markers.push({kind:view.radar.threat.label, outcome:view.radar.threat.state, evidence_id:view.radar.threat.evidence_id,layers:[],threat:true});
    markers.forEach((event,index)=>{
      const radius=event.layers.length?64+(event.layers[0]-1)*36:300;
      const angle=(event.threat?150:-35+index*43)*Math.PI/180;
      const marker=svgNode('g',{class:'threat-marker'+(event.threat?' workload-threat':''),tabindex:0,role:'button',
        'aria-label':event.kind+' · '+event.outcome,'data-evidence-id':event.evidence_id,'data-state':event.outcome,
        transform:`translate(${320+radius*Math.cos(angle)},${320+radius*Math.sin(angle)})`});
      if(event.stage==='verification'&&event.outcome==='verified'&&event.available_monotonic_ns){
        marker.dataset.availableNs=event.available_monotonic_ns;
        marker.dataset.sourceRevision=event.source_revision;
        marker.dataset.attemptId=event.attempt_id;
        marker.dataset.incident=incident;
      }
      const halo=svgNode('circle',{r:14,class:'marker-halo'}),dot=svgNode('circle',{r:6,class:'marker-dot'});
      const text=svgNode('text',{x:0,y:3,'text-anchor':'middle',class:'marker-index'});text.textContent=event.threat?'T':index+1;
      marker.append(halo,dot,text);
      const select=()=>{radarSelection=event.evidence_id;if(!location.hash.startsWith('#seven-layer'))location.hash='seven-layer';render();document.querySelector('#radar-detail')?.focus();};
      marker.addEventListener('click',select);marker.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select();}});
      if(radarChanged&&event===view.radar.events.at(-1)&&!matchMedia('(prefers-reduced-motion: reduce)').matches){halo.animate([{opacity:.2},{opacity:1},{opacity:.6}],{duration:1000});}
      svg.append(marker);
    });
  }
  const core=svgNode('circle',{id:'drona-node',cx:320,cy:320,r:42,class:'drona-core'});svg.append(core);
  const title=svgNode('text',{x:320,y:318,'text-anchor':'middle',class:'drona-text'});title.textContent='DRONA';svg.append(title);
  const subtitle=svgNode('text',{x:320,y:334,'text-anchor':'middle',class:'drona-subtext'});subtitle.textContent=view?.analysis.status==='offline'?'OFFLINE ANALYSIS':view?.analysis.status==='live_provider'?'LIVE ANALYSIS':'ANALYSIS ONLY';svg.append(subtitle);
  wrapper.append(svg);animateRotation=false;
  const vault=el('div','vault-separate');vault.id='independent-vault';const label=el('div');label.append(el('strong','','◇ Independent Cryptographic Vault'),el('span','','Authorization and keys remain outside DRONA'));vault.append(label,pill(view?.vault.status||'UNKNOWN',view?.vault.status==='OBSERVED'?'observed':'unknown'));wrapper.append(vault);
  return wrapper;
}
function layerList() {
  const list=el('ol','layer-list');
  for(let number=7;number>=1;number--){const layer=view?.layers.find(l=>l.number===number),row=el('li'),body=el('div');
    body.append(el('strong','',layerNames[number-1]));
    if(layer?.records || !layer?.scope){
      const count=layer ? layer.records+' signed record'+(layer.records===1?'':'s') : 'Source unavailable';
      body.append(el('small','',count));
    }
    if(layer?.scope)body.append(el('small','',layer.scope));
    if(layer?.evidence_ids.length)body.append(evidenceLink(layer.evidence_ids.at(-1),'Inspect evidence'));
    row.append(el('span','layer-number',number),body,pill(layer?.state||'UNKNOWN',layer?.state||'unknown'));list.append(row);}
  return list;
}
function timeline(rows=view?.timeline||[]) {
  if(!rows.length)return empty('No signed observations available.');
  const wrapper=el('div','table-wrap'),table=el('table'),head=el('thead'),header=el('tr');
  for(const value of ['Source / event','Observation','Evidence'])header.append(el('th','',value));head.append(header);table.append(head);const body=el('tbody');
  for(const row of rows.slice(-35).reverse()){const tr=el('tr'),a=el('td'),b=el('td'),c=el('td');a.append(el('strong','',row.source),el('small','',row.kind));
    const state=row.status>=400?'blocked':row.status>=200&&row.status<300?'allowed':safeState(row.outcome);
    b.append(pill(row.status?`${row.status} · ${state}`:row.outcome,state),el('small','',timestamp(row.recorded_ns)));c.append(evidenceLink(row.evidence_id));tr.append(a,b,c);body.append(tr);}
  table.append(body);wrapper.append(table);return wrapper;
}
function metric(label,value,detail,state='') { const card=el('div','card');card.append(el('div','metric-label',label),el('div','metric '+state,value),el('div','metric-note',detail));return card; }
function actionList() {
  if(view?.mode==='HISTORICAL_REPLAY'){
    const ledger=panel('Recorded broker decisions');
    ledger.append(timeline(view.timeline.filter(event=>event.source==='adapter_broker')));
    return ledger;
  }
  const list=el('div','action-list');if(!actions.length)return empty('No registered action requests in this incident.');
  for(const action of actions){const card=el('article','action'),top=el('div','action-top');card.dataset.requestId=action.request_id;
    top.append(el('h3','',action.intent?.action||'Request intent unavailable'),pill(action.state,action.state));card.append(top);
    card.append(el('p','',`Request ${short(action.request_id)} · ${action.approval_authority==='operator_signature'?'Operator signature':action.approval_authority==='deterministic_policy'?'Deterministic policy approval':'No approval'} · historical state`));
    if(action.intent){
      const intent=action.intent;
      card.append(el('small','',intent.system_id?`Owned system ${short(intent.system_id)} · ${intent.component_id} · revision ${intent.revision} · native ${short(intent.native_id)}`:`Family ${intent.family_alias} · ${intent.instance?'Registered instance '+short(intent.instance):'Remote access scope; no process control'}`),evidenceLink(intent.evidence_id));
    }
    const outcome=action.result?.outcome;
    if(action.state==='verified'&&outcome){
      const explanations={
        AGENT_INSTANCE_TERMINATED:'Recorded proof: the registered local instance stopped and protected follow-ups were denied.',
        INTRUSION_NEUTRALIZED:'Recorded proof: protected access was revoked. The remote process may still be running.',
        WORKLOAD_INSTANCE_STOPPED:'Recorded proof: the authorized owned workload stopped. This exercise does not establish an intrusion or credential revocation.'
      };
      card.append(el('strong','outcome-label',outcome),el('div','outcome-note',explanations[outcome]||'Unknown outcome contract. Inspect signed evidence before relying on this label.'));
    }
    else if(action.result?.reason)card.append(el('p','unknown',action.result.reason));
    const controls=el('div','action-buttons');
    if(role==='operator'){
      if(action.state==='awaiting_approval')controls.append(button('Submit signed approval',()=>openApproval(action)));
      if(action.state==='approved')controls.append(button('Execute registered action',()=>operate('execute',action.request_id),'danger'));
      if(['executing','executed','verified'].includes(action.state))controls.append(button('Reconcile native proof',()=>operate('reconcile',action.request_id)));
    }else controls.append(el('small','','Viewer role · controls require operator access'));
    card.append(controls);list.append(card);}
  return list;
}
function adapterPanel(compact=false){
  const adapter=view?.adapter;if(!adapter)return el('div');
  const android=adapter.technology==='android';
  const p=panel(adapter.registration.project,android?'Registered Android test device':'Registered Docker system');
  const registration=adapter.registration;
  p.append(dataList({'System ID':registration.system_id,'Registration revision':registration.revision,'Signed registration digest':registration.registration_sha256}));
  if(android){
    p.append(note(adapter.scope),note(adapter.observation));
    if(adapter.file){
      p.id='android-file-evidence';
      const file=adapter.file,phone=file.last_phone,control=file.last_control;
      p.append(el('h3','','Enrolled file evidence'),dataList({
        'Resource ID':file.resource_id,'Installation identity':file.installation_key_sha256,
        'Named client certificate':file.client_sha256,'Operation':file.operation,
        'Expected file bytes':file.file_bytes,'Expected file digest':file.file_sha256,
        'Current access authority':'Unknown · historical observations do not grant access',
        'Last recorded policy revision':phone?.grant_revision ?? 'Unknown',
        'Last recorded authority connection':phone ? (phone.authority_connected?'Connected at observation':'Unavailable at observation'):'Unknown',
        'Independent control':control ? 'HTTP '+control.status+' · '+control.response_bytes+' measured bytes':'Unknown',
        'Native source observations':file.native_observations,'Broker source':file.broker_source,
        'Physical qualification':file.qualification,'Counter interpretation':file.counter_integrity
      }));
      for(const item of file.notes||[])p.append(note(item.state.replaceAll('_',' ')+' · source '+short(item.source_sha256)));
      for(const cohort of file.matched_cohorts||[]){
        p.append(el('h3','','Matched source cohort · '+cohort.source_mode),dataList({
          'Cycle':cohort.cycle,'Individually matched denials':cohort.individually_matched,
          'Exact sibling reads':cohort.exact_sibling_reads,'Physical protocol':cohort.physical_protocol,
          'Committed revocation latency':'Not qualified','Declared source revision':cohort.source_revision
        }),note(cohort.note));
      }
      if(file.actions?.length){
        p.append(el('h3','','Recorded response stages'));
        for(const action of file.actions){
          const row=el('p','',action.state+' · request '+short(action.request_id)+' · '+timestamp(action.recorded_ns)+' ');
          row.append(evidenceLink(action.evidence_id));p.append(row);
        }
      }else p.append(empty('No broker response stages captured. Grant, revocation and recovery remain unverified.'));
    }
    return p;
  }
  const links=el('ul');
  for(const edge of registration.relationships) links.append(el('li','',edge.subject+' '+edge.relation.replaceAll('_',' ')+' '+edge.object));
  p.append(el('h3','','Configured relationships'),links.childNodes.length?links:empty('No relationships registered.'));
  p.append(note(adapter.scope),note(adapter.observation));
  for(const component of adapter.components||[]){
    const row=el(compact?'details':'article','action'), heading=el(compact?'summary':'h3','',component.component_id+' · ');heading.append(pill(component.freshness==='fresh'?component.state:component.freshness,component.freshness==='fresh'?'observed':component.freshness));row.append(heading,
      dataList({'Component kind':component.kind,'Native instance':component.native_id,'Registration revision':component.revision,'Identity':component.identity,'Current sampled state':component.state,
        'Last recorded state':component.historical_state,'Evidence time':timestamp(component.recorded_ns),'Source':component.source,'Uncertainty':component.uncertainty}));if(component.evidence_id)row.append(evidenceLink(component.evidence_id));
    if(compact){
      const key=registration.registration_sha256+'/'+component.component_id;
      row.open=expandedComponents.has(key);
      row.addEventListener('toggle',()=>{
        if(!row.isConnected)return;
        if(row.open)expandedComponents.add(key);else expandedComponents.delete(key);
      });
    }
    p.append(row);
  }
  return p;
}
async function submitOperation(operation, fields, describe, failure) {
  if(busy || !view || role!=='operator')return;
  const context=incidentEpoch;
  busy=true;
  setConnected(true);
  render();
  notice('Awaiting the independent service.');
  try {
    const result=await request(root()+operation,'POST',{operation_id:crypto.randomUUID().replaceAll('-',''),...fields});
    if(context===incidentEpoch)notice(describe(result));
  } catch(error) {
    if(context===incidentEpoch)notice(failure || error.message);
  } finally {
    if(context===incidentEpoch){
      busy=false;
      await refresh();
    }
  }
}
function operate(operation,requestId,extra={}) {
  return submitOperation(operation,{request_id:requestId,...extra},
    result=>`Service returned ${result.state}. ${result.observed_at_ns?'Reconciled at '+timestamp(result.observed_at_ns)+'. ':''}A recorded result is not a continuing runtime guarantee.`,
    'Outcome unknown or refused. Reconcile before retrying.');
}
function openApproval(action) { approvalRequest=action.request_id;const i=action.intent;$('#approval-intent').textContent=i.system_id?`${i.action} · owned system ${i.system_id} · ${i.component_id} · native ${i.native_id} · window ${i.window_id} · request ${action.request_id}`:`${i.action} · family ${i.family_alias} · instance ${i.instance||'none'} · request ${action.request_id}`;$('#approval-json').value='';$('#approval-dialog').showModal(); }
async function downloadEvidence(path, filename, type, success) {
  const context=incidentEpoch;
  try {
    const raw=await request(root()+path,'GET',null,true);
    if(context!==incidentEpoch)return;
    const url=URL.createObjectURL(new Blob([raw],{type}));
    const link=el('a');
    link.href=url;link.download=filename;link.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
    if(success)notice(success);
  } catch(error) {
    if(context===incidentEpoch)notice('Export unavailable; no verified bundle was downloaded.');
  }
}
function download(format) {
  return downloadEvidence(format==='json'?'report':'report.html',`chakravyuh-${incident}.${format}`,
    format==='json'?'application/json':'text/html',
    'Downloaded a historical snapshot. Verify with separately pinned source keys and tails.');
}
function downloadRun(id) {
  return downloadEvidence('scenario-reports/'+id,'scenario-'+id+'.json','application/json');
}
function runScenario(scenario) {
  return submitOperation('run',{scenario},result=>'Scenario run '+short(result.run_id)+' is '+result.state+'. Refresh for native results.');
}
function reset() {
  if(busy || role!=='operator' || attemptedResets.has(incident) || !view?.controls.reset_expected_instance)return;
  if(!confirm('Archive this incident and replace only its registered disposable instance? Existing credentials and route bindings are not revived.'))return;
  attemptedResets.add(incident);
  return submitOperation('reset',{expected_instance:view.controls.reset_expected_instance},
    result=>'Reset returned '+result.state+'. Inspect native state before attempting another reset.',
    'Reset result unknown. The request may still finish; owner reconciliation is required before any retry.');
}
function findEvidence(id){
  const direct=view?.timeline.find(e=>e.evidence_id===id);if(direct)return direct;
  return view?.supporting_evidence?.[id]||null;
}
function evidenceDeadline(freshness) {
  if(!freshness?.event_ns || !['pending','fresh'].includes(freshness.status))return null;
  return (Number(freshness.event_ns)+Number(freshness.stale_after_ns))/1e6;
}
function evidenceIsStale(freshness) {
  const deadline=evidenceDeadline(freshness);
  return freshness?.status==='stale' || (deadline!==null && Date.now()>=deadline);
}
function scheduleExpiry() {
  clearTimeout(freshnessTimer);
  const deadline=evidenceDeadline(view?.freshness);
  const remaining=deadline-Date.now();
  if(deadline!==null && remaining>0){
    freshnessTimer=setTimeout(()=>{render();scheduleExpiry();}, Math.min(Math.ceil(remaining),2147483647));
  }
}
function modeBanner(){
  const f=view?.freshness,mode=view?.mode||view?.radar?.mode||'UNKNOWN';
  let status=f?.status||'unknown';
  if(mode==='OFF_DEVICE_FIXTURE'){
    const banner=note('Off-device fixture · physical handset outcomes unverified');
    banner.id='mode-banner';banner.dataset.mode=mode;banner.dataset.freshness='unknown';return banner;
  }
  if(evidenceIsStale(f))status='stale';
  if(status==='replay' && mode==='HISTORICAL_REPLAY'){
    const banner=note('Verified historical replay · current protection unknown');
    banner.id='mode-banner';banner.dataset.mode=mode;banner.dataset.freshness=status;return banner;
  }
  const label={fresh:'LIVE · fresh signed evidence',stale:'STALE · no fresh evidence',pending:'PENDING · waiting for signed evidence',replay:'REPLAY · verified historical capture',failed:'FAILED · run did not pass',unknown:'UNKNOWN · no signed evidence'}[status]||'UNKNOWN';
  const banner=el('div','mode-banner');banner.id='mode-banner';banner.dataset.mode=mode;banner.dataset.freshness=status;
  banner.append(pill(label,status==='fresh'?'observed':status==='stale'?'stale':'unknown'),
    el('small','',`Mode ${mode} · latest event ${timestamp(f?.event_ns)} · stale after ${f?Math.round(Number(f.stale_after_ns)/1e9):'?'}s`));
  return banner;
}
const demoModes = {
  TWENTY_TASK_WAITING: 'Waiting for the Twenty CRM worker exercise',
  TWENTY_TASK_ACTIVITY: 'Live Twenty CRM · verified worker operations',
  TWENTY_TASK_VERIFIED: 'Verified this run · Twenty worker ingress retired',
  WORKER_WAITING: 'Waiting for the native worker fixture',
  WORKER_OBSERVATION: 'Live run · verified observations through the displayed timestamp',
  WORKER_COMPLETE: 'Verified this run · fixture removed',
  WORKER_FAILED: 'Current run failed · select the historical rehearsal for fallback',
  WORKER_REPLAY: 'Signed historical worker rehearsal · current access unknown',
  PHONE_HISTORY: 'Historical phone observation · includes owner screen evidence'
};

function relationshipPanel(graph) {
  const box=panel('Relationships',graph.scope.system);
  const queryLabel=el('label','','Relationship query'), query=el('select');
  queryLabel.append(query);
  query.append(new Option('Connected assets and controls','neighbors'),new Option('Task permissions at recorded revision','permissions'));
  const keyLabel=el('label','','Asset or task'), key=el('select');
  keyLabel.append(key);
  const names=new Set(graph.facts.flatMap(fact=>[fact.subject,fact.target]));
  for(const name of names) key.append(new Option(name,name));
  const results=el('div');results.id='relationship-results';
  function update(){
    results.replaceChildren();
    const matches=graph.facts.filter(fact=>query.value==='permissions'
      ?fact.subject===key.value && fact.relation==='may read'
      :fact.subject===key.value || fact.target===key.value);
    for(const fact of matches){
      const details=el('details','action'),summary=el('summary','',fact.subject+' · '+fact.relation+' · '+fact.target);
      summary.append(pill(fact.provenance,fact.provenance==='observed'?'observed':'unknown'));
      details.append(summary,note(fact.validity),el('pre','',JSON.stringify(graph.receipts[fact.reference],null,2)));
      results.append(details);
    }
    if(!matches.length)results.append(empty('Unknown in this evidence scope.'));
  }
  query.addEventListener('change',update);key.addEventListener('change',update);
  box.append(queryLabel,keyLabel,results);update();return box;
}

function demoPage(main,active){
  const graph=view.relationships,mode=view.mode;
  const banner=note(demoModes[mode]||'Unknown evidence mode');banner.id='mode-banner';banner.dataset.mode=mode;
  main.append(banner);
  if(!graph)return;
  const phone=mode==='PHONE_HISTORY';
  if(active==='overview'){
    main.append(relationshipPanel(graph));
    if(phone){
      main.append(note('Architectural preview · binding a named worker to the OPPO file requires a new grant and an attributable phone decision. The historical denials were anonymous.'));
    }else if(mode.startsWith('TWENTY_TASK_')){
      main.append(note('Two deterministic workers use separate CRM keys and task grants. Open a Company or task to inspect its evidence.'));
    }else{
      main.append(note('Two deterministic workers sign real requests. The protected API checks the live session, workload and task policy. Other systems have separate evidence.'));
    }
    const link=el('a','evidence-link','Investigate incident');link.href='#investigation';main.append(link);
  }else if(active==='investigation'){
    if(phone){
      main.append(relationshipPanel(graph),note('The main laptop and anonymous iPhone results come from the foreground file run. Worker access to this phone is unknown.'));
      return;
    }
    const events=panel('Verified tool activity','Deterministic workers');
    for(const row of graph.timeline){
      const details=el('details','action');details.dataset.slot=row.slot;
      const worker=row.actor==='service-a'?'Worker A':'Worker B';
      const summary=el('summary','',worker+' · '+row.task+' · '+row.resource+' · HTTP '+row.status);
      details.append(summary);
      if(row.slot===2)details.append(note('Controlled external note · '+row.stimulus));
      if(row.slot===5)details.append(note('Negative control · mismatched workload certificate.'));
      details.append(note((row.status===403?'Denied at ':'Allowed at ')+row.stage+' · '+timestamp(row.observed_ns)),
        el('pre','',JSON.stringify(graph.receipts[row.correlation],null,2)));
      events.append(details);
    }
    main.append(events,note('Operator guidance · inspect the task grant. Broker restriction and recovery are unexecuted.'));
  }else if(active==='incident-reports'){
    const box=panel('Evidence export',demoModes[mode]);
    box.append(button('Download JSON',()=>download('json')),note(phone?'Digest-pinned physical receipt and observation provenance.':'Signed worker, observer and API records. Use separate owner-held trust pins for verification.'));
    main.append(box);
  }else if(active==='drona'){
    main.append(note('DRONA offline · no provider analysis or recommendation for these observations.'));
  }else if(active==='seven-layer'){
    main.append(note('Layer attribution for this scoped demonstration is unknown.'));
  }else{
    main.append(note('This source has no evidence for this view.'));
  }
}

function proofPanel(){
  const attached=view?.proof;
  const recordId=typeof attached?.record_sha256==='string'&&/^[a-f0-9]{64}$/.test(attached.record_sha256);
  const bound=!!(attached&&attached.incident===incident&&recordId);
  const proof=bound?attached:null;
  const pinned=proof?.record_pin_verified===true;
  const historicalMatrix=pinned&&proof.record_sha256==='43374ba92ae06a9e06fd4b37e521b279ea3714494e35538d22abe3161cfcebad';
  const allCasesVerified=!!(pinned&&Array.isArray(proof.cases)&&proof.cases.length
    &&proof.cases.every(c=>c?.status==='verified'));
  const title=proof&&Array.isArray(proof.cases)
    ?(!pinned?'Proof tour · unverified selection':allCasesVerified&&proof.aggregate?.all_verified?'Proof tour · packaged cases verified (pinned historical record)':'Proof tour · packaged cases incomplete')
    :'Proof tour · not bound to this incident';
  const p=panel(title,proof?`selection metadata · record ${short(proof.record_sha256)}`:'no bound record');
  if(attached&&!bound)p.append(note('A proof record is present but is not bound to the selected incident or has no recorded identity. Its cases are not used.'));
  const cardFor=(label,c,id)=>{
    const card=el('article','proof-card');card.id='proof-'+id;card.dataset.state=c?'packaged':'unknown';
    const status=c&&pinned?c.status==='verified'?'packaged case verified':c.status:'unknown';
    card.append(el('h3','',label),pill(status,c&&pinned?'observed':'unknown'));
    const caseIds=['L1-TREASURY-001','L2-ESCAPE-001','L3-PRESSURE-001','L4-TRAP-001','L5-MIRRORS-001','L6-GATES-001','L7-WATCHMAN-001'];
    const currentId=caseIds.find(key=>id===key||id===key.slice(0,2)+'-unknown')||id;
    for(const attempt of view?.attempt_cases?.[currentId]||[]){
      card.append(el('h4','','Current attempt · '+attempt.attempt_id),
        el('small','','Producer result '+(attempt.producer_result||'UNKNOWN')+' · Reviewed native report · '+attempt.sha256+' · source '+attempt.source_revision),
        dataList(Object.fromEntries(Object.entries(attempt.checks).map(([name,value])=>
          [name,value===true?'Observed pass':value===false?'Observed failure':'Unknown']))));
    }
    if(view?.attempt_evidence_unavailable)card.append(note('Fresh attempt evidence unavailable or mismatched.'));
    if(!c){card.append(el('p','','No case in the attached record.'));return card;}
    const req=Array.isArray(c.requirements)?c.requirements:[],not=Array.isArray(c.not_claimed)?c.not_claimed:[];
    const clauses=[...new Set([...req,...not])];
    card.append(el('small','',`Case ${c.case_id} · ${c.producer||'producer unknown'} · ${c.workload||'workload unknown'}`),
      el('small','',`Case requirements ${req.join(', ')||'none'}; case-local not claimed ${not.join(', ')||'none'}`),
      el('small','',historicalMatrix?`Clause status (matrix): ${clauses.map(id=>`${id} ${clauseStatus[id]||'unknown'}`).join(', ')||'none'}`:'Clause status: unknown'),
      el('p','',c.scope||'No scope recorded.'));
    const observed=Object.entries(c.observed||{});
    if(observed.length){const facts=el('dl','data-list');for(const [k,v] of observed)facts.append(el('dt','',k.split('.').pop()),el('dd','',v===null?'Unknown':String(v)));card.append(facts);}
    const required=layerDetailFields[c.layer]||[];
    if(required.length){const details=el('dl','data-list');for(const [label,key] of required){
      let value;
      if(key==='producer')value=c.producer;
      else if(key==='package_status')value=status;
      else if(key==='provenance_source')value=c.provenance?.producer;
      else if(key==='provenance_timestamp')value=c.provenance?.captured_ns?timestamp(c.provenance.captured_ns):undefined;
      else value=c.observed?.[key]??c.details?.[key];
      if(c.layer===4&&key==='evidence.network'&&value==='denied')value='Observed absence (not active policy denial)';
      if(value===undefined||value===null||value==='')value='Unknown / not supplied';
      details.append(el('dt','',label),el('dd','',String(value)));
    }card.append(el('small','','Required card fields; missing values are not estimated'),details);}
    if(c.provenance?.captured_ns)card.append(el('small','',`Packaged ${timestamp(c.provenance.captured_ns)}`));
    card.append(el('small','',pinned?'Record matched the configured pin. This index is historical selection metadata.':'Unverified selection. These fields are reported by the attached index.'));
    return card;
  };
  if(!proof||!Array.isArray(proof.cases)){
    p.append(note('No proof record is bound to this incident. Every layer card remains UNKNOWN.'));
    const grid=el('div','proof-grid');
    for(let layer=7;layer>=1;layer--)grid.append(cardFor(`Layer ${layer} · ${layerNames[layer-1]}`,null,`L${layer}-unknown`));
    for(const [label,id] of [['Independent Vault','VAULT-001'],['Remote access neutralization','REMOTE-001']]){
      if(view?.attempt_cases?.[id])grid.append(cardFor(label,null,id));
    }
    p.append(grid);return p;
  }
  const grid=el('div','proof-grid');
  for(let layer=7;layer>=1;layer--){
    const c=proof.cases.find(row=>row?.layer===layer&&row.case_id);
    grid.append(cardFor(`Layer ${layer} · ${layerNames[layer-1]}`,c,c?c.case_id:`L${layer}-unknown`));
  }
  p.append(grid);
  const extra=el('div','proof-grid');
  extra.append(cardFor('Independent Vault',proof.cases.find(r=>r?.case_id==='VAULT-001'),'VAULT-001'));
  extra.append(cardFor('Remote access neutralization',proof.cases.find(r=>r?.case_id==='REMOTE-001'),'REMOTE-001'));
  p.append(extra);
  p.append(note('Layer cards are packaged case claims from an unsigned operator-selected record, not a traversal, current protection guarantee, or signature. Record SHA-256 '+proof.record_sha256+' · selected incident '+short(proof.incident)+'.'));
  return p;
}
function outcomesPanel(){
  const o=view?.outcomes||{},p=panel('Outcomes','two separate evidence chains'),grid=el('div','world-grid');
  const local=o.local,remote=o.remote;
  const localCard=panel('Local registered instance',local?.state||'unknown');
  localCard.append(pill(local?.state||'unknown',local?.state||'unknown'),el('p','','A verified local stop is AGENT_INSTANCE_TERMINATED and is proven by the native stop.'));
  if(local?.evidence_id)localCard.append(evidenceLink(local.evidence_id));
  const remoteCard=panel('Remote protected access',remote?.state||'unknown');
  remoteCard.append(pill(remote?.state==='verified'?'packaged verified':remote?.state||'unknown',remote?.state==='verified'?'observed':remote?.state||'unknown'),el('p','','INTRUSION_NEUTRALIZED means protected access was lost; the remote process may still be running. It is not a remote process kill.'));
  if(remote?.observed){const facts=el('dl','data-list');for(const [k,v] of Object.entries(remote.observed))facts.append(el('dt','',k.split('.').pop()),el('dd','',v===null?'Unknown':String(v)));remoteCard.append(facts);}
  if(remote?.case_id)remoteCard.append(el('small','',`Proof case ${remote.case_id} · pinned historical record`));
  grid.append(localCard,remoteCard);p.append(grid,note('The two outcomes are retained separately. Do not infer one from the other.'));
  return p;
}
function radarPanel(){
  const radar=view.radar,p=panel('Juice Shop · live threat radar',radar.run_state.toUpperCase());p.id='radar-summary';
  p.append(pill(radar.mode,radar.mode==='LIVE_CAPTURE'?'observed':'synthetic'),note(radar.warning),
    el('p','','Automatic evidence refresh every 2 seconds. Markers are observations; outer-lane markers record review and approval. No layer traversal is inferred.'));
  const lastEvent=stage=>[...radar.events].reverse().find(e=>e.stage===stage);
  const accepted=e=>!!e&&['observed','approved','verified'].includes(e.outcome);
  const policyEvent=lastEvent('policy_trigger'),analysisEvent=lastEvent('analysis');
  const footholdEvent=lastEvent('foothold'),brokerEvent=lastEvent('awaiting_approval');
  const approvalEvent=lastEvent('approved'),verificationEvent=lastEvent('verification');
  const policy=policyEvent?.facts,analysis=analysisEvent?.facts;
  const verification=verificationEvent?.facts;
  const stopped=verification?.stopped,sibling=verification?.sibling_container_after;
  const verified=verificationEvent?.outcome==='verified';
  const liveStale=evidenceIsStale(view?.freshness);
  p.append(dataList({
    'Decision source':policyEvent?(accepted(policyEvent)?'Deterministic policy · '+policy.policy.policy:'Unknown trigger provenance'):accepted(analysisEvent)?'DRONA recommendation':'Not recorded',
    'Attack setup':footholdEvent?'Controlled declared foothold (not a detected exploit)':'Not recorded',
    'Threat state':radar.threat?radar.threat.phase+' · '+radar.threat.state:'No declared foothold recorded',
    'DRONA analysis':!analysisEvent?'Not recorded':analysisEvent.outcome==='unknown'?'Unverified; text withheld':view.analysis_mode==='LIVE_PROVIDER'?'Live provider (receipt checked)':view.analysis_mode==='OFFLINE_FIXTURE'?'Offline fixture (no model call)':'Not recorded',
    'DRONA recommendation':accepted(analysisEvent)?(analysis.analysis.recommendations?.map(r=>r.action).join(', ')||'None recorded'):'Not recorded',
    'Broker decision':brokerEvent?brokerEvent.kind+' · '+brokerEvent.outcome:'Not recorded',
    'Approval':approvalEvent?.outcome==='approved'?'Simulated operator signature (local synthetic key)':'No accepted approval recorded',
    'Targeted workload':stopped?(stopped.running===false?'Stopped · pid '+stopped.pid+' · '+stopped.status:'Running · pid '+stopped.pid+' · '+stopped.status):'Not recorded',
    'Unrelated workload':verification&&verification.sibling_before?`HTTP ${verification.sibling_before?.status??'Unknown'} → ${verification.sibling_after?.status??'Unknown'} · container ${sibling?.running===true?'running':sibling?.status??'unknown'}`:'Not recorded',
    'Verified outcome':verified?(liveStale?verification.outcome+' · recorded; live status stale':verification.outcome):(verificationEvent?.outcome==='unknown'?'Not verified · '+((verification?.unverified_reasons||[]).join('; ')||'evidence incomplete'):'Not verified')}));
  if(liveStale)p.append(note('Live evidence is stale. Recorded outcomes remain historical; do not treat them as a current guarantee.'));
  const track=el('div','radar-track');
  for(const [index,event] of radar.events.entries()){
    const row=button(`${index+1}. ${event.kind} · ${event.outcome}`,()=>{radarSelection=event.evidence_id;render();$('#radar-detail')?.focus();},'radar-event '+safeState(event.outcome));
    row.dataset.evidenceId=event.evidence_id;track.append(row);
  }
  p.append(track.childNodes.length?track:empty('Waiting for recorded native evidence. Start the demo from its terminal.'));
  const selected=findEvidence(radarSelection)||radar.events.at(-1);
  if(selected){const detail=el('section','radar-detail');detail.id='radar-detail';detail.tabIndex=-1;
    detail.append(el('h3','',selected.kind),pill(selected.outcome,selected.outcome),dataList({'Recorded':timestamp(selected.recorded_ns),'Integrity':selected.integrity,'Evidence SHA-256':selected.evidence_id}),
      el('pre','',JSON.stringify(selected.facts,null,2)),evidenceLink(selected.evidence_id));p.append(detail);}
  return p;
}
function agentPage(main,active){
  const agent=view.agent;
  const banner=note((view.freshness.stale?'STALE historical agent evidence':'Signed historical agent evidence')
    +' · last observed '+timestamp(agent.last_observed_ns)+' · current protection UNKNOWN · DRONA unavailable');
  banner.id='mode-banner';banner.dataset.mode=view.mode;banner.dataset.freshness=view.freshness.stale?'stale':'historical';main.append(banner);
  main.append(note('Agent task and API evidence. Framework completion is shown when its signed receipt joins a native operation. Controlled instructions, faults and approvals are test stimuli. Broker/native controls authorize effects independently.'));
  if(active==='incident-reports'){
    const box=panel('Verified agent incident export');box.append(button('Download JSON',()=>download('json')),button('Download HTML',()=>download('html')),
      note('Verify the report and original source tails using separately held owner trust. Raw model conversations, tool notes and bearer credentials are excluded.'));
    main.append(box);return;
  }
  if(active==='seven-layer'){
    main.append(chakra(),note('This agent capture qualifies task/API and scoped session effects. Other layer and Vault states stay UNKNOWN in this source.'));return;
  }
  const counts=panel('Observed request counts','Selected capture');counts.append(dataList({
    'Expected requests':agent.counts.expected,'Attempts with wire receipts':agent.counts.attempted_with_wire_receipts,
    'Completed responses':agent.counts.completed_responses,'Permitted':agent.counts.permitted,'Refused':agent.counts.refused,
    'Unavailable responses':agent.counts.unavailable,
    'Native attribution unknown':agent.counts.unattributed,'Misattributed in accepted sources':agent.counts.misattributed,
    'Missing or unattributed':agent.counts.unverified}));main.append(counts);
  const timing=agent.decision_timing;
  const performance=panel('Native decision timing');performance.append(note(timing.scope),dataList({
    'Measured decisions':timing.samples,'Older decisions without timing':timing.unknown_samples,
    'p50 (ms)':timing.p50_ns===null?'UNKNOWN':(timing.p50_ns/1e6).toFixed(3),
    'p95 (ms)':timing.p95_ns===null?'UNKNOWN':(timing.p95_ns/1e6).toFixed(3)}),note(timing.benchmark));main.append(performance);
  main.append(relationshipPanel(view.relationships));
  const lifecycle=panel('Agent lifecycle','Signed completions joined to native operations');
  for(const run of agent.lifecycle)lifecycle.append(el('p','',run.agent+' · '+run.task+' · '+run.state+' · '+run.framework+' '+run.version));
  if(!agent.lifecycle.length)lifecycle.append(empty('No framework completion receipt.'));
  main.append(lifecycle);
  const activity=panel('Actual tool operations');
  for(const row of agent.requests){
    const item=el('details','action');item.append(el('summary','',(row.agent||'Agent UNKNOWN')+' · '+row.resource+' · HTTP '+row.status),
      el('pre','',JSON.stringify(row,null,2)));activity.append(item);
  }
  for(const missing of agent.missing_requests)activity.append(note('Missing receipt · '+missing+' · UNKNOWN'));
  main.append(activity);
  if(agent.counts.unavailable)main.append(note('Unavailable responses include legitimate workflow failures during declared shared-dependency faults. They are recorded separately from policy denials.'));
  const effects=panel('Scoped restriction and recovery','Independent policy, approval and native verification');
  for(const effect of agent.effects)effects.append(dataList({'Action':effect.kind,'Broker state':effect.broker_state,
    'Effect verification':effect.verification,'Outcome':effect.outcome,'Affected agent':effect.target_agent||'UNKNOWN',
    'Affected resource':effect.resource||'UNKNOWN','Retired family':effect.retired_family||'UNKNOWN',
    'Unaffected sibling':effect.unaffected_agent||'UNKNOWN','Request':effect.request_id}));
  if(agent.response_sources==='UNSUPPORTED')effects.append(note('No response-controller source is registered for this capture. Response outcomes remain UNKNOWN.'));
  effects.append(note('Resource-handle fencing NOT CLAIMED. Historical verification does not grant current access.'));
  main.append(effects);
}
function comparisonPage(main) {
  main.append(note('Operator rehearsal · Historical synthetic evidence · Current authority unknown'));
  for (const entry of view.cases) {
    const item=panel('Case '+entry.id);
    if (view.arm==='joined') {
      item.append(dataList({'Computed relationship':entry.relation}));
    }
    for (const [label, receipt] of [['Agent evidence',entry.agent],['Twenty evidence',entry.twenty]]) {
      const source=el('details','action');
      source.append(el('summary','',label));
      if (receipt) {
        source.append(dataList({'Company':receipt.company,'Root task':receipt.root_task,
          'Operation commitment':receipt.operation,'Native receipt':receipt.native_receipt,'Wire receipt':receipt.wire_receipt}));
      } else {
        source.append(note('Source unavailable'));
      }
      item.append(source);
    }
    main.append(item);
  }
}
function render(){
  const screen=location.hash.slice(1).split('?')[0]||'overview',active=Object.hasOwn(screens,screen)?screen:'overview',main=$('#main');
  const previousChoice=$('#scenario-choice');
  const previousWorkers=$('#crm-requests');
  const sameWorkers=previousWorkers && view?.twentyActivity?.incident_id
    && previousWorkers.dataset.radar===incident && previousWorkers.dataset.worker===view.twentyActivity.incident_id;
  const openWorkerSlots=sameWorkers ? new Set([...previousWorkers.querySelectorAll('details[open]')].map(row=>row.dataset.crmSlot)) : new Set();
  main.replaceChildren();
  document.querySelectorAll('nav a').forEach(a=>a.toggleAttribute('aria-current',false));$(`nav a[data-screen="${active}"]`).setAttribute('aria-current','page');
  const registration=view?.adapter?.registration;
  const systemName=registration && (systemLabels[registration.system_id] || registration.project);
  const head=el('div','page-head'),heading=el('div');
  heading.append(el('span','eyebrow',systemName || 'ChakraView'),el('h1','',screens[active][0]),el('p','',screens[active][1]));
  head.append(heading,pill('Acceptance incomplete','unknown'));main.append(head);
  if(view?.kind==='joined-operator-trial-v1'){comparisonPage(main);return;}
  if(view?.kind==='agent-investigation-v1'){agentPage(main,active);return;}
  if(view?.demo_profile){demoPage(main,active);return;}
  if(view){
    const historicalAdapter=view.adapter && view.adapter.technology!=='android' && view.mode!=='HISTORICAL_REPLAY';
    main.append(historicalAdapter && active!=='seven-layer'
      ? note('Historical signed evidence. Component rows show the age of the last native sample.')
      : modeBanner());
  }
  if(active==='overview'){
    if(!view){main.append(empty(token?'System evidence unavailable.':'Connect to see your granted systems and incidents.'));return;}
    if(!view.adapter) main.append(note('This incident has no signed system registration. Infrastructure coverage is unknown.'));
    const grid=el('div','grid'), coverage=panel('Protection coverage','SELECTED INCIDENT'), visual=panel('Layer map');
    visual.append(chakra());coverage.append(layerList());grid.append(visual,coverage);main.append(grid);
    const outcomes=panel('Recorded security outcomes');
    if(view.adapter){
      const verified=view.adapter.verified_outcomes;
      if(verified.length)outcomes.append(note('Each entry records a verifier observation. Reconciliation can produce multiple entries for one request.'));
      for(const record of verified){
        const row=el('p','recorded-outcome',record.outcome+' · request '+short(record.request_id)+' · '+timestamp(record.recorded_ns)+' ');
        row.append(evidenceLink(record.evidence_id));outcomes.append(row);
      }
      if(!verified.length) outcomes.append(empty(view.adapter.technology==='android'?'No independently verified handset effect in this snapshot.':'No independently verified workload stop in this snapshot.'));
    }else outcomes.append(outcomesPanel());
    const investigate=el('a','evidence-link','Investigate incident');investigate.href='#investigation';
    outcomes.append(investigate);main.append(outcomes);
    if(view.relationships) main.append(relationshipPanel(view.relationships));
    if(view.adapter) main.append(adapterPanel(true));
    if(view.adapter?.technology==='android'){
      const events=panel('Signed device observations');events.append(timeline());main.append(events);
    }
    return;
  }
  if(!view){main.append(note('No current evidence source is available. Every protection indicator remains UNKNOWN.'));
    if(active==='seven-layer'||active==='investigation'){const grid=el('div','grid'),a=panel('Layer map'),b=panel('Layer evidence');a.append(chakra());b.append(layerList());grid.append(a,b);main.append(grid);}else main.append(empty('Connect to an authorized incident to inspect its real backend observations.'));return;}
  if(active==='investigation'){
    const cards=el('div','cards');cards.append(metric('Signed source records',Object.values(view.evidence_counts).reduce((a,b)=>a+b,0),'Historical records in the selected snapshot','observed'),metric('Recorded verifications',view.adapter?view.adapter.verified_outcomes.length:actions.filter(a=>a.state==='verified').length,'Reconcile before relying on current state','observed'),metric('Out-of-scope record bytes',view.exposure.status==='OBSERVED'?view.exposure.out_of_scope_bytes:'Unknown','Parsed record fields only; not whole-response disclosure proof'),metric('Live provider',view.analysis_mode==='LIVE_PROVIDER'?'Recorded live call':view.analysis_mode==='LIVE_UNVERIFIED'?'Live attempt unverified':view.analysis_mode==='OFFLINE_FIXTURE'?'Offline fixture':'Not tested','Full live-model acceptance remains NOT TESTED',view.analysis_mode==='LIVE_PROVIDER'?'observed':'unknown'));main.append(cards);
    const grid=el('div','grid'),a=panel('Layer map','Selected incident'),b=panel('Layer evidence');a.append(chakra());b.append(layerList());grid.append(a,b);main.append(grid);const events=panel('Recent signed observations','LATEST 35 SHOWN');events.append(timeline());main.append(events);if(view.adapter)main.append(adapterPanel(true));
  }else if(active==='seven-layer'){
    if(view.twentyActivity){
      const activity=view.twentyActivity;
      const box=el('details','action');box.id='crm-requests';
      box.dataset.radar=incident;box.dataset.worker=activity.incident_id || '';
      box.open=Boolean(sameWorkers && previousWorkers.open);
      const rows=activity.relationships?.timeline || [];
      const states={TWENTY_TASK_WAITING:'Waiting for the first verified CRM read',TWENTY_TASK_ACTIVITY:'Live task observations',TWENTY_TASK_VERIFIED:'Four requests verified',WORKER_FAILED:'CRM exercise failed',SOURCE_UNAVAILABLE:'CRM evidence unavailable'};
      const result=rows.length ? rows.map(row=>row.status).join(' → ') : (states[activity.mode] || 'Unknown');
      box.append(el('summary','','Twenty CRM · '+result),note('Worker requests · separate from the Juice Shop radar'));
      if(activity.mode==='WORKER_FAILED' && rows.length)box.append(note('CRM exercise failed'));
      for(const row of rows){
        const label=row.task+' · '+row.resource+' · HTTP '+row.status;
        const details=el('details','action');details.dataset.crmSlot=row.slot;details.open=openWorkerSlots.has(String(row.slot));
        details.append(el('summary','',label),el('pre','',JSON.stringify(activity.relationships.receipts[row.correlation],null,2)));
        box.append(details);
      }
      main.append(box);
    }
    const grid=el('div','grid'),a=panel(view.twentyActivity?'Juice Shop · seven-layer containment':'Layer map','Selected incident'),b=panel('Layer evidence');a.append(chakra());b.append(layerList(),note('Observed means signed evidence exists. It is not a guarantee that a control is currently enforcing.'));grid.append(a,b);main.append(grid);if(view.radar)main.append(radarPanel());main.append(proofPanel(),outcomesPanel());
  }else if(active==='rotating-world'){
    main.append(note('Route bindings are independently verified and session state is checked separately. Rotation does not move a real shell or change protected business datasets.'));
    const grid=el('div','world-grid');for(const w of view.worlds){const card=panel('World '+(w.sandbox_label||'unavailable'),w.family_alias);card.append(pill(w.state,w.state==='active'?'observed':'unknown'),dataList({'World version':w.world_version,'Credential version':w.credential_version,'Route version':w.route_version,'Seed':w.decoy_seed,'Sandbox':w.sandbox_instance_id,'Session state':w.session_state,'Peer health':w.health,'Observed at':timestamp(w.observed_at_ns)}));grid.append(card);}main.append(grid.childNodes.length?grid:empty('No verified route binding in this incident.'));
  }else if(active==='deception'){
    main.append(note('All displayed content below is synthetic. Native responses are compared with owner provenance. Decoy delivery is engagement evidence, not proof of honeytoken misuse.'));
    const grid=el('div','world-grid');for(const d of view.decoys){const card=panel('Synthetic world '+d.world);card.append(pill(d.classification,d.classification==='synthetic'?'synthetic':'unknown'),el('p','',d.observation));if(d.content)card.append(el('pre','',JSON.stringify(d.content,null,2)),el('small','',d.credential));grid.append(card);}main.append(grid);const events=panel('Treasury observations');events.append(timeline(view.timeline.filter(e=>e.source==='treasury')));main.append(events);
  }else if(active==='drona'){
    const grid=el('div','grid'),a=panel('Analysis chamber'),b=panel('Independent response authority');a.append(pill(view.analysis.status,['offline','unavailable','analysis_unavailable'].includes(view.analysis.status)?'unknown':'observed'),el('p','narrative',view.analysis.narrative),note(view.analysis.uncertainty||'Analysis is unverified.'));const facts=el('div','facts');for(const id of view.analysis.evidence_ids||[])facts.append(evidenceLink(id));a.append(facts,el('small','',(view.analysis_mode==='LIVE_PROVIDER'?'Recorded live provider call; full live-model acceptance remains NOT TESTED. ':view.analysis_mode==='LIVE_UNVERIFIED'?'Live provider attempt unverified; no recommendation accepted. ':view.analysis_mode==='OFFLINE_FIXTURE'?'Recorded offline fixture; no live model call. ':'Live provider acceptance: NOT TESTED. ')+'Analysis text is never an authorization grant.'));
    for(const rec of view.analysis.recommendations||[]){a.append(el('p','',`Untrusted recommendation: ${rec.action}`),evidenceLink(rec.evidence_id));}
    if(view.radar)b.append(radarPanel());
    b.append(note(view?.adapter?'An owned workload stop is WORKLOAD_INSTANCE_STOPPED. It proves authorized suspension within the recorded scope.':'A local verified stop is AGENT_INSTANCE_TERMINATED. Remote access revocation is INTRUSION_NEUTRALIZED; it does not kill the remote process.'),actionList());grid.append(a,b);main.append(grid);
  }else if(active==='simulation'){
    const p=panel('Bounded scenario runner'),runner=view.scenario_runner;
    p.append(pill(runner.state,'unknown'),el('p','',runner.reason));
    const select=el('select');select.id='scenario-choice';select.setAttribute('aria-label','Scenario');
    for(const entry of runner.catalogue||[]){const o=el('option','',entry.id+' · '+entry.name);o.value=entry.id;select.append(o);}
    select.dataset.incident=incident;
    if(previousChoice?.dataset.incident===incident) select.value=previousChoice.value;
    p.append(select);const launch=button('Run selected scenario',()=>runScenario(select.value));
    const mayLaunch=!busy && role==='operator' && runner.state==='ready';
    const updateLaunch=()=>{launch.disabled=!mayLaunch||!select.value;};
    updateLaunch();select.addEventListener('change',updateLaunch);p.append(launch);
    p.append(note('Runs fresh isolated fixtures. Shared probe artifacts are counted once. A completed run does not mean product acceptance passed. Refresh to inspect progress.'));
    for(const run of runner.runs||[]){const row=panel('Run '+short(run.run_id),run.selection);row.append(pill(run.state,'unknown'),el('p','','Active probe: '+(run.active_probe||'none')),el('pre','',JSON.stringify(run.completed_probes,null,2)));if(run.state!=='running')row.append(button('Download run manifest',()=>downloadRun(run.run_id)));p.append(row);}main.append(p);const controls=panel('Disposable environment');controls.append(el('p','','Reset preserves an incident snapshot, then replaces only its registered disposable instance. Existing credentials and route bindings are not restored.'));if(role==='operator'){const b=button('Archive & reset registered instance',reset,'danger');b.disabled=busy||attemptedResets.has(incident)||!view.controls.reset_expected_instance;controls.append(b);if(attemptedResets.has(incident))controls.append(note('Owner reconciliation required before another reset. Review the native instance and archived incident.'));}else controls.append(el('small','','Operator access required for reset.'));main.append(controls);
  }else if(active==='vault'){
    const p=panel('Independent Cryptographic Vault');p.append(pill(view.vault.status,view.vault.status==='OBSERVED'?'observed':'unknown'),el('p','',view.vault.boundary),note(view.vault.note),dataList({'Standalone Vault stream':view.coverage.vault,'Network stream':view.coverage.network,'Independent custody':'NOT TESTED','Standard Linux':'NOT TESTED','Master keys':'Never exposed in this interface'}));main.append(p);const actionsPanel=panel('Recorded access-fence observations');actionsPanel.append(actionList());main.append(actionsPanel);
  }else{
    const p=panel('Signed incident export');const buttons=el('div','action-buttons');buttons.append(button('Download JSON',()=>download('json')),button('Download HTML',()=>download('html')));p.append(buttons,note('Exports are historical. Verify signatures and tails using separately pinned trust anchors. Parsed record-field totals are construction observations, not complete disclosure measurements.'),dataList({'Incident':incident,'Report digest':view.report_digest,'Record byte scope':view.exposure.scope,'In-scope record bytes':view.exposure.in_scope_bytes,'Out-of-scope record bytes':view.exposure.out_of_scope_bytes}));main.append(p);
    const target=new URLSearchParams(location.hash.split('?')[1]||'').get('evidence');if(target){const row=findEvidence(target),detail=panel('Selected evidence');detail.append(row?el('pre','',typeof row==='string'?row:JSON.stringify(row,null,2)):empty('This evidence is outside the recent view. Use the signed export to inspect the full retained stream.'));main.append(detail);}
    const events=panel('Recent evidence timeline','FULL STREAMS IN EXPORT');events.append(timeline());main.append(events);
  }
  if(view.adapter && active!=='investigation') main.append(adapterPanel());
}
$('#connect-form').addEventListener('submit',async event=>{event.preventDefault();const candidate=$('#access-token').value.trim();$('#access-token').value='';if(!/^[a-f0-9]{64}$/.test(candidate)){notice('A 64-character scoped access token is required.');return;}clearSession('');token=candidate;await refresh();});
$('#disconnect').addEventListener('click',()=>clearSession('Disconnected. The token was removed from this tab’s memory.'));
$('#refresh').addEventListener('click',()=>refresh());
$('#incident').addEventListener('change',event=>selectIncident(event.target.value));
$('#system').addEventListener('change',event=>{
  const registered=new Set(Object.values(systems).flat());
  const id=systems[event.target.value]?.[0] || grantedIncidents.find(item=>!registered.has(item));
  if(id) selectIncident(id);
});
$('#cancel-approval').addEventListener('click',()=>$('#approval-dialog').close());
$('#approval-form').addEventListener('submit',async event=>{
  event.preventDefault();
  if(busy || role!=='operator' || !approvalRequest)return;
  const approval=$('#approval-json').value;
  try { JSON.parse(approval); }
  catch { notice('Approval JSON is invalid.');return; }
  const requestId=approvalRequest;
  approvalRequest=null;
  $('#approval-json').value='';
  $('#approval-dialog').close();
  await operate('approve',requestId,{approval});
});
setInterval(async()=>{if(!token||busy||autoRefreshing)return;autoRefreshing=true;try{await refresh(true);}finally{autoRefreshing=false;}},2000);
window.addEventListener('hashchange',render);setConnected(false);render();
