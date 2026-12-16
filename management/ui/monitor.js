/* Signal Field instruments: real authenticated observations only. */
let current='Overview';
const e=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const I=n=>`<svg class="ic" aria-hidden="true"><use href="#i-${e(n)}"/></svg>`;
function toast(message){const el=document.getElementById('toast');el.textContent=message;el.hidden=false;clearTimeout(toast.timer);toast.timer=setTimeout(()=>el.hidden=true,6000);}
function drawer(title,sub,body){document.getElementById('drawer').innerHTML='<div class="drawerhead"><div><div class="caps">'+e(sub)+'</div><h2>'+e(title)+'</h2></div><button class="iconbtn" data-signal-action="close-drawer" aria-label="Close">×</button></div><div class="drawerbody">'+body+'</div>';document.getElementById('drawerbg').classList.add('show');}
function closeDrawer(){document.getElementById('drawerbg').classList.remove('show');}
function download(name,text,type){const url=URL.createObjectURL(new Blob([text],{type})),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
const Telemetry = (() => {
  'use strict';
  const PERIOD = 2000, STALE_MS = 10000, MAX_HISTORY = 900;
  const state = {mode:'push',paused:false,range:300,sample:null,history:[],receivedAt:0,error:'',path:'',request:null,generation:0,lastTick:0,bootMs:Date.now(),hoverId:null,hover:null};
  const MB = 1048576;
  const numeric = (value,min=0,max=1e15) => {
    if(value===undefined||value===null)return null;
    if(typeof value!=='number'||!Number.isFinite(value)||value<min||value>max)return null;
    return value;
  };
  // inventory.c reads hostapd's channel as text. Automatic selection
  // has no observed channel until a positive channel number is available.
  function radioChannel(raw) {
    const value = typeof raw === 'string' && /^[0-9]{1,3}$/.test(raw) ? Number(raw) : raw;
    return Number.isInteger(value) ? numeric(value,1,233) : null;
  }
  const string = (value,max=160) => {
    if(value===undefined||value===null)return null;
    if(typeof value!=='string'||value.length>max)throw new Error('Invalid text telemetry field');
    return value;
  };
  const bool = value => {
    if(value===undefined||value===null)return null;
    if(typeof value!=='boolean')throw new Error('Invalid boolean telemetry field');
    return value;
  };
  const object = value => {
    if(value===undefined||value===null)return {};
    if(typeof value!=='object'||Array.isArray(value))throw new Error('Expected a telemetry object');
    return value;
  };
  const array = (value,max=64) => {
    if(value===undefined||value===null)return null;
    if(!Array.isArray(value)||value.length>max)throw new Error('Invalid telemetry array');
    return value;
  };
  const enumeration = (value,values) => {
    if(value===undefined||value===null)return null;
    if(!values.includes(value))throw new Error('Invalid telemetry state');
    return value;
  };
  const dateString = value => {
    if(value===undefined||value===null)return null;
    if(typeof value!=='string'||value.length>40||!/(Z|[+-]\d\d:\d\d)$/.test(value)||!Number.isFinite(Date.parse(value)))throw new Error('Invalid telemetry timestamp');
    return new Date(value).toISOString();
  };
  function normalize(input) {
    const x=object(input);
    if(x.schema!=='phoebus.telemetry.v1')throw new Error('Expected schema phoebus.telemetry.v1');
    const timestamp=dateString(x.timestamp);if(!timestamp)throw new Error('A measurement timestamp is required');
    const r=object(x.router),w=object(x.wan),c=object(x.cpu),m=object(x.memory),t=object(x.thermal);
    const aux=object(x.rlx5281);
    const f=object(x.forwarding),ct=object(f.conntrack),sw=object(f.software),hw=object(f.hardware),q=object(f.qos);
    const n=object(x.network),dns=object(n.dns),dhcp=object(n.dhcp),vpn=object(n.vpn),cl=object(x.clients),s=object(x.storage);
    const result={
      schema:x.schema,timestamp,
      router:{name:string(r.name),model:string(r.model),uptimeSeconds:numeric(r.uptimeSeconds)},
      wan:{state:enumeration(w.state,['up','down','connecting']),carrier:bool(w.carrier),speedMbps:numeric(w.speedMbps),duplex:enumeration(w.duplex,['full','half']),ipv4:string(w.ipv4),gateway:string(w.gateway),ipv6:string(w.ipv6),rxMbps:numeric(w.rxMbps),txMbps:numeric(w.txMbps),rxBytes:numeric(w.rxBytes),txBytes:numeric(w.txBytes),latencyMs:numeric(w.latencyMs),lossPct:numeric(w.lossPct,0,100),probeTarget:string(w.probeTarget),probeWindowSeconds:numeric(w.probeWindowSeconds)},
      cpu:{utilizationPct:numeric(c.utilizationPct,0,100),frequencyMHz:numeric(c.frequencyMHz),policy:string(c.policy),vpes:array(c.vpes,32)?.map(p=>numeric(p,0,100))??null,load:array(c.load,3)?.map(p=>numeric(p))??null,throttled:bool(c.throttled)},
      rlx5281:{enabled:bool(aux.enabled),clockMHz:numeric(aux.clockMHz,0,1625),
        utilizationPct:aux.enabled===true?numeric(aux.utilizationPct,0,100):null},
      memory:{totalBytes:numeric(m.totalBytes),availableBytes:numeric(m.availableBytes),usedBytes:numeric(m.usedBytes),cacheBytes:numeric(m.cacheBytes)},
      thermal:{socC:numeric(t.socC,-50,250),tripC:numeric(t.tripC,-50,250)},
      interfaces:array(x.interfaces,64)?.map(value=>{const p=object(value);return {id:string(p.id),label:string(p.label),role:enumeration(p.role,['wan','lan','other']),ipv4:string(p.ipv4),adminUp:bool(p.adminUp),carrier:bool(p.carrier),speedMbps:numeric(p.speedMbps),duplex:enumeration(p.duplex,['full','half']),rxMbps:numeric(p.rxMbps),txMbps:numeric(p.txMbps),rxErrors:numeric(p.rxErrors),txErrors:numeric(p.txErrors),rxDrops:numeric(p.rxDrops),txDrops:numeric(p.txDrops)};})??null,
      radios:array(x.radios,16)?.map(value=>{const p=object(value);return {id:string(p.id),band:string(p.band),enabled:bool(p.enabled),channel:radioChannel(p.channel),widthMHz:numeric(p.widthMHz,0,320),stations:numeric(p.stations,0,100000),utilizationPct:numeric(p.utilizationPct,0,100)};})??null,
      clients:{online:numeric(cl.online),wired:numeric(cl.wired),wireless:numeric(cl.wireless),blocked:numeric(cl.blocked),items:array(cl.items,256)?.map(value=>{const p=object(value);return {id:string(p.id),name:string(p.name),address:string(p.address),link:string(p.link),online:bool(p.online),downMbps:numeric(p.downMbps),upMbps:numeric(p.upMbps),rssiDbm:numeric(p.rssiDbm,-150,0)};})??null},
      forwarding:{conntrack:{count:numeric(ct.count),limit:numeric(ct.limit)},software:{enabled:bool(sw.enabled),flows:numeric(sw.flows)},hardware:{requested:bool(hw.requested),activeFlows:numeric(hw.activeFlows),health:string(hw.health)},qos:{enabled:bool(q.enabled),downMbps:numeric(q.downMbps),upMbps:numeric(q.upMbps),backlogBytes:numeric(q.backlogBytes),drops:numeric(q.drops),ecn:numeric(q.ecn)}},
      network:{lanIPv4:string(n.lanIPv4),dns:{state:enumeration(dns.state,['running','stopped','unavailable']),cacheEntries:numeric(dns.cacheEntries),hitRatePct:numeric(dns.hitRatePct,0,100),upstreams:array(dns.upstreams,8)?.map(p=>string(p))??null},dhcp:{enabled:bool(dhcp.enabled),leases:numeric(dhcp.leases),poolSize:numeric(dhcp.poolSize)},vpn:{configured:bool(vpn.configured),peers:numeric(vpn.peers),lastHandshake:dateString(vpn.lastHandshake)}},
      services:array(x.services,64)?.map(value=>{const p=object(value),metrics=object(p.metrics);return {id:string(p.id),label:string(p.label),state:enumeration(p.state,['running','stopped','package absent','unknown']),metrics:{uptimeSeconds:numeric(metrics.uptimeSeconds),restartCount:numeric(metrics.restartCount),health:string(metrics.health),healthCheckedAt:dateString(metrics.healthCheckedAt)}};})??null,
      storage:{rootMode:string(s.rootMode),dataMount:string(s.dataMount),usedBytes:numeric(s.usedBytes),totalBytes:numeric(s.totalBytes),badBlocks:numeric(s.badBlocks),eccUncorrectable:numeric(s.eccUncorrectable)},
      events:array(x.events,64)?.map(value=>{const p=object(value);return {time:dateString(p.time),label:string(p.label),text:string(p.text,500),severity:enumeration(p.severity,['info','warn','error']),source:string(p.source)};})??null
    };
    if(result.memory.availableBytes!==null&&result.memory.totalBytes!==null&&result.memory.availableBytes>result.memory.totalBytes)throw new Error('Available memory exceeds total memory');
    if(result.memory.usedBytes!==null&&result.memory.totalBytes!==null&&result.memory.usedBytes>result.memory.totalBytes)throw new Error('Used memory exceeds total memory');
    if(result.storage.usedBytes!==null&&result.storage.totalBytes!==null&&result.storage.usedBytes>result.storage.totalBytes)throw new Error('Used storage exceeds reported capacity');
    if(result.clients.wired!==null&&result.clients.wireless!==null&&result.clients.online!==null&&result.clients.wired+result.clients.wireless!==result.clients.online)throw new Error('Client counts are inconsistent');
    return result;
  }
  const fmt=(v,d=0)=>v===null||v===undefined?'—':Number(v).toLocaleString('en-GB',{minimumFractionDigits:d,maximumFractionDigits:d});
  const amount=v=>v===null||v===undefined?'—':v>=1073741824?fmt(v/1073741824,2)+' GiB':v>=MB?fmt(v/MB,1)+' MiB':fmt(v/1024,1)+' KiB';
  const duration=v=>v===null||v===undefined?'—':Math.floor(v/86400)+'d '+String(Math.floor(v%86400/3600)).padStart(2,'0')+'h '+String(Math.floor(v%3600/60)).padStart(2,'0')+'m';
  const time=v=>v?new Date(v).toLocaleTimeString('en-GB',{hour12:false}):'—';
  const onOff=v=>v===null||v===undefined?'Unreported':v?'Enabled':'Disabled';
  const valText=(id,value)=>{const el=document.getElementById(id);if(el)el.textContent=value;};
  const html=(id,value)=>{const el=document.getElementById(id);if(el&&el.innerHTML!==value)el.innerHTML=value;};
  const percent=(a,b)=>a!==null&&a!==undefined&&b>0?Math.min(100,Math.max(0,a/b*100)):null;
  const pair=(label,value)=>'<div><dt>'+e(label)+'</dt><dd>'+e(value)+'</dd></div>';
  function accept(raw,mode) {
    if(state.paused)return {accepted:false,error:'Telemetry is paused'};
    const value = normalize(raw);
    const at = raw.boottime;
    if (!Number.isFinite(at)) throw new Error('Missing monotonic timestamp');
    const previous = state.history.at(-1)?.at;
    if (state.mode !== mode || at < previous) reset(mode);
    state.sample = value;
    state.error = '';
    if (at === previous) { update(); return {accepted:false,reason:'duplicate'}; }
    state.receivedAt = Date.now();
    state.receiptClock = performance.now();
    const lan=[];
    for(const p of value.interfaces||[])if(/^lan[1-4]$/.test(p.id)){
      const k=2*(p.id[3]-1);
      lan[k]=p.carrier?p.rxMbps:null;
      lan[k+1]=p.carrier?p.txMbps:null;
    }
    state.history.push({at,rx:value.wan.rxMbps,tx:value.wan.txMbps,lan});
    if(state.history.length>MAX_HISTORY)state.history.splice(0,state.history.length-MAX_HISTORY);
    update();return {accepted:true};
  }
  function reset(mode) {
    state.generation++;state.request?.abort();state.request=null;state.mode=mode;state.sample=null;state.history=[];state.receivedAt=0;state.error='';state.hover=null;state.hoverId=null;state.lastTick=0;
  }
  function freshness() {
    if(state.paused)return {label:'PAUSED',detail:'Held at '+time(state.sample?.timestamp),stale:false};
    if(!state.sample)return {label:state.error?'DISCONNECTED':'WAITING FOR DATA',detail:state.error||'No samples received',stale:true};
    const age = performance.now() - state.receiptClock;
    if (state.error) return {label:'DISCONNECTED',detail:state.error,stale:true};
    if (age > STALE_MS) return {label:'STALE',detail:'Last sample '+Math.floor(age/1000)+'s ago',stale:true};
    return {label:state.mode==='demo'?'WAITING FOR DATA':'LIVE TELEMETRY',detail:state.mode==='demo'?'Authenticated telemetry · awaiting sample':'Read-only '+(state.mode==='http'?'router feed':'adapter feed'),stale:false};
  }
  function disconnect(){state.paused=false;reset('push');update();}
  function togglePause(){
    state.paused=!state.paused;state.hover=null;
    if(state.paused){state.generation++;state.request?.abort();state.request=null;}
    update();
  }
  function setRange(seconds){if(![60,300,900].includes(seconds))return;state.range=seconds;state.hover=null;drawTraffic();document.querySelectorAll('[data-tl-range]').forEach(b=>b.setAttribute('aria-pressed',String(Number(b.dataset.tlRange)===seconds)));}
  function sourceDrawer(){drawer('Telemetry source','Authenticated router observations','<dl class="tl-pairs">'+pair('Transport','HTTPS / server-sent events')+pair('Source','statsd / kernel counters')+pair('Status',freshness().label)+pair('Last measurement',state.sample?.timestamp||'Waiting')+'</dl><p class="mini-note">One server sampler. Missing sensors remain unreported. Telemetry collection continues across console pages.</p>');}
  function exportSnapshot(){if(!state.sample)return toast('No telemetry sample is available.');download('phoebus-telemetry-snapshot.json',JSON.stringify({source:state.mode,sourceStatus:freshness().label,receivedAt:new Date(state.receivedAt).toISOString(),sample:state.sample},null,2),'application/json');}
  const panelHead=(title,icon,page)=>'<div class="tl-panel-head"><h2 class="tl-title">'+I(icon)+e(title)+'</h2><button class="tl-link" data-signal-action="navigate(\''+page+'\')">Details</button></div>';
  const vital=(label,icon,id,unit)=>'<div class="tl-vital"><div class="tl-vital-label">'+e(label)+I(icon)+'</div><div class="tl-vital-value"><span id="tl-'+id+'">—</span><small>'+unit+'</small></div><div class="tl-vital-foot" id="tl-'+id+'-foot">Unreported</div></div>';
  const ranges=()=>'<div class="tl-ranges" role="group" aria-label="Traffic history window">'+[60,300,900].map(v=>'<button data-tl-range="'+v+'" aria-pressed="'+(state.range===v)+'" data-signal-action="Telemetry.setRange('+v+')">'+v/60+'m</button>').join('')+'</div>';
  function ports(){
    return '<div class="overview-tools"><button class="tui-btn" data-signal-page="Internet">Internet / WAN →</button>'+ranges()+'</div><div class="admin-grid">'+[1,2,3,4].map(n=>
      `<section class="tl-traffic span-6 lan"><div class="tl-traffic-head"><h2 class="tl-title">${I('port')} LAN ${n}</h2><b id="link${n}">—</b></div>
      <div id="lan${n}" class="tl-chart"></div><div class="tl-traffic-foot"><span id="map${n}"></span>
      <span class="tl-key" id="rx${n}"></span><span class="tl-key upload" id="tx${n}"></span></div></section>`).join('')+'</div>';
  }
  function view() {
    return '<div class="tl-head"><div><div class="tl-kicker">Network telemetry / Observation 01</div><h1>SIGNAL <span>FIELD.</span></h1></div><div class="tl-head-right"><div class="tl-source-label"><i class="tl-dot" id="tl-source-dot"></i><span id="tl-source-label">WAITING FOR DATA</span></div><small id="tl-source-detail">Authenticated telemetry · awaiting sample</small></div></div>'+
      '<div id="tl-board" class="tl-board"><div class="tl-bar"><div class="tl-bar-left"><span id="tl-router">ROUTER</span><span class="tl-dim tl-freshness" id="tl-freshness">Awaiting sample</span></div><div class="tl-bar-right"><button class="tl-button" data-signal-action="Telemetry.togglePause()" id="tl-pause" aria-pressed="false">Pause</button><button class="tl-button" data-signal-action="Telemetry.sourceDrawer()">'+I('activity')+' Source</button><button class="tl-button" data-signal-action="Telemetry.exportSnapshot()" aria-label="Export current telemetry snapshot">'+I('download')+' Snapshot</button></div></div>'+
      '<div class="tl-vitals">'+vital('WAN download','down','rx','Mb/s')+vital('WAN upload','updown','tx','Mb/s')+vital('Internet RTT','activity','latency','ms')+vital('CPU utilization','cpu','cpu','%')+vital('Memory used','memory','ram','MiB')+vital('SoC temperature','temp','temp','°C')+'</div>'+
      '<div class="tl-primary"><section class="tl-traffic" aria-label="WAN traffic history"><div class="tl-traffic-head"><div><h2 class="tl-title">'+I('activity')+' Throughput / WAN</h2><div class="tl-traffic-sub"><span class="tl-key">Download</span><span class="tl-key upload">Upload</span></div></div>'+ranges()+'</div>'+
      '<div id="tl-chart" class="tl-chart" data-signal-move="Telemetry.chartPointer(event)" data-signal-leave="Telemetry.clearPointer()"></div><div class="tl-traffic-foot"><span id="tl-link-summary">WAN link unreported</span><span id="tl-chart-summary">No samples</span></div></section>'+
      '<section class="tl-compute" aria-label="Compute telemetry">'+panelHead('Compute / memory','cpu','System')+'<div class="tl-cpu-caption"><b id="tl-frequency">— MHz</b><small id="tl-policy">Policy unreported</small></div><div id="tl-vpes" class="tl-vpes"></div><div class="tl-inline-stats"><span>LOAD / 1 · 5 · 15m</span><span id="tl-load">— / — / —</span></div>'+
      '<div class="tl-aux"><strong>RLX5281</strong><span id="tl-aux-clock">—</span><div class="tl-track"><i id="tl-aux-fill"></i></div><b id="tl-aux-load">—</b></div>'+
      '<div class="tl-memory"><div class="tl-memory-line"><span>MEMORY</span><strong id="tl-memory-summary">— / — MiB</strong></div><div class="tl-track" role="meter" aria-label="Memory used" aria-valuemin="0" aria-valuemax="100" id="tl-memory-meter"><i id="tl-memory-fill"></i></div><div class="tl-memory-foot"><span id="tl-memory-available">Available —</span><span id="tl-memory-cache">Cache —</span></div></div>'+
      '<div class="tl-compute-end"><span>UPTIME <b id="tl-uptime">—</b></span><span id="tl-throttle">Throttling —</span></div></section></div>'+
      '<div class="tl-bottom"><section class="tl-region" aria-label="Physical port telemetry">'+panelHead('Physical links','port','Ethernet ports')+'<div class="tl-ports" id="tl-ports"></div><div class="tl-ports-caption"><span id="tl-port-errors">Errors / drops unreported</span></div></section>'+
      '<section class="tl-region" aria-label="Radio telemetry">'+panelHead('Radios','wifi','Wireless')+'<div id="tl-radios"></div></section>'+
      '<section class="tl-region" aria-label="Forwarding telemetry">'+panelHead('Forwarding','shield','Acceleration')+'<dl class="tl-pairs" id="tl-forwarding"></dl></section></div></div>'+
      '<div class="tl-support"><section class="tl-region" aria-label="Connected clients">'+panelHead('Clients / top activity','monitor','Clients')+'<div class="tl-clients-summary"><strong id="tl-client-count">—</strong><span id="tl-client-summary">Online clients unreported</span></div><div class="tl-client-list" id="tl-client-list"></div></section>'+
      '<section class="tl-region" aria-label="Network services">'+panelHead('Network services','network','Services')+'<dl class="tl-pairs" id="tl-services"></dl><div class="tl-smallnote" id="tl-network-addresses"></div></section>'+
      '<section class="tl-region" aria-label="Storage and health">'+panelHead('Storage / health','storage','Storage')+'<dl class="tl-pairs" id="tl-storage"></dl><div class="tl-smallnote" id="tl-storage-note">Missing health counters are unreported.</div></section></div>'+
      '<section class="tl-events" aria-label="Recent observations"><div class="tl-panel-head"><h2 class="tl-title">'+I('clock')+' Recent observations</h2><button class="tl-link" data-signal-action="navigate(\'Events\')">Session activity</button></div><div class="tl-event-list" id="tl-event-list"></div></section>';
  }
  function update() {
    if(document.hidden)return;
    if(current==='Ethernet ports')return drawTraffic();
    if(current!=='Traffic'||!document.getElementById('tl-board'))return;
    const s=state.sample||normalize({schema:'phoebus.telemetry.v1',timestamp:new Date().toISOString()}),status=freshness(),demo=state.mode==='demo';
    const board=document.getElementById('tl-board');board.classList.toggle('tl-frozen',state.paused);board.classList.toggle('tl-stale',status.stale);
    valText('tl-source-label',status.label);valText('tl-source-detail',status.detail);
    document.getElementById('tl-source-dot').classList.toggle('hollow',status.stale||state.paused);
    valText('tl-router','R-01 / '+(s.router.name||'ROUTER').toUpperCase());
    valText('tl-freshness',state.sample?(state.paused?'HELD ':'UPDATED ')+time(s.timestamp)+(demo?' · SAMPLE':''):'NO MEASUREMENT');
    document.getElementById('tl-freshness').classList.toggle('warn',status.stale);
    document.getElementById('tl-freshness').title=state.sample?'Source timestamp: '+s.timestamp:'No telemetry received';
    valText('tl-pause',state.paused?'Resume':'Pause');document.getElementById('tl-pause').setAttribute('aria-pressed',String(state.paused));
    valText('tl-rx',fmt(s.wan.rxMbps,1));valText('tl-tx',fmt(s.wan.txMbps,1));
    valText('tl-rx-foot','RX total '+amount(s.wan.rxBytes));valText('tl-tx-foot','TX total '+amount(s.wan.txBytes));
    valText('tl-latency',fmt(s.wan.latencyMs,1));valText('tl-latency-foot',fmt(s.wan.lossPct,1)+'% loss · '+(s.wan.probeWindowSeconds===null?'—':fmt(s.wan.probeWindowSeconds)+'s'));
    document.getElementById('tl-latency-foot').title='Probe target: '+(s.wan.probeTarget||'Unreported');
    valText('tl-cpu',fmt(s.cpu.utilizationPct,1));valText('tl-cpu-foot',s.cpu.vpes?s.cpu.vpes.length+' VPE · '+fmt(s.cpu.frequencyMHz)+' MHz':'VPEs / frequency unreported');
    valText('tl-ram',s.memory.usedBytes===null?'—':fmt(s.memory.usedBytes/MB,0));valText('tl-ram-foot',s.memory.totalBytes===null?'Capacity unreported':'of '+fmt(s.memory.totalBytes/MB)+' MiB · '+fmt(percent(s.memory.usedBytes,s.memory.totalBytes))+'%');
    valText('tl-temp',fmt(s.thermal.socC,1));valText('tl-temp-foot',s.thermal.tripC===null?'Thermal trip unreported':'Trip '+fmt(s.thermal.tripC,1)+' °C');
    valText('tl-frequency',fmt(s.cpu.frequencyMHz)+' MHz');
    const aux=s.rlx5281, busy=status.stale?null:aux.utilizationPct;
    const off=!status.stale&&aux.enabled===false;
    const units=s.cpu.vpes?.length;
    const online=status.stale||units==null?'':off?units+' / 5 online':
      busy!==null?(units+1)+' / 5 online':units+' online · RLX unknown';
    valText('tl-policy',[s.cpu.policy,online].filter(Boolean).join(' · ')||'—');
    valText('tl-aux-clock',status.stale?'Stale':off?'Offline':aux.enabled!==true?'Unknown':
      aux.clockMHz?fmt(aux.clockMHz)+' MHz':'Enabled');
    valText('tl-aux-load',busy===null?'—':fmt(busy,1)+'%');
    const auxFill=document.getElementById('tl-aux-fill');
    auxFill.parentElement.hidden=busy===null;
    auxFill.style.width=(busy??0)+'%';
    html('tl-vpes',s.cpu.vpes?.length?s.cpu.vpes.map((v,i)=>'<div class="tl-vpe"><span>VPE '+i+'</span><div class="tl-track"><i style="width:'+(v??0)+'%"></i></div><b>'+fmt(v)+'%</b></div>').join(''):'<div class="tl-empty">VPE load unreported</div>');
    valText('tl-load',s.cpu.load?.length?s.cpu.load.map(v=>fmt(v,2)).join(' / '):'— / — / —');
    valText('tl-memory-summary',(s.memory.usedBytes===null?'—':fmt(s.memory.usedBytes/MB))+' / '+(s.memory.totalBytes===null?'—':fmt(s.memory.totalBytes/MB))+' MiB');
    const memoryPct=percent(s.memory.usedBytes,s.memory.totalBytes);
    document.getElementById('tl-memory-fill').style.width=(memoryPct??0)+'%';
    const meter=document.getElementById('tl-memory-meter');if(memoryPct===null){meter.removeAttribute('aria-valuenow');meter.setAttribute('aria-valuetext','Memory usage unreported');}else{meter.setAttribute('aria-valuenow',memoryPct.toFixed(1));meter.setAttribute('aria-valuetext',memoryPct.toFixed(1)+' percent used');}
    valText('tl-memory-available','Available '+amount(s.memory.availableBytes));valText('tl-memory-cache','Cache '+amount(s.memory.cacheBytes));
    valText('tl-uptime',duration(s.router.uptimeSeconds));valText('tl-throttle','Throttling '+(s.cpu.throttled===null?'—':s.cpu.throttled?'active':'inactive'));
    const link=s.wan.carrier===null?'Carrier —':s.wan.carrier?'Link up':'Link down';
    valText('tl-link-summary','WAN '+(s.wan.state||'—')+' · '+link+' · '+fmt(s.wan.speedMbps)+' Mb/s · '+(s.wan.duplex||'—'));
    updatePorts(s);updateRadios(s);updateForwarding(s);updateClients(s);updateServices(s);updateStorage(s);
    html('tl-event-list',s.events?.length?s.events.slice(0,3).map(x=>'<article class="tl-event"><div class="tl-event-head"><span>'+e(x.label||'Event')+' / '+e(x.source||'Feed')+'</span><time>'+e(time(x.time))+'</time></div><p>'+(x.severity==='warn'?'△ ':x.severity==='error'?'! ':'')+e(x.text||'Unreported')+'</p></article>').join(''):'<div class="tl-empty">No events reported by this source.</div>');
    const footer=document.querySelector('#content>.footer');if(footer){const spans=footer.querySelectorAll(':scope>span');if(spans[0])spans[0].textContent='PHOEBUS / '+(s.router.model||'ROUTER');if(spans[1])spans[1].textContent='LOCAL CONFIG MODEL · '+status.label;}
    drawTraffic();
  }
  const portMarkup=new WeakMap();
  function updatePorts(s) {
    const ports=s.interfaces?.filter(p=>p.role==='wan'||p.role==='lan')||[];
    const container=document.getElementById('tl-ports'),active=document.activeElement;
    const focusedKey=container?.contains(active)?active.getAttribute('data-tl-port-key'):null;
    const head='<div class="link-row link-head"><span>Port</span><span>Link</span><span>IPv4</span><span>RX Mb/s</span><span>TX Mb/s</span></div>';
    const markup=ports.length?head+ports.slice(0,5).map((p,index)=>{
      const key=p.role+'|'+(p.id||p.label||String(index));
      const up=p.carrier===true&&p.adminUp!==false;
      const speed=!up?(p.adminUp===false?'Off':p.carrier===false?'Down':'—'):
        !p.speedMbps?'Up':p.speedMbps>=1000?p.speedMbps/1000+' GbE':p.speedMbps+' Mb/s';
      const rate=v=>!up||v==null?'—':v>0&&v<0.1?'&lt;0.1':fmt(v,v>=100?0:1);
      const label=p.label||p.id||'Port';
      const title=label+' · RX / TX errors '+fmt(p.rxErrors)+' / '+fmt(p.txErrors)+' · drops '+fmt(p.rxDrops)+' / '+fmt(p.txDrops);
      return '<button class="link-row'+(up?' online':'')+'" data-tl-port-key="'+e(key)+'" title="'+e(title)+'" data-signal-action="navigate(\''+(p.role==='wan'?'Internet':'Ethernet ports')+'\')"><strong>'+I('port')+e(label)+'</strong><span>'+speed+'</span><span>'+e(up&&p.ipv4?p.ipv4:'—')+'</span><span>'+rate(p.rxMbps)+'</span><span>'+rate(p.txMbps)+'</span></button>';
    }).join(''):'<div class="tl-empty">No physical interfaces reported</div>';
    if(container&&(portMarkup.get(container)!==markup)){
      container.innerHTML=markup;
      portMarkup.set(container,markup);
    }
    if(focusedKey!==null){const replacement=[...container.querySelectorAll('[data-tl-port-key]')].find(p=>p.getAttribute('data-tl-port-key')===focusedKey);if(replacement&&replacement!==document.activeElement)replacement.focus({preventScroll:true});}
    const errors=ports.length&&ports.every(p=>p.rxErrors!==null&&p.txErrors!==null)?ports.reduce((n,p)=>n+p.rxErrors+p.txErrors,0):null;
    const drops=ports.length&&ports.every(p=>p.rxDrops!==null&&p.txDrops!==null)?ports.reduce((n,p)=>n+p.rxDrops+p.txDrops,0):null;
    valText('tl-port-errors',errors===null&&drops===null?'':'Errors '+fmt(errors)+' · drops '+fmt(drops)+' · cumulative');
  }
  function updateRadios(s) {
    html('tl-radios',s.radios?.length?s.radios.map(r=>'<div class="tl-radio"><div class="tl-radio-band">'+e(r.band||r.id||'Radio')+'<small>'+e(r.enabled===null?'UNKNOWN':r.enabled?'ON':'OFF')+'</small></div><div class="tl-radio-info">CH '+fmt(r.channel)+' / '+fmt(r.widthMHz)+' MHz<br>Airtime '+(r.utilizationPct===null?'unreported':fmt(r.utilizationPct)+'%')+'</div><div class="tl-radio-count">'+fmt(r.stations)+'<small>clients</small></div></div>').join(''):'<div class="tl-empty">Radio state unreported</div>');
  }
  function updateForwarding(s) {
    const f=s.forwarding,ct=f.conntrack,pct=percent(ct.count,ct.limit);
    html('tl-forwarding',pair('Conntrack',fmt(ct.count)+' / '+fmt(ct.limit))+'<div class="tl-track" aria-hidden="true"><i style="width:'+(pct??0)+'%"></i></div>'+
      pair('Software flowtable',onOff(f.software.enabled))+pair('HW acceleration',f.hardware.requested===null?'Unreported':f.hardware.requested?'Requested':'Disabled')+
      pair('Hardware flows',fmt(f.hardware.activeFlows))+pair('Engine health',f.hardware.health||'Unreported')+pair('CAKE',onOff(f.qos.enabled)));
  }
  function updateClients(s) {
    valText('tl-client-count',fmt(s.clients.online));
    valText('tl-client-summary','online · '+fmt(s.clients.wired)+' wired / '+fmt(s.clients.wireless)+' wireless · '+fmt(s.clients.blocked)+' blocked');
    const items=s.clients.items?.filter(c=>c.online!==false).sort((a,b)=>(b.downMbps??-1)-(a.downMbps??-1)).slice(0,6);
    html('tl-client-list',items?.length?'<div class="tl-client-row tl-client-head"><span class="tl-client-name">CLIENT</span><span>LINK</span><span class="tl-client-rate">↓ Mb/s</span></div>'+items.map(c=>'<div class="tl-client-row" title="'+e((c.address||'Address unreported')+' · upload '+fmt(c.upMbps,1)+' Mb/s'+(c.rssiDbm===null?'':' · '+fmt(c.rssiDbm)+' dBm'))+'"><div class="tl-client-name"><i class="tl-dot '+(c.online===true?'':'hollow')+'"></i><span>'+e(c.name||c.id||'Unknown client')+'</span></div><span class="tl-client-link">'+e(c.link||'—')+'</span><span class="tl-client-rate">'+fmt(c.downMbps,1)+'</span></div>').join(''):'<div class="tl-empty">'+(s.clients.items===null?'Client inventory unreported.':'No active clients in this sample.')+'</div>');
  }
  function updateServices(s) {
    const n=s.network,svc=s.services,running=svc?.filter(p=>p.state==='running').length,stopped=svc?.filter(p=>p.state==='stopped').length;
    const serviceText=svc?running+' / '+svc.length+' running':'Unreported';
    html('tl-services',pair('Services',serviceText)+pair('DNS resolver',n.dns.state===null?'Unreported':n.dns.state[0].toUpperCase()+n.dns.state.slice(1))+
      pair('DNS cache',fmt(n.dns.cacheEntries)+' entries')+pair('DHCP leases',n.dhcp.enabled===false?'Disabled':fmt(n.dhcp.leases)+' / '+fmt(n.dhcp.poolSize)+' pool')+
      pair('VPN peers',fmt(n.vpn.peers))+pair('WAN IPv4',s.wan.ipv4||'Unreported'));
    html('tl-network-addresses','LAN '+e(n.lanIPv4||'unreported')+'<br>IPv6 '+e(s.wan.ipv6||'unreported')+
      (stopped?'<br><b>'+stopped+' service'+(stopped===1?'':'s')+' stopped</b>':''));
  }
  function updateStorage(s) {
    const st=s.storage,space=st.usedBytes===null||st.totalBytes===null?'Unreported':amount(st.usedBytes)+' / '+amount(st.totalBytes);
    html('tl-storage',pair('Root filesystem',st.rootMode||'Unreported')+pair('Persistent data',st.dataMount||'Unreported')+pair('Used / capacity',space)+pair('Bad blocks',fmt(st.badBlocks))+pair('Uncorrectable ECC',fmt(st.eccUncorrectable)));
    valText('tl-storage-note',state.mode==='demo'?'Reference layout: 126 MiB system UBI. Usable space and NAND health require device measurements.':'— means this source did not report the measurement.');
  }
  function drawTraffic() {
    if(current!=='Ethernet ports')return plotTraffic('tl-chart',0);
    for(let n=1;n<=4;n++){
      const id='lan'+n,p=state.sample?.interfaces?.find(x=>x.id===id);
      const dev=signalSnapshot?.interfaces?.find(x=>x.id===id)?.name;
      const port=signalState?.system?.ports?.find(x=>x.interface===dev)?.switch_port;
      valText('map'+n,'Switch port '+(port??'—')+' → '+(dev||'—')+' → LAN '+n);
      valText('link'+n,freshness().stale?'Stale sample':p?.carrier===false?'No carrier':!p?.carrier?'Unknown':'Carrier · '+(p.speedMbps?p.speedMbps+' Mb/s':'—')+' · '+(p.duplex?p.duplex+' duplex':'—'));
      for(const k of ['rx','tx'])valText(k+n,k.toUpperCase()+' '+(p?.carrier&&p[k+'Mbps']!=null?fmt(p[k+'Mbps'],2)+' Mb/s':'—'));
      plotTraffic(id,n);
    }
  }
  function plotTraffic(id,n){
    const el=document.getElementById(id);if(!el)return;
    const end=state.history.at(-1)?.at ?? 0,start=end-state.range*1000;
    const held=!!state.sample&&(state.paused||freshness().stale),endpoint=held?time(state.sample.timestamp):state.sample?'Now':'—';
    const endpointNote=held?'Ends at '+(state.paused?'held':'last')+' sample '+time(state.sample.timestamp):'';
    let points=state.history.filter(p=>p.at>=start&&p.at<=end);
    if(n)points=points.map(p=>({at:p.at,rx:p.lan[n*2-2]??null,tx:p.lan[n*2-1]??null}));
    const values=points.flatMap(p=>[p.rx,p.tx]).filter(v=>typeof v==='number');
    const maximum=values.length?Math.max(...values,10):100,step=maximum>400?100:maximum>160?50:maximum>60?20:10,ceiling=Math.ceil(maximum*1.12/step)*step;
    const style=getComputedStyle(el),width=Math.max(280,el.clientWidth-parseFloat(style.paddingLeft)-parseFloat(style.paddingRight)),height=el.clientHeight||221,left=width<480?36:47,right=width-15,top=25,bottom=height-38;
    const x=t=>left+(t-start)/(end-start)*(right-left),y=v=>bottom-v/ceiling*(bottom-top);
    function paths(key,area){
      const segments=[];let seg=[],last=null;
      for(const p of points){if(p[key]===null||p[key]===undefined||(last!==null&&p.at-last>PERIOD*3)){if(seg.length)segments.push(seg);seg=[];}if(typeof p[key]==='number')seg.push(p);last=p.at;}
      if(seg.length)segments.push(seg);
      return segments.map(segment=>{
        const path=segment.map((p,i)=>(i?'L':'M')+x(p.at).toFixed(1)+','+y(p[key]).toFixed(1)).join(' ');
        return '<path '+(area?'fill="url(#fill-'+id+')" ':'')+'class="'+(area?'tl-area':key==='rx'?'tl-rx':'tl-tx')+'" d="'+path+(area?' L'+x(segment[segment.length-1].at).toFixed(1)+','+bottom+' L'+x(segment[0].at).toFixed(1)+','+bottom+' Z':'')+'"/>';
      }).join('');
    }
    let grid='';
    [0,.25,.5,.75,1].forEach(v=>{const level=ceiling*v,yp=y(level);grid+='<line class="'+(v===0?'tl-axis':'tl-gridline')+'" x1="'+left+'" y1="'+yp+'" x2="'+right+'" y2="'+yp+'"/><text text-anchor="end" x="'+(left-9)+'" y="'+(yp+3)+'">'+fmt(level)+'</text>';});
    (width<480?[0,.5,1]:[0,.25,.5,.75,1]).forEach(v=>{const xp=left+(right-left)*v;grid+='<text text-anchor="'+(v===0?'start':v===1?'end':'middle')+'" x="'+xp+'" y="'+(height-14)+'">'+(v===1?e(endpoint):fmt(state.range*(1-v)/60,Number.isInteger(state.range*(1-v)/60)?0:1)+(held?'m before':'m ago'))+'</text>';});
    const last=points[points.length-1];
    const dots=last?['rx','tx'].filter(k=>last[k]!==null).map(k=>'<circle cx="'+x(last.at)+'" cy="'+y(last[k])+'" r="'+(k==='rx'?3:2.5)+'" fill="'+(k==='rx'?'var(--accent)':'var(--blue)')+'"/>').join(''):'';
    el.innerHTML='<svg viewBox="0 0 '+width+' '+height+'" role="img" aria-label="'+(n?'LAN '+n+' RX and TX':'WAN download and upload')+' over a '+state.range/60+' minute window. '+(endpointNote?e(endpointNote)+'. ':'')+(last?'Latest RX '+fmt(last.rx,1)+' and TX '+fmt(last.tx,1)+' megabits per second.':'No measurements available.')+'"><defs><linearGradient id="fill-'+id+'" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#e4e5de" stop-opacity=".14"/><stop offset="100%" stop-color="#e4e5de" stop-opacity=".015"/></linearGradient></defs><text x="'+left+'" y="13">Mb/s</text>'+grid+paths('rx',true)+paths('rx',false)+paths('tx',false)+dots+(!values.length?'<text x="'+((left+right)/2)+'" y="'+(height/2)+'" text-anchor="middle">Awaiting traffic measurements</text>':'')+'<g id="'+id+'-hover"></g></svg>';
    el.plot={points,start,end,x,y,left,right,width,height,bottom};
    if(state.hover!==null&&state.hoverId===id)drawHover(state.hover);
    if(n)return;
    const sampled=points.length>1?Math.max(0,(points[points.length-1].at-points[0].at)/1000):0;
    valText('tl-chart-summary',(state.paused?'HELD · ':state.mode==='demo'?'DEMO · ':'')+(sampled>=60?fmt(sampled/60,1)+'m':fmt(sampled)+'s')+' sampled / '+state.range/60+'m window'+(endpointNote?' · '+endpointNote:''));

  }
  function drawHover(at) {
    const plot=document.getElementById(state.hoverId)?.plot;if(!plot||!plot.points.length)return;
    const p=plot.points.reduce((a,b)=>Math.abs(a.at-at)<Math.abs(b.at-at)?a:b),xp=plot.x(p.at),boxX=Math.min(plot.right-168,Math.max(plot.left,xp-84));
    html(state.hoverId+'-hover','<line class="tl-cross" x1="'+xp+'" y1="22" x2="'+xp+'" y2="'+plot.bottom+'"/><rect class="tl-hover-bg" x="'+boxX+'" y="29" width="168" height="46"/><text class="tl-hover-text" x="'+(boxX+9)+'" y="46">'+e(time(Date.parse(state.sample.timestamp) + p.at - state.history.at(-1).at))+'</text><text class="tl-hover-text" x="'+(boxX+9)+'" y="64">↓ '+fmt(p.rx,1)+'  ↑ '+fmt(p.tx,1)+' Mb/s</text>');
  }
  function chartPointer(event) {
    const el=event.target.closest('.tl-chart'),svg=el?.querySelector('svg'),plot=el?.plot;if(!svg||!plot)return;
    const box=svg.getBoundingClientRect(),scale=Math.min(box.width/plot.width,box.height/plot.height),offset=(box.width-plot.width*scale)/2,xp=(event.clientX-box.left-offset)/scale;
    if(xp<plot.left||xp>plot.right)return clearPointer();
    state.hoverId=el.id;state.hover=plot.start+(xp-plot.left)/(plot.right-plot.left)*(plot.end-plot.start);drawHover(state.hover);
  }
  function clearPointer(){state.hover=null;if(state.hoverId)html(state.hoverId+'-hover','');}
  setInterval(update,1000);
  return {view,push:raw=>accept(raw,'push'),ports,reset:disconnect,togglePause,setRange,sourceDrawer,exportSnapshot,chartPointer,clearPointer};
})();

/* Shell navigation shares the existing validated configuration adapters. */
const SignalPages=[
 ['Observe',[['Overview','dashboard'],['Topology','topology'],['Clients','devices'],['Traffic','dashboard'],['Ethernet ports','dashboard'],['Acceleration','network','hardware'],['Events','events'],['Logs','diagnostics','logs']]],
 ['Configure',[['Internet','network','wan'],['Wireless','network','wireless'],['SSIDs','wifi'],['Networks','network','zones'],['Firewall','network','firewall'],['Device rules','network','policies'],['QoS','network','sqm'],['Performance','network','performance'],['DNS & DHCP','network','dns'],['AdGuard Home','network','adguard'],['VPN','network','wireguard'],['IPsec','network','ipsec'],['Tailscale','network','tailscale'],['Routes','network','routing']]],
 ['Maintain',[['System','administration','system'],['Storage','storage'],['Packages','packages'],['Services','administration','services'],['Diagnostics','diagnostics','tools'],['Terminal','administration','shell'],['Settings','administration','access'],['GPIO / LEDs','administration','leds']]]
];
const pageLabels = {
  Packages:'Packages & updates', Overview:'Resource monitor', SSIDs:'Wi-Fi networks', Networks:'LAN & VLANs',
  Wireless:'Radio settings', VPN:'WireGuard', Settings:'Access & SSH',
  Internet:'Internet / WAN', Routes:'Routes & IPv6', QoS:'Traffic shaping'
};
const pageLabel = name => pageLabels[name] || name;
const resourceSamples = [];
function auxLoad(s) {
  const r=s.rlx5281, v=r?.usage_percent;
  return r?.enabled===true && Number.isFinite(v) && v>=0 && v<=100 ? v : null;
}
let windowSeconds = 120;
const resourcePlots = [
  {title:'CPU utilization',icon:'cpu',labels:['Core 0','Core 1','Core 2','Core 3','RLX5281'],
   unit:'%', values:s=>{
     const values=[null,null,null,null];
     (s.cpus||[]).forEach((c,i)=>{
       const id=c.id??i;
       if(Number.isInteger(id)&&id>=0&&id<4)values[id]=c.usage_percent;
     });
     return [...values,auxLoad(s)];
   }},
  {title:'Memory',icon:'memory',labels:['Used','Available'],unit:' MiB',
   values:s=>[s.memory_available_bytes == null || s.memory_total_bytes == null ? null :
     (s.memory_total_bytes - s.memory_available_bytes)/1048576,
     s.memory_available_bytes == null ? null : s.memory_available_bytes/1048576]},
  {title:'SoC temperature',icon:'temp',labels:['Temperature'],unit:' °C',
   values:s=>[s.soc_temperature_millicelsius == null ? null : s.soc_temperature_millicelsius/1000]},
  {title:'System load',icon:'activity',labels:['1 min','5 min','15 min'],unit:'',
   values:s=>s.load_averages||[]}
];
function cpuDial() {
  // Project tilted rings once. Only the four utilization arcs change per sample.
  const rings = [];
  for (let layer=0; layer<36; layer++) {
    const theta=layer*Math.PI/36;
    const radius=102+14*Math.cos(theta*6);
    const aspect=.58+.16*Math.sin(theta*4);
    rings.push(`<ellipse rx="${radius.toFixed(1)}" ry="${(radius*aspect).toFixed(1)}" transform="rotate(${layer*5})"/>`);
  }
  const ticks=[];
  for(let i=0;i<120;i++){
    ticks.push(`<path transform="rotate(${i*3})" d="M0 -127v${i%10===0?10:i%5===0?6:3}"/>`);
  }
  const tracks = [0,1,2,3].map(i=>
    `<g transform="rotate(${i*90-88})">
      <circle class="track" r="111" pathLength="400" stroke-dasharray="95 305"/>
      <circle id="arc-${i}" class="trace-${i}" r="111" pathLength="400" stroke-dasharray="0 400"/>
    </g>`).join('');
  return `<div class="dial" aria-hidden="true">
    <svg viewBox="-155 -140 310 280" fill="none" stroke="currentColor">
      <g opacity=".42" stroke-width=".55">${rings.join('')}</g>
      <g opacity=".8" stroke-width=".85">${ticks.join('')}</g>
      <g stroke-width="3">${tracks}</g>
      <path stroke-width=".7" opacity=".65" d="M-148 0H148 M0 -136V136"/>
      <circle r="49" fill="#101111" stroke="#646662"/>
      <g stroke="none" fill="currentColor" text-anchor="middle">
        <text id="dial-value" y="5">—</text>
        <text y="22">CPU</text>
        <text x="116" y="-94">C0</text><text x="116" y="98">C1</text>
        <text x="-116" y="98">C2</text><text x="-116" y="-94">C3</text>
      </g>
    </svg>
  </div>`;
}
function resourceView() {
  const plot = (p,i) => `<section class="instrument plot-${i}">
    <header><h2>${p.title}</h2><small id="detail-${i}"></small></header>
    <div class="plot-body">
      <div id="reading-${i}" class="reading">—</div>
      <div class="plot">
        <div class="scale" id="scale-${i}"></div>
        <svg viewBox="0 0 400 100" preserveAspectRatio="none" role="img" aria-label="${p.title} history">
          ${p.labels.map((_,k)=>`<g class="trace-${k}"><path id="line-${i}-${k}"/><circle id="point-${i}-${k}" r="0"/></g>`).join('')}
        </svg>
      </div>
      <div class="time-axis" id="axis-${i}"></div>
      <div class="resource-values">${p.labels.map((label,k)=>
        `<span class="trace-${k}"><i class="trace-${k}"></i>${label} <b id="legend-${i}-${k}">—</b></span>`).join('')}</div>
    </div>
  </section>`;
  return `<div class="overview-tools">
    <div class="uptime">Uptime <strong id="uptimeValue">—</strong></div>
    <div class="ranges" aria-label="Graph history">${[30,60,120].map(s=>
      `<button data-period="${s}" aria-pressed="${s===windowSeconds}">${s===30?'30 s':s/60+' min'}</button>`).join('')}</div>
    </div>
    <div class="resource-grid">
      <div class="processor">${cpuDial()}${plot(resourcePlots[0],0)}</div>
      ${resourcePlots.slice(1).map((p,i)=>plot(p,i+1)).join('')}
    </div>
    <div class="quick-links">${[['Clients','Connected clients'],['Traffic','WAN download'],['Acceleration','Flow acceleration']].map(([page,title],i)=>
      `<button data-signal-page="${page}"><span>${title}<strong id="quick-${i}">—</strong></span>${I('external')}</button>`).join('')}</div>`;
}
function drawResources() {
  if (current !== 'Overview' || document.hidden || !resourceSamples.length) return;
  const latest=resourceSamples.at(-1), end=latest.sample_boottime_ms;
  const samples=resourceSamples.filter(row=>row.sample_boottime_ms>=end-windowSeconds*1000);
  const s=signalSnapshot;
  const number=(v,digits=1)=>Number.isFinite(v)?v.toFixed(digits):'—';
  const byId=id=>document.getElementById(id);
  if(!byId('dial-value'))return;
  function setText(id,text) {
    const el=byId(id);
    if(el && el.textContent!==text)el.textContent=text;
  }
  const up=s.uptime_seconds;
  setText('uptimeValue',Number.isFinite(up)?Math.floor(up/86400)+'d '+Math.floor(up%86400/3600)+'h '+Math.floor(up%3600/60)+'m':'—');
  const clients=signalState?.devices?.items;
  const wan=s.interfaces?.find(item=>item.id==='wan');
  const mode=signalState?.offload?.mode;
  setText('quick-0',clients?clients.filter(c=>c.current===true).length+' online':'—');
  setText('quick-1',wan?.rx_bytes_per_second==null?'—':number(wan.rx_bytes_per_second*8/1e6)+' Mb/s');
  setText('quick-2',['Disabled','Hardware + software','Software only','Hardware only','CPU only','Downstream only'][mode]||'—');
  const capacity=s.memory_total_bytes/1048576;
  const highlights=[s.cpu_usage_percent,latest.plots[1][0],latest.plots[2][0],latest.plots[3][0]];
  const detail=[s.cpu_frequency_khz?number(s.cpu_frequency_khz/1000,0)+' MHz':'',
    capacity?number(capacity,0)+' MiB total':'','0–100 °C','1 min average'];
  setText('dial-value',number(s.cpu_usage_percent)+'%');
  resourcePlots.forEach(({labels,unit},i)=>{
    setText('detail-'+i,detail[i]);
    const top=i===3?Math.max(1,Math.ceil(Math.max(...samples.flatMap(row=>row.plots[i]).filter(Number.isFinite)))):i===1?capacity||1:100;
    setText('reading-'+i,number(highlights[i],i===3?2:1)+unit);
    const scale=byId('scale-'+i);
    if(scale.dataset.limit!==String(top)){
      scale.dataset.limit=String(top);
      scale.innerHTML=[number(top,0),number(top/2,top%2?1:0),0].map(v=>`<span>${v}</span>`).join('');
    }
    const axis=byId('axis-'+i);
    if(axis.dataset.seconds!==String(windowSeconds)){
      axis.innerHTML=`<span>−${windowSeconds}s</span><span>−${windowSeconds/2}s</span><span>Now</span>`;
      axis.dataset.seconds=windowSeconds;
    }
    labels.forEach((label,k)=>{
      const value=latest.plots[i][k];
      const aux=i===0&&k===4;
      setText(`legend-${i}-${k}`,aux && value==null
        ? (s.rlx5281?.enabled===false?'Offline':'—') : number(value,i===3?2:1)+unit);
      if(i===0&&k<4)byId('arc-'+k).setAttribute('stroke-dasharray',((value||0)*.95).toFixed(1)+' 400');
      let path='',last=-Infinity,x,y;
      for(const row of samples){
        const v=row.plots[i][k],t=row.sample_boottime_ms;
        if(!Number.isFinite(v)){last=-Infinity;continue;}
        x=(400*(1+(t-end)/(windowSeconds*1000))).toFixed(2);
        y=(100-100*Math.min(1,Math.max(0,v/top))).toFixed(2);
        path+=(t-last>3500?'M':'L')+x+' '+y+' ';
        last=t;
      }
      byId(`line-${i}-${k}`).setAttribute('d',path);
      const point=byId(`point-${i}-${k}`);
      point.setAttribute('r',path&&(!aux||value!=null)?'1.8':'0');
      if(path){point.setAttribute('cx',x);point.setAttribute('cy',y);}
    });
  });
}
function dashboardMarkup(){return current==='Overview'?resourceView():current==='Ethernet ports'?Telemetry.ports():Telemetry.view();}
let signalNavigating=false,signalState=null,signalSnapshot=null;
function signalNav() {
  const nav=document.getElementById('nav');
  const group=SignalPages.find(g=>g[1].some(([page])=>page===current));
  document.getElementById('sectionName').textContent=group?.[0]||'Observe';
  document.getElementById('pageTitle').textContent=pageLabel(current);
  const domains=document.getElementById('domains');
  domains.innerHTML=SignalPages.map(([label,pages])=>
    `<button data-signal-page="${pages[0][0]}" ${group?.[0]===label?'aria-current="true"':''}>${label}</button>`).join('');
  nav.innerHTML=group[1].map(([page])=>
    `<button data-signal-page="${page}" ${page===current?'aria-current="page"':''}>${pageLabel(page)}</button>`).join('');
  document.querySelector('#nav [aria-current]')?.scrollIntoView({block:'nearest',inline:'nearest'});
  setNavigation(false);
}
function setNavigation(open) {
  document.getElementById('app').classList.toggle('menu-open',open);
  document.getElementById('showNav').setAttribute('aria-expanded',String(open));
}
document.addEventListener('click',event=>{
  const button=event.target.closest('button');
  if(!button)return;
  if(button.id==='showNav')setNavigation(!document.getElementById('app').classList.contains('menu-open'));
  if(button.id==='hideNav'||button.id==='navShade')setNavigation(false);
  if(button.id==='signOut')window.management.logout();
  if(button.dataset.period){
    windowSeconds=Number(button.dataset.period);
    document.querySelectorAll('[data-period]').forEach(b=>b.setAttribute('aria-pressed',String(Number(b.dataset.period)===windowSeconds)));
    drawResources();
  }
});
document.addEventListener('keydown',event=>{if(event.key==='Escape')setNavigation(false);});
const observations=[];
function recordObservation(label,text) {
  if (!window.management.remaining()) return;
  observations.unshift({time:new Date().toISOString(),label,text,source:'Console',severity:'info'});
  if (observations.length > 48) observations.pop();
  if(current==='Events')window.routerAdmin?.renderEvents();
}
window.addEventListener('router:session',()=>recordObservation('Session','Signed in'));
window.addEventListener('router:error',event=>recordObservation('Request failed',event.detail.code));
let maintainGeneration=0, catalog=[],disk=null;
const maintenanceRead=(tool,target='')=>window.management.api('/diagnostic','POST',{tool,target});
const mib=n=>(n/1048576).toFixed(2)+' MiB';
function storageParts(d){
 const total=d.boot+d.env+d.system,used=d.used+d.kernel;
 const boot=d.boot===1048576?[
  ['Bismarck',262144,'#efb849'],['U-Boot · two copies',524288,'#dd7961'],['Boot reserve',262144,'#b690c4']
 ]:[['Boot area',d.boot,'#efb849']];
 const parts=[
  ['Firmware image',d.kernel,'var(--hot)'],['Persistent files',d.used,'#41968e'],
  ['Available for files',d.available,'#a5c9c8'],['Kernel volume headroom',d.kernelCapacity-d.kernel,'#667d94'],
  ['Unallocated UBI',d.unallocated,'#9885bc'],
  ['UBI / UBIFS overhead and reserves',d.system-d.kernelCapacity-d.used-d.available-d.unallocated,'#858783'],
  ...boot,['Environment',d.env,'#b75d3f']];
 if(!total||parts.some(([,n])=>!Number.isSafeInteger(n)||n<0))throw Error('Storage measurement incomplete');
 return {total,used,parts};
}
function storageView(d){
 const {total,used,parts}=storageParts(d);
 let at=0;
 const segments=parts.map(([name,n,color])=>{
   const span=n/total*100,offset=at;at+=span;
   return '<circle cx="100" cy="100" r="78" pathLength="100" stroke="'+color+'" stroke-dasharray="'+span+' '+(100-span)+'" stroke-dashoffset="'+(-offset)+'"><title>'+e(name+' · '+mib(n))+'</title></circle>';
 }).join('');
 const line=(label,v)=>'<div class="flash-line"><span>'+e(label)+'</span><b>'+e(v)+'</b></div>';
 return `<div class="flash-layout"><section class="section"><div class="panel-tab">NAND allocation</div>
 <div class="flash-plot"><div class="flash-ring"><svg viewBox="0 0 200 200" role="img" aria-label="Physical NAND allocation"><g fill="none" stroke-width="36" transform="rotate(-90 100 100)">${segments}</g></svg>
 <div><strong>${total/1048576}</strong>MiB NAND</div></div>
 <div>${parts.map(([label,n,color])=>line(label,mib(n)).replace('<span>','<span><i style="background:'+color+'"></i>')).join('')}</div></div></section>
 <section class="section"><div class="panel-tab">Persistent storage</div><div class="flash-num">${mib(d.available)} <small>free</small></div>
 <progress aria-label="Persistent space used" value="${d.used}" max="${d.rootCapacity}"></progress>
 ${line('Files used',mib(d.used))}${line('Usable filesystem',mib(d.rootCapacity))}${line('Rootdata volume',mib(d.rootVolume))}
 ${line('System UBI partition',mib(d.system))}${line('Firmware + files',mib(used))}
 ${line('Bad blocks',d.bad<0?'—':d.bad)}${line('Uncorrectable ECC',d.ecc<0?'—':d.ecc)}
 <p class="cmd-note">Boot and environment values are reserved capacities. Only filesystem free space is available for new files.</p></section></div>`;
}
function catalogRows(){
 const list=document.getElementById('pkgRows');if(!list)return;
 const q=document.getElementById('pkgSearch').value.trim().toLowerCase(),f=document.getElementById('pkgFilter').value;
 const rows=catalog.filter(p=>(!f||p[f])&&[p.name,p.local,p.version].some(x=>x.toLowerCase().includes(q)));
 document.getElementById('pkgCount').textContent=rows.length+' / '+catalog.length;
 list.innerHTML=rows.map(p=>'<tr>'+[p.name,p.local||'—',p.version||'—',p.size?(p.size/1024).toFixed(1)+' KiB':'—',p.upgrade?'Update available':!p.local?'Available':!p.version?'Local only':p.local===p.version?'Current':'Installed'].map(x=>'<td>'+e(x)+'</td>').join('')+'</tr>').join('')||'<tr><td colspan="5">No matching packages</td></tr>';
}
async function fillMaintenance(name){
 const el=document.getElementById('maintenanceBody'),request=++maintainGeneration;
 const stale=()=>request!==maintainGeneration||current!==name||!el?.isConnected||!window.management.remaining();
 if(!el||!window.management.remaining())return;
 try{
  if(name==='Storage'){
   const data=await maintenanceRead('storage');
   if(stale())return;
   disk=data;el.innerHTML=storageView(data);return;
  }
  let info,rows=[];
  do {
   const pg=await maintenanceRead('catalog',String(rows.length));
   if(stale())return;
   if((info&&info.sequence!==pg.sequence)||pg.total>192||!Array.isArray(pg.rows)||(!pg.rows.length&&pg.total>rows.length))throw Error('Index changed. Refresh the list.');
   info=pg;rows.push(...pg.rows);
  }while(rows.length<info.total&&rows.length<192);
  catalog=rows;
  el.innerHTML=`<section class="section"><div class="pkg-head"><div class="panel-tab">Local package index</div><span id="pkgCount"></span></div>
  <div class="meta-top">${info.sequence==='0'?'No valid local index. Run xpkg -Sy on the router.':'Snapshot '+e(info.sequence)+' · '+info.indexed+' indexed'} · ${info.installed} installed · ${rows.filter(r=>r.upgrade).length} updates</div>
  <div class="pkg-head"><input type="search" class="tui-input" placeholder="Search packages or versions" aria-label="Search local package index" id="pkgSearch"><select class="tui-select" id="pkgFilter" aria-label="Package status"><option value="">All packages</option><option value="local">Installed</option><option value="upgrade">Updates</option></select></div>
  <div class="table-wrap"><table class="data-table"><thead><tr><th>Package</th><th>Installed</th><th>Repository</th><th>Download</th><th>Status</th></tr></thead><tbody id="pkgRows"></tbody></table></div></section>
  <section class="section"><div class="panel-tab">Updates</div><p>Refresh the signed index with <code>xpkg -Sy</code> or upgrade packages with <code>xpkg -Syu</code> in the terminal. Reload this list after synchronization.</p><p>Firmware · <span id="pkgRelease">—</span> · Signed kernel updates via XPKG</p><button class="tui-btn" data-signal-page="Terminal">Terminal →</button></section>`;
  document.getElementById('pkgSearch').oninput=catalogRows;
  document.getElementById('pkgFilter').onchange=catalogRows;catalogRows();
  const d=await maintenanceRead('storage').catch(()=>null);
  if(d&&!stale())document.getElementById('pkgRelease').textContent=d.release||'—';
 }catch(err){if(!stale())el.textContent='Unable to read '+name.toLowerCase()+'. '+err.message;}
}
function signalCustom(name){
 if(name==='Events')return window.routerAdmin.eventPage();
 return '<div class="overview-tools"><span class="uptime">'+(name==='Storage'?'Flash / UBI':'XPKG / local')+'</span><button class="tui-btn" data-signal-page="'+name+'">Refresh</button></div><div id="maintenanceBody" aria-live="polite">Reading local data…</div>';
}
function navigate(name){if(name==='Updates')name='Packages';if(name==='Recovery')name='System';const page=SignalPages.flatMap(g=>g[1]).find(p=>p[0]===name);if(!page)return;current=name;signalNavigating=true;closeDrawer();document.getElementById('searchbg').classList.remove('show');if(page[1]==='topology'||['storage','packages','events'].includes(page[1])){window.routerAdmin?.nav('dashboard');document.getElementById('dashboardView').innerHTML=page[1]==='topology'?window.routerAdmin.topology.view():signalCustom(name);if(name==='Topology')window.routerAdmin.topology.mount();if(name==='Storage'||name==='Packages')fillMaintenance(name);}else if(page[1]==='dashboard'){window.routerAdmin?.nav('dashboard');document.getElementById('dashboardView').innerHTML=dashboardMarkup();if(signalSnapshot)signalIngest(signalSnapshot);}else if(page[2])window.routerAdmin?.sub(page[1],page[2]);else window.routerAdmin?.nav(page[1]);signalNavigating=false;signalNav();if(name==='Events'||name==='Logs')window.routerAdmin?.readJournal(name==='Logs'?'journal':'events');try{history.replaceState(null,'','#'+encodeURIComponent(name));}catch{}window.scrollTo({top:0,behavior:'instant'});}
function linkAddress(p,lan,devices){
 if(!p.carrier||p.admin_up===false)return null;
 if(p.id==='wan')return p.ipv4_address||null;
 const bridge=lan?.ipv4_address;
 if(p.ipv4_source!=='lan_bridge'&&p.ipv4_address&&p.ipv4_address!==bridge)return p.ipv4_address;
 if(!p.name)return null;
 const peers=new Set();
 for(const d of devices){
  const ip=d.ipv4||d.ip;
  if(d.current===true&&d.medium===p.name&&ip!==bridge&&typeof ip==='string'&&
     ip.split('.').length===4&&ip.split('.').every(n=>/^\d{1,3}$/.test(n)&&Number(n)<=255))peers.add(ip);
 }
 return peers.size>1?peers.size+' clients':peers.values().next().value||null;
}
function signalIngest(s){
 const previousWAN=signalSnapshot?.interfaces?.find(x=>x.id==='wan');
 const nextWAN=s.interfaces?.find(x=>x.id==='wan');
 if(previousWAN && nextWAN && previousWAN.carrier!==nextWAN.carrier)
   recordObservation('WAN',nextWAN.carrier?'Link up':'Link down');
 signalSnapshot=s;
 const t=s.sample_boottime_ms;
 if(Number.isFinite(t)&&resourceSamples.at(-1)?.sample_boottime_ms!==t){
   if(resourceSamples.length&&resourceSamples.at(-1).sample_boottime_ms>t)resourceSamples.length=0;
   resourceSamples.push({sample_boottime_ms:t, plots:resourcePlots.map(plot=>plot.values(s))});
   while(resourceSamples.length>480||resourceSamples[0].sample_boottime_ms<t-120000)resourceSamples.shift();
 }
 drawResources();const v=signalState||{},interfaces=s.interfaces||[],wan=interfaces.find(x=>x.id==='wan'),lan=interfaces.find(x=>x.id==='lan'),devices=v.devices?.items||[],active=devices.filter(d=>d.current===true),wireless=active.filter(d=>/wireless|wi-fi|wlan|ghz/i.test(d.medium||'')),wired=active.filter(d=>/wired|ethernet|^lan/i.test(d.medium||'')),classified=wireless.length+wired.length===active.length;const mbps=x=>typeof x==='number'&&Number.isFinite(x)?x*8/1e6:null;const mode=v.offload?.mode;
 const sample={schema:'phoebus.telemetry.v1',boottime:t,events:observations,timestamp:s.sample_time||new Date().toISOString(),router:{model:window.management.summary?.device?.platform,uptimeSeconds:s.uptime_seconds},wan:{state:wan?.carrier?'up':'down',carrier:wan?.carrier,speedMbps:wan?.speed_mbps,ipv4:wan?.ipv4_address,rxMbps:mbps(wan?.rx_bytes_per_second),txMbps:mbps(wan?.tx_bytes_per_second),rxBytes:wan?.rx_bytes,txBytes:wan?.tx_bytes},cpu:{utilizationPct:s.cpu_usage_percent,frequencyMHz:s.cpu_frequency_khz==null?null:s.cpu_frequency_khz/1000,vpes:s.cpus?.map(c=>c.usage_percent),load:s.load_averages},rlx5281:{enabled:s.rlx5281?.enabled,clockMHz:s.rlx5281?.clock_khz>0?s.rlx5281.clock_khz/1000:null,utilizationPct:auxLoad(s)},memory:{totalBytes:s.memory_total_bytes,availableBytes:s.memory_available_bytes,usedBytes:s.memory_total_bytes==null||s.memory_available_bytes==null?null:s.memory_total_bytes-s.memory_available_bytes,cacheBytes:s.memory_cached_bytes},thermal:{socC:s.soc_temperature_millicelsius==null?null:s.soc_temperature_millicelsius/1000},interfaces:interfaces.filter(x=>x.id==='wan'||/^lan[1-4]$/.test(x.id)).map(x=>({id:x.id,label:x.id==='wan'?'WAN':'LAN '+x.id.slice(3),role:x.id==='wan'?'wan':'lan',ipv4:linkAddress(x,lan,devices),adminUp:x.admin_up,carrier:x.carrier,speedMbps:x.speed_mbps,duplex:x.duplex,rxMbps:mbps(x.rx_bytes_per_second),txMbps:mbps(x.tx_bytes_per_second),rxErrors:x.rx_errors,txErrors:x.tx_errors,rxDrops:x.rx_drops,txDrops:x.tx_drops})),radios:[['band2','2.4 GHz'],['band5','5 GHz']].map(([key,band])=>{const r=v.wifi?.home?.[key]||{};return{id:key,band,enabled:r.carrier,channel:r.channel,widthMHz:r.width_mhz};}),clients:{online:active.length,wired:classified?wired.length:null,wireless:classified?wireless.length:null,items:devices.map(d=>({id:d.mac,name:d.name||d.hostname,address:d.ipv4||d.ip,link:d.medium,online:d.current}))},forwarding:{conntrack:{count:v.conntrack?.count,limit:v.conntrack?.maximum},software:{enabled:mode==null?null:[1,2].includes(mode)},hardware:{requested:mode==null?null:[1,3].includes(mode),activeFlows:v.flow_counters?.hardware_flows,health:mode==null?'Unavailable':'Mode '+mode+' · '+(v.flow_counters?.cache_entries??'—')+' cached flows'}},network:{lanIPv4:lan?.ipv4_address,dns:{},dhcp:{},vpn:{}},services:(v.services||[]).map(x=>({id:x.name,label:x.name,state:x.pid?'running':'unknown'})),storage:{usedBytes:disk?.used,totalBytes:disk?.rootCapacity,badBlocks:disk?.bad>=0?disk.bad:null,eccUncorrectable:disk?.ecc>=0?disk.ecc:null,rootMode:v.persistent_storage?'SquashFS / persistent configuration':null,dataMount:v.persistent_storage?'UBIFS / rootdata':null}};
 try{Telemetry.push(sample);}catch(error){document.getElementById('liveStatus').textContent='TELEMETRY ERROR';toast('Telemetry: '+error.message);}
}
function signalSearch(){const q=document.getElementById('q').value.toLowerCase();document.getElementById('results').innerHTML=SignalPages.flatMap(g=>g[1]).filter(p=>(p[0]+' '+pageLabel(p[0])).toLowerCase().includes(q)).map(p=>'<button class="result" data-signal-page="'+e(p[0])+'">'+e(pageLabel(p[0]))+'</button>').join('');}
document.addEventListener('click',ev=>{const page=ev.target.closest('[data-signal-page]');if(page){navigate(page.dataset.signalPage);return;}const el=ev.target.closest('[data-signal-action]');if(!el)return;const action=el.dataset.signalAction;const navigation=/^navigate\('([^']+)'\)$/.exec(action);if(navigation){navigate(navigation[1]);return;}const range=/^Telemetry\.setRange\((60|300|900)\)$/.exec(action);if(range){Telemetry.setRange(Number(range[1]));return;}const actions={'Telemetry.togglePause()':()=>Telemetry.togglePause(),'Telemetry.sourceDrawer()':()=>Telemetry.sourceDrawer(),'Telemetry.exportSnapshot()':()=>Telemetry.exportSnapshot(),'close-drawer':closeDrawer,theme:()=>{const dark=document.body.classList.toggle('console-dark');
 try{localStorage.setItem('console-contrast',dark?'dark':'paper');}catch{}},search:()=>{document.getElementById('searchbg').classList.add('show');document.getElementById('q').value='';signalSearch();document.getElementById('q').focus();}};actions[action]?.();});
document.addEventListener('mousemove',ev=>{if(ev.target.closest('.tl-chart'))Telemetry.chartPointer(ev);});
document.addEventListener('mouseout',ev=>{const c=ev.target.closest('.tl-chart');if(c&&!c.contains(ev.relatedTarget))Telemetry.clearPointer();});
document.addEventListener('keydown',ev=>{if(!window.management.remaining())return;if((ev.ctrlKey||ev.metaKey)&&ev.key.toLowerCase()==='k'){ev.preventDefault();document.querySelector('[data-signal-action="search"]').click();}if(ev.key==='Escape'){closeDrawer();document.getElementById('searchbg').classList.remove('show');}});
window.addEventListener('router:snapshot',ev=>signalIngest(ev.detail));
window.addEventListener('router:state',ev=>{const first=!signalState;signalState=ev.detail;if(first&&['Storage','Packages'].includes(current))fillMaintenance(current);if(signalSnapshot)signalIngest(signalSnapshot);});
window.addEventListener('router:logout',()=>{
 closeDrawer();
 document.getElementById('drawer').replaceChildren();
 document.getElementById('lastApiError')?.remove();
 document.getElementById('toast').hidden=true;
 setNavigation(false);
 document.getElementById('searchbg').classList.remove('show');
 document.getElementById('adminPage').replaceChildren();
 document.getElementById('adminDialogBody').replaceChildren();
 maintainGeneration++;catalog=[];disk=null;observations.length=0;resourceSamples.length=0;signalState=signalSnapshot=null;Telemetry.reset();document.getElementById('dashboardView').replaceChildren();});
window.addEventListener('router:navigation',ev=>{if(signalNavigating)return;const {page,sub}=ev.detail;const match=SignalPages.flatMap(g=>g[1]).find(p=>p[1]===page&&(!p[2]||p[2]===sub[page]));if(match){current=match[0];signalNav();if(page==='dashboard')document.getElementById('dashboardView').innerHTML=dashboardMarkup();}});
document.addEventListener('DOMContentLoaded',()=>{document.getElementById('q').addEventListener('input',signalSearch);document.getElementById('drawerbg').addEventListener('click',ev=>{if(ev.target===ev.currentTarget)closeDrawer();});document.getElementById('searchbg').addEventListener('click',ev=>{if(ev.target===ev.currentTarget)ev.currentTarget.classList.remove('show');});try{document.body.classList.toggle('light',localStorage.getItem('signal-field-theme')==='light');document.body.classList.toggle('console-dark',localStorage.getItem('console-contrast')==='dark');}catch{}const hash=decodeURIComponent(location.hash.slice(1));navigate(['Updates','Recovery'].includes(hash)||SignalPages.flatMap(g=>g[1]).some(p=>p[0]===hash)?hash:'Overview');});

window.addEventListener('router:visible',drawResources);
