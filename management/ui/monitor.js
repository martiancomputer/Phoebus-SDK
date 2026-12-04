
(()=>{'use strict';
const $=id=>document.getElementById(id);const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));const lerp=(a,b,t)=>a+(b-a)*t;const hexCSS=n=>getComputedStyle(document.body).getPropertyValue('--'+n).trim();
let latest=null;
let options={interval:2000,graph:'lines',units:'bits',palette:'classic',paused:false};
const LENGTH=480,SEC=120;let CORECOUNT=0,totalMem=1;const ifaces=[];let cpu=[],cores=[],cpuTimes=[],temperatures=[],mem=[],load1=[],load5=[],load15=[];
let selected=0,step=0,dirty=false,focused='cpu',timer=null,elapsedSec=0;
const last=a=>a[a.length-1];function fmtRate(mbps){if(mbps===null||!Number.isFinite(mbps))return 'n/a';if(options.units==='bytes'){const mb=mbps/8/1.048576;return mb>=1024?(mb/1024).toFixed(2)+' GiB/s':mb>=1?mb.toFixed(1)+' MiB/s':(mb*1024).toFixed(0)+' KiB/s'}return mbps>=1000?(mbps/1000).toFixed(2)+' Gb/s':mbps>=1?mbps.toFixed(1)+' Mb/s':(mbps*1000).toFixed(0)+' Kb/s'}
function push(a,x){a.push(x);if(a.length>LENGTH)a.shift()}
function tick(){refresh();}
function sizeCtx(cv){const rect=cv.getBoundingClientRect();const w=Math.max(1,rect.width),h=Math.max(1,rect.height);const d=Math.min(window.devicePixelRatio||1,2);if(cv.width!==Math.round(w*d)||cv.height!==Math.round(h*d)){cv.width=Math.round(w*d);cv.height=Math.round(h*d)}const ctx=cv.getContext('2d');ctx.setTransform(d,0,0,d,0,0);ctx.clearRect(0,0,w,h);return{ctx,w,h}}
function dottedGrid(ctx,w,h,rows=4){ctx.strokeStyle='#2a2a2a';ctx.lineWidth=1;ctx.setLineDash([1,5]);for(let i=1;i<rows;i++){let y=Math.round(h*i/rows)+.5;ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(w,y);ctx.stroke()}ctx.setLineDash([])}
function drawCpu() {
 const {ctx,w,h}=sizeCtx($('cpuChart'));
 if(w<4||h<4||!cpuTimes.length)return;
 dottedGrid(ctx,w,h,4);
 const end=cpuTimes[cpuTimes.length-1],start=end-SEC*1000;
 const top=8,bottom=h-8;
 const palette=['teal','cyan','purple','yellow'];
 function trace(values,color,dashes) {
  ctx.strokeStyle=hexCSS(color);
  ctx.lineWidth=color==='orange'?2:1.4;
  ctx.setLineDash(dashes);
  ctx.beginPath();
  let connected=false;
  for(let i=0;i<cpuTimes.length;i++) {
   const value=values[i];
   if(cpuTimes[i]<start||typeof value!=='number'||!Number.isFinite(value)) {
    connected=false;
    continue;
   }
   const x=(cpuTimes[i]-start)/(SEC*1000)*w;
   const y=bottom-clamp(value,0,100)/100*(bottom-top);
   if(connected)ctx.lineTo(x,y);else ctx.moveTo(x,y);
   connected=true;
  }
  ctx.stroke();
 }
 cores.forEach((values,index)=>trace(values,palette[index%palette.length],[]));

 ctx.setLineDash([]);
}

function linePlot(id,series,scale,min=0){
 const{ctx,w,h}=sizeCtx($(id));if(w<4||h<4||!cpuTimes.length||!(scale>min))return;
 dottedGrid(ctx,w,h,4);const end=last(cpuTimes),start=end-SEC*1000;
 for(const{values,color}of series){ctx.strokeStyle=hexCSS(color);ctx.lineWidth=1.5;ctx.setLineDash([]);ctx.beginPath();let connected=false;
  values.forEach((v,i)=>{if(cpuTimes[i]<start||typeof v!=='number'||!Number.isFinite(v)){connected=false;return;}const x=(cpuTimes[i]-start)/(SEC*1000)*w,y=h-4-(clamp(v,min,scale)-min)/(scale-min)*(h-8);if(connected)ctx.lineTo(x,y);else ctx.moveTo(x,y);connected=true;});ctx.stroke();
 }
}
function drawMem(){linePlot('memChart',[{values:mem,color:'rose'}],totalMem);}
function drawLoad(){linePlot('loadChart',[{values:load1,color:'yellow'},{values:load5,color:'cyan'},{values:load15,color:'purple'}],Math.max(4.2,...load1,...load5,...load15)*1.1);}
function drawNet(){const f=ifaces[selected];if(!f)return;const scale=Math.max(1,...f.rh.filter(Number.isFinite),...f.th.filter(Number.isFinite))*1.1;linePlot('netChart',[{values:f.rh,color:'cyan'},{values:f.th.map(v=>v===null?null:-v),color:'orange'}],scale,-scale);}
function drawTemperature(){linePlot('temperatureChart',[{values:temperatures,color:'orange'}],100);}
function populateCores(){const container=$('coreRows');container.innerHTML='';for(let i=0;i<CORECOUNT;i++){const row=document.createElement('div');row.className='core-row';row.innerHTML=`<span class="dim">C${i}</span><span class="stat-value teal" id="corePct${i}">0%</span><canvas class="core-spark" id="coreGraph${i}" aria-label="Core ${i} history"></canvas><strong id="coreEnd${i}">0%</strong>`;container.appendChild(row);}}
function renderCores(){for(let i=0;i<CORECOUNT;i++){const v=last(cores[i]);$('corePct'+i).textContent=$('coreEnd'+i).textContent=Number.isFinite(v)?Math.round(v)+'%':'n/a';linePlot('coreGraph'+i,[{values:cores[i],color:['teal','cyan','purple','yellow'][i%4]}],100);}}
function renderInterfaces(){
  const list = $('ifaceList');
  while (list.children.length > ifaces.length) list.lastElementChild.remove();
  let up = 0;
  for (const [index, iface] of ifaces.entries()) {
    let row = list.children[index];
    if (!row) {
      row = document.createElement('button');
      row.type = 'button';
      row.innerHTML = '<span class="iface-name"><strong></strong><small></small></span><span class="status"></span><span class="cell cyan"></span><span class="cell tx-accent"></span>';
      row.addEventListener('click', () => { selected = index; refresh(); });
      list.appendChild(row);
    }
    const online = iface.state === 'up';
    if (online) up++;
    row.className = 'iface-item' + (selected === index ? ' selected' : '');
    row.setAttribute('aria-label', iface.name + ' ' + iface.title);
    row.setAttribute('aria-pressed', String(selected === index));
    const [name, status, rx, tx] = row.children;
    name.firstElementChild.textContent = iface.name;
    name.lastElementChild.textContent = iface.title;
    status.className = online ? 'status' : 'status down';
    status.textContent = online ? '● up' : '● down';
    rx.textContent = fmtRate(iface.rx);
    tx.textContent = fmtRate(iface.tx);
  }
  $('linkCount').textContent=up+' up / '+ifaces.length+' total';const f=ifaces[selected];if(!f)return;$('netSelected').textContent=f.name;$('netPanelName').textContent=f.name;$('netDesc').textContent='· '+f.title;$('netRX').textContent=fmtRate(f.rx);$('netTX').textContent=fmtRate(f.tx);$('ifaceAddress').textContent=f.address;$('ifaceMTU').textContent=f.mtu;$('ifaceSpeed').textContent=f.link;$('netTotal').textContent=`Total ${f.down.toFixed(1)} GiB ↓ / ${f.up.toFixed(1)} GiB ↑`}
function refresh(){if(!latest)return;const v=latest,n=x=>typeof x==='number'&&Number.isFinite(x),m=x=>n(x)?(x/1048576).toFixed(0)+' MiB':'n/a';const total=last(cpu);$('cpuTop').textContent='CPU '+(n(total)?total.toFixed(1)+'%':'n/a');$('cpuTotalPct').textContent=n(total)?total.toFixed(1)+'%':'n/a';$('cpuTotalMeter').style.setProperty('--v',(n(total)?total:0)+'%');$('cpuPeak').textContent='peak '+Math.max(0,...cpu.filter(n)).toFixed(1)+'%';$('temp').textContent=n(v.soc_temperature_millicelsius)?(v.soc_temperature_millicelsius/1000).toFixed(1)+'°C':'n/a';$('cpuFreq').textContent=n(v.cpu_frequency_khz)?(v.cpu_frequency_khz/1000).toFixed(0)+'M':'n/a';renderCores();const used=v.memory_total_bytes-v.memory_available_bytes,cache=v.memory_cached_bytes,available=v.memory_available_bytes,p=used/v.memory_total_bytes*100;$('memTotal').textContent=m(v.memory_total_bytes);$('memUsed').textContent=m(used);$('memCached').textContent=m(cache);$('memAvailable').textContent=m(available);$('memHeadline').textContent=n(p)?p.toFixed(1)+'%':'n/a';$('memPlotLabel').textContent=m(used);$('memUsedBar').style.width=p+'%';$('memCacheBar').style.width=(cache/v.memory_total_bytes*100)+'%';$('memAvailBar').style.width=(available/v.memory_total_bytes*100)+'%';$('memPages').textContent='Active '+m(v.memory_active_bytes)+' · Slab '+m(v.memory_slab_bytes);const la=v.load_averages||[null,null,null];la.forEach((x,i)=>$('load'+[1,5,15][i]).textContent=n(x)?x.toFixed(2):'n/a');$('smallLoad').textContent=la.map(x=>n(x)?x.toFixed(2):'n/a').join(' ');$('loadState').textContent=la[0]>CORECOUNT?'elevated':'normal';$('sampleMs').textContent=options.interval+'ms'+(options.paused?' / PAUSED':'');$('loadScale').textContent='scale 0–'+Math.ceil(Math.max(4.2,...load1,...load5,...load15)*1.1);renderInterfaces();drawCpu();drawTemperature();drawMem();drawLoad();drawNet();}
function focusPanel(name){focused=name;document.querySelectorAll('.panel').forEach(p=>p.classList.remove('focused'));const p=$('panel-'+name);if(p){p.classList.add('focused');p.scrollIntoView({block:'nearest',behavior:'smooth'})}}
function setIntervalTimer(){if(timer)clearInterval(timer);timer=null;}
function togglePause(){options.paused=!options.paused;window.management.setPaused(options.paused);refresh()}
function toggleUnits(){options.units=options.units==='bits'?'bytes':'bits';refresh()}
function overlay(type){const container=$('dialogBody');$('overlay').hidden=false;$('dialogTitle').textContent=type==='help'?'HELP':'OPTIONS';$('dialogHeading').textContent=type==='help'?'KEYBOARD / HELP':'MONITOR OPTIONS';if(type==='help'){
 container.innerHTML='<div class="help-grid"><code>1 / 2 / 3 / 4</code><span>Focus CPU, memory, load, or network</span><code>↑ / ↓</code><span>Select the next/previous network interface</span><code>m</code><span>Open router menu</span><code>o</code><span>Open monitor graph options</span><code>p</code><span>Pause/resume the live telemetry</span><code>b</code><span>Toggle network speed units</span><code>?</code><span>Open this help window</span><code>escape</code><span>Close overlay</span></div><div class="dialog-note">Authenticated router telemetry.</div>';
 }else{
 container.innerHTML=`<div class="dialog-sec"><h3>Graphing</h3><label class="option-row"><span>Refresh interval<small>Sampling and redraw frequency</small></span><select id="optInterval"><option value="250">250 ms</option><option value="500">500 ms</option><option value="750">750 ms</option><option value="1000">1000 ms</option><option value="2000">2000 ms</option><option value="5000">5000 ms</option></select></label><label class="option-row"><span>Network units<small>Bit-rate or byte-rate per second</small></span><select id="optUnits"><option value="bits">bits per second</option><option value="bytes">bytes per second</option></select></label></div><div class="dialog-sec"><h3>Appearance &amp; runtime</h3><label class="option-row"><span>Theme<small>Muted color or monochrome terminal</small></span><select id="optPalette"><option value="classic">btop-inspired</option><option value="mono">Monochrome</option></select></label><label class="option-row"><span>Telemetry<small>Server-sampled kernel counters</small></span><select id="optPaused"><option value="false">Running</option><option value="true">Paused</option></select></label></div><div class="dialog-note"><span class="orange">Note:</span> Measurements come from statsd. Unavailable sensors are shown as n/a.</div>`;
 $('optInterval').value=String(options.interval);$('optUnits').value=options.units;$('optPalette').value=options.palette;$('optPaused').value=String(options.paused);
 $('optInterval').addEventListener('change',e=>{options.interval=Number(e.target.value);setIntervalTimer();refresh()});$('optUnits').addEventListener('change',e=>{options.units=e.target.value;refresh()});$('optPalette').addEventListener('change',e=>{options.palette=e.target.value;document.body.classList.toggle('mono',options.palette==='mono');refresh()});$('optPaused').addEventListener('change',e=>{options.paused=e.target.value==='true';window.management.setPaused(options.paused);refresh()});}
 $('closeDialog').focus();}
function closeOverlay(){$('overlay').hidden=true;$('menuButton').focus()}
$('closeDialog').addEventListener('click',closeOverlay);$('overlay').addEventListener('click',e=>{if(e.target===$('overlay'))closeOverlay()});$('menuButton').addEventListener('click',()=>window.routerAdmin?.openMenu());$('menuButton').addEventListener('monitor-options',()=>overlay('options'));$('unitsButton').addEventListener('click',toggleUnits);document.querySelectorAll('[data-focus]').forEach(b=>b.addEventListener('click',()=>focusPanel(b.dataset.focus)));
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('overlay').hidden){e.preventDefault();closeOverlay();return}if(!$('overlay').hidden)return;if(/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName))return;const k=e.key.toLowerCase();if(k==='m'){overlay('options')}else if(k==='?'){overlay('help')}else if(k==='p'){togglePause()}else if(k==='b'){toggleUnits()}else if(k==='1'){focusPanel('cpu')}else if(k==='2'){focusPanel('memory')}else if(k==='3'){focusPanel('load')}else if(k==='4'){focusPanel('network')}else if(k==='arrowup'||k==='arrowdown'){e.preventDefault();selected=(selected+(k==='arrowdown'?1:-1)+ifaces.length)%ifaces.length;focusPanel('network');refresh()}});
function updateClock(){const dt=new Date();$('clock').textContent=dt.toLocaleTimeString('en-GB',{hour12:false});const v=Math.floor(elapsedSec);$('uptime').textContent='up '+String(Math.floor(v/3600)).padStart(2,'0')+':'+String(Math.floor(v%3600/60)).padStart(2,'0')+':'+String(v%60).padStart(2,'0')}
const ro=new ResizeObserver(()=>{if(latest){drawCpu();drawTemperature();drawMem();drawLoad();drawNet()}});['cpuChart','temperatureChart','memChart','loadChart','netChart'].forEach(id=>ro.observe($(id)));
let stamp=0,lastRender=0;
window.addEventListener('router:snapshot',event=>{
 const v=event.detail;if(options.paused||!v||v.sample_boottime_ms<=stamp)return;stamp=v.sample_boottime_ms;latest=v;elapsedSec=v.uptime_seconds;
 if(CORECOUNT!==(v.cpus||[]).length){CORECOUNT=(v.cpus||[]).length;cores=Array.from({length:CORECOUNT},()=>[]);cpu=[];cpuTimes=[];temperatures=[];populateCores();$('cpuVpes').textContent=CORECOUNT+' VPEs';$('vpeCount').textContent=CORECOUNT+' VPEs';}
 push(cpuTimes,v.sample_boottime_ms);push(temperatures,typeof v.soc_temperature_millicelsius==='number'?v.soc_temperature_millicelsius/1000:null);
 totalMem=v.memory_total_bytes/1073741824;push(cpu,v.cpu_usage_percent);(v.cpus||[]).forEach((c,i)=>push(cores[i],c.usage_percent));push(mem,(v.memory_total_bytes-v.memory_available_bytes)/1073741824);[load1,load5,load15].forEach((a,i)=>push(a,v.load_averages?.[i]??null));
 const titles={wan:'WAN',lan:'LAN bridge',lan1:'LAN 1',lan2:'LAN 2',lan3:'LAN 3',lan4:'LAN 4',wifi_2g:'2.4 GHz / Wi-Fi 4',wifi_5g:'5 GHz / Wi-Fi 6'};
 const old=new Map(ifaces.map(f=>[f.id,f]));const selectedId=ifaces[selected]?.id;ifaces.length=0;
 for(const x of v.interfaces||[]){if(!titles[x.id])continue;const f=old.get(x.id)||{id:x.id,rh:Array(Math.max(0,cpuTimes.length-1)).fill(null),th:Array(Math.max(0,cpuTimes.length-1)).fill(null)};Object.assign(f,{name:x.name,title:titles[x.id],state:x.carrier?'up':'down',address:x.ipv4_address?x.ipv4_address+(x.ipv4_source==='lan_bridge'?' (LAN bridge)':''):'n/a',mtu:x.mtu??'n/a',link:x.speed_mbps?x.speed_mbps+' Mb/s':'n/a',cap:1,rx:x.rx_bytes_per_second==null?null:x.rx_bytes_per_second*8/1e6,tx:x.tx_bytes_per_second==null?null:x.tx_bytes_per_second*8/1e6,down:x.rx_bytes/1073741824,up:x.tx_bytes/1073741824});push(f.rh,f.rx);push(f.th,f.tx);ifaces.push(f);}
 selected=Math.max(0,ifaces.findIndex(f=>f.id===selectedId));
 if(!document.hidden&&!$('dashboardView').hidden&&performance.now()-lastRender>=options.interval){lastRender=performance.now();refresh();updateClock();}
});
window.addEventListener('router:visible',()=>{if(latest){refresh();updateClock();}});
window.addEventListener('router:dashboard',()=>{if(latest){refresh();updateClock();}});
window.addEventListener('router:logout',()=>{latest=null;stamp=0;cpu=[];cores=[];cpuTimes=[];temperatures=[];mem=[];load1=[];load5=[];load15=[];ifaces.length=0;CORECOUNT=0;populateCores();});
})();
