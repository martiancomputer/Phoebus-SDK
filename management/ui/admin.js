
(()=>{'use strict';
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const clone=v=>JSON.parse(JSON.stringify(v));
const fmtTime=s=>String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0');
const now=()=>new Date().toLocaleTimeString('en-GB',{hour12:false});
const sampleNote='Server observation';
const persistentMode=()=>window.management.state?.persistent_storage===true;
const ZONE_ORDER=['home','iot','guest'];
const ZONE_COLOR={home:'teal',iot:'yellow',guest:'cyan'};
const model={"zones":{"home":{"name":"Home","vlan":"n/a","subnet":"n/a","gateway":"","dhcpStart":"","dhcpEnd":"","enabled":false,"ssid2":"unavailable","ssid5":"unavailable","band2":false,"band5":false,"security":"unknown","passConfigured":false,"clientIsolation":false,"internet":"unverified","defaultOutbound":"unverified"},"iot":{"name":"IoT","vlan":"n/a","subnet":"n/a","gateway":"","dhcpStart":"","dhcpEnd":"","enabled":false,"ssid2":"unavailable","ssid5":"unavailable","band2":false,"band5":false,"security":"unknown","passConfigured":false,"clientIsolation":false,"internet":"unverified","defaultOutbound":"unverified"},"guest":{"name":"Guest","vlan":"n/a","subnet":"n/a","gateway":"","dhcpStart":"","dhcpEnd":"","enabled":false,"ssid2":"unavailable","ssid5":"unavailable","band2":false,"band5":false,"security":"unknown","passConfigured":false,"clientIsolation":false,"internet":"unverified","defaultOutbound":"unverified"}},"clients":[],"rules":[],"forwards":[],"routes":[],"network":{"wanMode":"dhcp","wanVlan":"","wanAddress":"","wanGateway":"","wanMtu":1500,"dns1":"","dns2":"","forceIoTDns":false,"forceGuestDns":false,"ipv6":false,"ipv6Mode":"unknown","ra":false},"radios":{"r24":{"enabled":false,"channel":"unknown","width":"unknown","power":"unknown","bssid":"unavailable","clients":"n/a"},"r5":{"enabled":false,"channel":"unknown","width":"unknown","power":"unknown","bssid":"unavailable","clients":"n/a"}},"wireguard":{"enabled":false,"port":51820,"address":"","peers":[],"profiles":[]},"deviceRoutes":{},"tailscale":{"enabled":false,"connected":false,"node":"unavailable","tailnet":"unavailable","advertiseHome":false,"acceptRoutes":false,"exitNode":"","allowLanAccess":false,"peers":[]},"sqm":{"enabled":false,"algorithm":"cake","interface":"eth0.8","down":"","up":"","natAware":false},"administration":{"hostname":"","sshMode":"unmanaged","webshellEnabled":false,"ledMode":"normal","buttonMode":"disabled","ntp":false,"ntpHost":"","timezone":"unknown","managementLanOnly":true},"services":[],"sshLeases":[]};
let page='dashboard';
let inlineDirty=false;
let sub={network:'zones',administration:'access',diagnostics:'tools'};
let currentDevice='camera', deviceSearch='',deviceZone='all', policyDevice='camera';
let tsSelected='relay',tsSearch='',tsFilter='all';
let sessionValid=false,shellOpen=false,shellHistory=[];
let nextId=600,logs=[],pending=null,confirming=null,globalModal=false;
let diagnosticOutput='Select a tool and target. Output appears here after the bounded diagnostic completes.';
function log(level,source,message){logs.unshift({time:now(),level,source,message});if(logs.length>200)logs.pop();}
const tabs=[['dashboard','d','Dashboard','System monitor'],['wifi','w','Wi-Fi','Wi-Fi zones'],['devices','c','Devices','Clients and rules'],['network','n','Network','Advanced network'],['administration','a','Administration','SSH, WebShell, services'],['diagnostics','x','Diagnostics','Tools and logs']];
const subtabs={
 network:[['zones','Zones / VLANs'],['wan','WAN / LAN'],['dns','DHCP / DNS'],['firewall','Firewall / NAT'],['policies','Device Rules'],['wireless','Radio Advanced'],['routing','Routes / IPv6'],['wireguard','WireGuard'],['tailscale','Tailscale'],['sqm','Traffic / SQM'],['hardware','Switch / rtk_fc']],
 administration:[['access','Access / SSH'],['shell','WebShell'],['services','Services'],['leds','GPIO / LEDs'],['system','System / Backup']],
 diagnostics:[['tools','Tools'],['ports','Ports / PHY'],['pon','PON / Optics'],['logs','Logs']]
};
const frame=(name,meta,cls,content)=>`<section class="panel ${cls||''}"><div class="panel-tab">${esc(name)}<span class="square"> ┐</span></div>${meta?`<div class="meta-top">${meta}</div>`:''}${content}</section>`;
const kv=(key,value)=>`<div class="tui-kv"><span class="key">${esc(key)}</span><span class="value">${value}</span></div>`;
const pill=(status,text)=>`<span class="pill ${status==='off'?'off':status==='warn'?'warn':''}">${esc(text)}</span>`;
const btn=(label,action,id='',type='')=>`<button type="button" class="tui-btn compact ${type}" data-act="${esc(action)}" data-id="${esc(id)}">${esc(label)}</button>`;
const stat=(name,value,details='')=>`<div class="metric"><div class="metric-label">${esc(name)}</div><div class="metric-val">${value}</div><div class="metric-sub">${esc(details)}</div></div>`;
const options=(items,selected)=>items.map(x=>`<option value="${esc(x[0])}" ${String(x[0])===String(selected)?'selected':''} ${x[2]?'disabled':''}>${esc(x[1])}</option>`).join('');
const inp=(key,label,value='',type='text',attrs='',id=key)=>`<div class="form-row"><label for="${esc(id)}">${esc(label)}</label><input id="${esc(id)}" class="tui-input" name="${esc(key)}" type="${type}" value="${esc(value)}" ${attrs}></div>`;
const sel=(key,label,items,value,id=key)=>`<div class="form-row"><label for="${esc(id)}">${esc(label)}</label><select id="${esc(id)}" class="tui-select" name="${esc(key)}">${options(items,value)}</select></div>`;
const chk=(key,label,value,id=key)=>`<div class="form-row"><label for="${esc(id)}">${esc(label)}</label><input id="${esc(id)}" class="tui-check" name="${esc(key)}" type="checkbox" ${value?'checked':''}></div>`;
const form=(id,html,label='Review change')=>`<form class="tui-form" data-form="${esc(id)}">${html}<div class="form-actions"><button class="tui-btn primary" type="submit">${esc(label)} →</button></div></form>`;
function header(){const nav=document.querySelector('.navline');nav.innerHTML=tabs.map(([id,key,label])=>`<button data-ui-nav="${id}" class="nav-link${id===page?' active':''}" aria-current="${id===page?'page':'false'}"><span class="navkey">${key}</span> ${label}</button>`).join('')+'<span class="nav-status">[ <span id="pageName" class="teal">'+page.toUpperCase()+'</span> ]</span>';}
function submenu(which){return `<div class="sub-picker"><label for="subSectionPicker">SECTION</label><select id="subSectionPicker" class="tui-select" data-subpicker="${esc(which)}" aria-label="${esc(which)} subsection">${options(subtabs[which],sub[which])}</select></div><div class="section-tabs" role="tablist" aria-label="${esc(which)} subsections">${subtabs[which].map(([id,name])=>`<button type="button" role="tab" aria-selected="${id===sub[which]}" class="section-tab ${id===sub[which]?'active':''}" data-sub="${which}:${id}">${esc(name)}</button>`).join('')}</div>`;}
function setPage(id){if(!tabs.find(t=>t[0]===id))return;inlineDirty=false;navigationRevision++;page=id;for(const [component,target] of pageConfigs()){const cached=configurations.get(configKey(component,target));if(cached)hydrateConfig(component,target,cached.config);}document.getElementById('dashboardView').hidden=id!=='dashboard';$('adminPage').hidden=id==='dashboard';if(id==='dashboard')window.dispatchEvent(new Event('router:dashboard'));header();if(id!=='dashboard')render();$('adminPage').scrollTop=0;closeModal();loadConfigs();window.dispatchEvent(new CustomEvent('router:navigation',{detail:{page,sub:{...sub}}}));}
function setSub(group,id){if(!subtabs[group]?.some(x=>x[0]===id))return;sub[group]=id;setPage(group);}
// Retain the latest failure independently of transient success notifications.
function persistentError(detail){
 let panel=$('lastApiError');
 if(!panel){panel=document.createElement('div');panel.id='lastApiError';panel.className='toast';panel.style.bottom='90px';panel.setAttribute('role','alert');document.body.appendChild(panel);}
 panel.replaceChildren();
 const text=document.createElement('div');
 text.textContent=(detail.status?'HTTP '+detail.status+' / ':'')+detail.code+'\n'+(detail.path||'configuration')+(detail.requestId?'\nRequest: '+detail.requestId:'');
 const dismiss=document.createElement('button');dismiss.type='button';dismiss.className='tui-btn';dismiss.textContent='Dismiss error';dismiss.onclick=()=>{panel.hidden=true;};
 panel.append(text,dismiss);panel.hidden=false;
}
window.addEventListener('router:error',event=>persistentError(event.detail));
function toast(message){const t=$('toast');t.textContent=message;t.hidden=false;clearTimeout(toast._timer);toast._timer=setTimeout(()=>t.hidden=true,4800);}
function openModal(title,body){globalModal=true;$('adminOverlay').hidden=false;$('adminDialogTitle').textContent=title;$('adminDialogBody').innerHTML=body;$('adminDialogClose').focus();gateControls();}
function closeModal(){globalModal=false;$('adminOverlay').hidden=true;pending=null;}
function remainingSession(){return window.management.remaining();}
function isAuthed(){return remainingSession()>0;}
function review(){toast(window.management.unsupported());}
function applyReview(){toast(window.management.unsupported());}
function openConfirm(){if(configTransaction&&['applying','pending_confirmation','rolling_back'].includes(configTransaction.state))return showConfigTransaction();if(!wifiTransaction)return;const phase=wifiTransaction.state;const left=Math.max(0,Math.ceil((wifiTransaction.remaining_ms-(performance.now()-wifiSeen))/1000));confirming={remote:true};openModal('WI-FI / SERVER TRANSACTION',`<p class="section-desc">${esc(phase.replaceAll('_',' '))}</p><div class="confirm-time" id="confirmClock">${phase==='pending_confirmation'?fmtTime(left):'…'}</div><div class="review-warning">The router owns the deadline and rollback. Reconnect using the new SSID, then confirm from this browser. Unconfirmed changes revert after reboot.</div><div class="form-actions">${btn('Rollback','wifi-revert','','negative')}${btn('Confirm change','wifi-confirm','','primary')}</div>`);for(const b of document.querySelectorAll('[data-act="wifi-confirm"],[data-act="wifi-revert"]'))b.disabled=phase!=='pending_confirmation'||wifiTransaction.owned===false;}

function rollback(){toast('No server transaction is pending.');}
function validateCIDR(v){const p=String(v).split('/');if(p.length!==2)return false;const o=p[0].split('.');return o.length===4&&o.every(x=>/^\d{1,3}$/.test(x)&&Number(x)<=255)&&/^\d{1,2}$/.test(p[1])&&+p[1]<=32;}
function validIP(v){return validateCIDR(v+'/32');}
function valForm(el){const f=Object.fromEntries(new FormData(el).entries());el.querySelectorAll('input[type=checkbox]').forEach(i=>f[i.name]=i.checked);return f;}
function zoneBadge(z){return `<span class="zone-label ${z}">${esc(model.zones[z].name)}</span>`;}
function wifiPage(){const networks=ZONE_ORDER.map(z=>{const x=model.zones[z];return `<article class="zone-card zone-${z}"><div class="zone-heading"><div><span class="zone-kicker">${String(x.vlan).padStart(2,'0')} / VLAN ${x.vlan}</span><h3>${esc(x.name)} network</h3></div>${pill(x.enabled?'on':'off',x.enabled?'Enabled':'Disabled')}</div><p class="section-desc">${z==='home'?'Trusted':z==='iot'?'Isolation not verified':'Isolation not verified'}</p><div class="band-grid"><div class="band"><div class="band-title">2.4 GHz <span class="${x.band2?'teal':'rose'}">${x.band2?'● on':'● off'}</span></div><strong>${esc(x.ssid2)}</strong><small>Wi-Fi 4 / 802.11n</small></div><div class="band"><div class="band-title">5 GHz <span class="${x.band5?'teal':'rose'}">${x.band5?'● on':'● off'}</span></div><strong>${esc(x.ssid5)}</strong><small>Wi-Fi 6 / 802.11ax*</small></div></div><div class="zone-summary">${kv('Security',x.security==='mixed'?'WPA2/WPA3 transition':x.security==='wpa3'?'WPA3-SAE':x.security==='wpa2'?'WPA2-AES':'unavailable')}${kv('VLAN','802.1Q VLAN '+x.vlan)}${kv('Client isolation',x.clientIsolation?'enabled':'disabled')}${kv('Internet policy','unverified')}</div><div class="form-actions">${btn('Edit Wi-Fi','wifi-edit',z)} ${btn('View devices','zone-devices',z)} ${btn('VLAN / firewall','zone-network',z)}</div></article>`}).join('');return `<div class="admin-grid">${frame('Wi-Fi / isolated networks','native multi-BSSID configuration','span-12',`<div class="wifi-zones">${networks}</div>`)}
${frame('isolation / unverified','Wired + wireless','span-8 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>SOURCE</th><th>HOME</th><th>IoT</th><th>GUEST</th><th>WAN</th></tr></thead><tbody><tr><td>Home</td><td class="teal">local</td><td class="rose">unverified</td><td class="rose">unverified</td><td class="teal">unverified</td></tr><tr><td>IoT</td><td class="rose">unverified</td><td>zone policy</td><td class="rose">unverified</td><td class="yellow">unverified</td></tr><tr><td>Guest</td><td class="rose">unverified</td><td class="rose">unverified</td><td class="yellow">unverified</td><td class="teal">unverified</td></tr></tbody></table></div>`)}
${frame('wireless configuration','Radio status','span-4 medium',`${kv('BSS instances','capacity unverified')}${kv('Radios','2.4 GHz + 5 GHz')}${kv('Security','WPA2 / WPA3 only')}${kv('WPS',`<span class="teal">Absent</span>`)}${kv('Isolation','VLAN + firewall, not SSID naming')}<div class="form-actions">${btn('Radio diagnostics','network-radio')}</div>`)}
</div>`;}
function wifiEditor(z){const x={...model.zones[z]},edit=window.management.state?.wifi_edit;if(z==='home'&&edit?.available&&!configurations.has(configKey('wifi',z))){x.ssid2=edit.ssid2;x.ssid5=edit.ssid5;}const revision=configurations.get(configKey('wifi',z))?.revision||edit?.revision||'';openModal('EDIT / '+x.name.toUpperCase()+' WI-FI',form('wifi:'+z,chk('enabled','Network enabled',x.enabled)+inp('ssid2','2.4 GHz SSID',x.ssid2,'text','required maxlength="32"')+chk('band2','Enable 2.4 GHz BSS',x.band2)+inp('ssid5','5 GHz SSID',x.ssid5,'text','required maxlength="32"')+chk('band5','Enable 5 GHz BSS',x.band5)+sel('security','Encryption',[['wpa3','WPA3-SAE'],['mixed','WPA2/WPA3 transition'],['wpa2','WPA2-AES']],x.security)+(z==='guest'?'':chk('clientIsolation','Isolate clients within SSID',x.clientIsolation))+inp('newPassword','New passphrase (optional)','','password','minlength="8" maxlength="63" autocomplete="new-password" placeholder="Leave blank to keep existing"')+`<div class="review-warning">VLAN ${x.vlan} / ${esc(x.subnet)} is managed under Network. It cannot be disabled by renaming this SSID.</div>`,'Review Wi-Fi change').replace('<form ', '<form data-revision="'+esc(revision)+'" '));}
function filteredDevices(){return model.clients.filter(c=>(deviceZone==='history'?c.current===false:c.current!==false&&(deviceZone==='all'||c.zone===deviceZone))&&[c.name,c.ip,c.mac,c.medium].join(' ').toLowerCase().includes(deviceSearch.toLowerCase()));}
function devicesPage(){if(!model.clients.length)return `<div class="admin-grid">${frame('device inventory','server observation','span-12 tall','<p class="cmd-note">No readable DHCP leases. Devices are not inferred from demonstration data.</p>')}</div>`;const visibleClients=filteredDevices();const rows=visibleClients.map(c=>`<tr class="${currentDevice===c.id?'sel':''}"><td><button class="table-link" data-act="select-device" data-id="${esc(c.id)}">${esc(c.name)}</button><small class="dim"> ${esc(c.mac)}</small></td><td>${zoneBadge(c.zone)}</td><td class="cyan">${esc(c.ip)}</td><td>${esc(c.medium)}</td><td>${pill(c.status==='online'?'on':'off',c.status)}</td><td>${btn('Inspect','select-device',c.id)}</td></tr>`).join('');const c=visibleClients.find(x=>x.id===currentDevice)||visibleClients[0];const rules=model.rules.filter(r=>r.device===c?.id);const inventory=frame('device inventory',`${model.clients.filter(c=>c.current!==false).length} current · ${model.clients.filter(c=>c.current===false).length} cached identities`,'span-12 tall',`<div class="log-controls"><input class="tui-input" id="deviceSearch" placeholder="Search MAC, IP, hostname" value="${esc(deviceSearch)}"><select class="tui-select" id="deviceZone">${options([['all','All active networks'],['home','Home'],['iot','IoT'],['guest','Guest'],['history','Saved / cached identities']],deviceZone)}</select></div><div class="table-wrap"><table class="data-table"><thead><tr><th>DEVICE</th><th>ZONE</th><th>IPv4</th><th>CONNECTION</th><th>STATE</th><th>DETAILS</th></tr></thead><tbody>${rows||'<tr><td colspan="6" class="dim">No matching devices</td></tr>'}</tbody></table></div>`);if(!c)return `<div class="admin-grid">${inventory}</div>`;return `<div class="admin-grid">${inventory}
${frame('selected / '+c.name,zoneBadge(c.zone),'span-6 tall',`${kv('IPv4',esc(c.ip))}${kv('MAC',esc(c.mac))}${kv('Medium',esc(c.medium))}${kv('Signal',esc(c.signal||'n/a'))}${kv('RX / TX',esc(c.rx)+' / '+esc(c.tx))}${kv('Reservation','unverified')}${kv('Traffic state',pill('warn','unverified'))}<div class="form-actions">${btn(c.blocked?'Unblock':'Block device','client-block',c.id,c.blocked?'':'negative')}${btn(c.reserved?'Remove reservation':'Reserve IP','client-reserve',c.id)}</div>`)}
${frame('device policy',`${rules.length} device-specific rules`,'span-6 tall',`${kv('Outbound',pill('warn','unverified'))}${kv('Inbound','unverified')}${kv('Home access','unverified')}${kv('Custom rules',String(rules.length))}${kv('Domain matching','DNS-backed IP sets')}${kv('VPN egress',esc(routeName(c.id)))}<div class="form-actions">${btn('Edit inbound / outbound','device-policy',c.id)} ${btn('VPN routing','device-vpn',c.id)} ${btn('Rules engine','goto-rules',c.id)}</div>`)}</div>`;}
function sectionPanel(content){return `<div class="page-stack">${content}</div>`;}
function networkPage(){const top=submenu('network');const body={zones:zonesPage,wan:wanPage,dns:dnsPage,firewall:firewallPage,policies:policiesPage,wireless:radioPage,routing:routingPage,wireguard:wireguardPage,tailscale:tailscalePage,sqm:sqmPage,hardware:hardwarePage}[sub.network]();return top+body;}
function zonesPage(){return `<div class="admin-grid"> ${frame('LAN / physical ports','live netdev observations','span-6 tall',`${kv('Bridge',esc(window.management.snapshot?.interfaces?.find(x=>x.id==='lan')?.name||'unavailable'))}${kv('Home VLAN',esc(model.zones.home.vlan))}${kv('IoT VLAN',esc(model.zones.iot.vlan))}${kv('Guest VLAN',esc(model.zones.guest.vlan))}${portTable()}`)}${frame('segmentation / 802.1Q','native bridge and policy configuration','span-12 medium',`<div class="mini-zone-grid">${ZONE_ORDER.map(z=>{const x=model.zones[z];return `<div class="mini-zone zone-${z}"><div class="zone-heading"><strong>${esc(x.name)}</strong>${zoneBadge(z)}</div>${kv('VLAN',String(x.vlan))}${kv('Subnet',esc(x.subnet))}${kv('Gateway',esc(x.gateway))}${kv('Wi-Fi BSS',[x.enabled&&x.band2?'2.4 GHz':'',x.enabled&&x.band5?'5 GHz':''].filter(Boolean).join(' + ')||'disabled')}${btn('Edit network zone','edit-zone',z)}</div>`}).join('')}</div>`)}
${frame('cross-zone firewall','immutable deny-by-default boundaries','span-8 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>FROM / TO</th><th>HOME</th><th>IoT</th><th>GUEST</th><th>INTERNET</th></tr></thead><tbody><tr><td>Home</td><td>local</td><td class="rose">unverified</td><td class="rose">unverified</td><td class="teal">unverified</td></tr><tr><td>IoT</td><td class="rose">unverified</td><td>restricted</td><td class="rose">unverified</td><td class="yellow">device ACL</td></tr><tr><td>Guest</td><td class="rose">unverified</td><td class="rose">unverified</td><td>isolated</td><td class="teal">unverified</td></tr><tr><td>WAN</td><td class="rose">unverified</td><td class="rose">unverified</td><td class="rose">unverified</td><td>-</td></tr></tbody></table></div>`)}
${frame('security invariants','always-on policy','span-4 medium',`${kv('Home LAN server','protected by zone policy')}${kv('Restricted DNS','forced for IoT')}${kv('IoT default outbound',pill('warn','DENY'))}${kv('Guest default inbound',pill('off','DENY'))}${kv('Flow offload','restricted until verified')}${btn('Edit device policies','goto-rules','camera')}`)}</div>`;}
function zoneParams(values) {
 function addressNumber(value,label) {
  const parts=String(value).trim().split('.');
  if(parts.length!==4||parts.some(part=>!/^(0|[1-9][0-9]{0,2})$/.test(part)||Number(part)>255))
   throw new Error(label+' must be a valid IPv4 address.');
  return parts.reduce((total,part)=>total*256+Number(part),0);
 }
 function addressText(number) {
  return [24,16,8,0].map(shift=>(number>>>shift)&255).join('.');
 }
 const subnet=String(values.subnet).trim(),parts=subnet.split('/');
 if(parts.length!==2||!/^[0-9]{1,2}$/.test(parts[1]))
  throw new Error('Enter the subnet as an IPv4 network with a CIDR prefix.');
 const prefix=Number(parts[1]);
 if(prefix<16||prefix>30)throw new Error('Use a subnet prefix from /16 through /30.');
 const entered=addressNumber(parts[0],'Subnet'),mask=(0xffffffff<<(32-prefix))>>>0;
 const network=(entered&mask)>>>0,broadcast=(network|(~mask>>>0))>>>0;
 if((network>>>24)===0||(network>>>24)===127||(network>>>24)>=224)
  throw new Error('Use a unicast subnet outside the loopback range.');
 if(entered!==network)throw new Error('Use '+addressText(network)+'/'+prefix+' in the subnet field.');
 const gateway=String(values.gateway||'').trim()||addressText(network+1);
 const router=addressNumber(gateway,'Router address');
 const first=addressNumber(values.dhcpStart,'DHCP first address');
 const last=addressNumber(values.dhcpEnd,'DHCP last address');
 if(router<=network||router>=broadcast)
  throw new Error('The router address must be a usable address within this subnet.');
 if(first<=network||last>=broadcast||first>last)
  throw new Error('The DHCP range must run from lower to higher usable addresses within this subnet.');
 if(last-first>=256)throw new Error('The DHCP pool can contain at most 256 addresses.');
 if(router>=first&&router<=last)throw new Error('Keep the router address outside the DHCP pool.');
 return {...values,subnet,gateway,dhcpStart:String(values.dhcpStart).trim(),dhcpEnd:String(values.dhcpEnd).trim()};
}
function zoneEditor(z){const x=model.zones[z];openModal('EDIT / '+x.name.toUpperCase()+' ZONE',form('zone:'+z,inp('vlan','802.1Q VLAN ID',x.vlan,'number','required min="1" max="4094"')+inp('subnet','IPv4 subnet / CIDR',x.subnet,'text','required')+inp('gateway','Router IPv4 address in this subnet',x.gateway,'text','placeholder="Defaults to the first usable address"')+inp('dhcpStart','DHCP first address',x.dhcpStart,'text','required')+inp('dhcpEnd','DHCP last address',x.dhcpEnd,'text','required')+``));}
function wanPage(){
 const n=model.network,interfaces=window.management.snapshot?.interfaces||[];
 const wan=interfaces.find(item=>item.id==='wan')?.name||'unavailable';
 const bridge=interfaces.find(item=>item.id==='lan')?.name||'unavailable';
 return `<div class="admin-grid">${frame('WAN / '+wan,'kernel netdev observation','span-6 tall',form('wan',sel('wanMode','WAN addressing',[['dhcp','DHCP client'],['static','Static IPv4'],['pppoe','PPPoE (if supported)']],n.wanMode)+inp('wanVlan','WAN 802.1Q VLAN (optional)',n.wanVlan,'number','min="1" max="4094" placeholder="untagged"')+inp('wanMtu','MTU',n.wanMtu,'number','min="576" max="9000" required')+inp('wanAddress','Static IPv4 / CIDR',n.wanAddress)+inp('wanGateway','Default gateway',n.wanGateway)+inp('pppoeUsername','PPPoE username',n.pppoeUsername||'','text','maxlength=128 autocomplete=off')+inp('pppoePassword','PPPoE password (blank keeps existing)','','password','maxlength=128 autocomplete=new-password')))}

 ${frame('networking capabilities','Linux + vendor adapter','span-12 compact',`<div class="two-metrics">${stat('WAN interface',esc(wan),'observed interface')}${stat('Bridge',esc(bridge),'observed LAN bridge')}${stat('NAT','rtk_fc','offload must honor policy')}${stat('Rollback','90 seconds','for disruptive changes')}</div>`)}</div>`;
}
function dnsPage(){const n=model.network;return `<div class="admin-grid">${frame('local resolver / upstreams','DNS resolution service','span-6 tall',form('dns',inp('dns1','Primary upstream',n.dns1,'text','placeholder=Automatic')+inp('dns2','Secondary upstream',n.dns2,'text','placeholder=Automatic')+chk('forceIoTDns','Force IoT DNS through router',n.forceIoTDns)+chk('forceGuestDns','Force Guest DNS through router',n.forceGuestDns))+'')}
${frame('per-zone DHCP',pill('on','three separate scopes'),'span-6 tall',ZONE_ORDER.map(z=>{const x=model.zones[z];return `<div class="strip"><div><strong>${esc(x.name)}</strong><small class="dim"> · VLAN ${x.vlan}</small><div class="mono-small">${esc(x.dhcpStart)} - ${esc(x.dhcpEnd)}</div></div>${btn('Edit scope','edit-zone',z)}</div>`}).join(''))}
${frame('domain enforcement / limitations','DNS + IP rule enforcement','span-12 medium',`<div class="flow-steps"><div>Client identity + VLAN</div><span>→</span><div>Allowed domain lookup</div><span>→</span><div>TTL-bound address set</div><span>→</span><div>Outbound IP/port filter</div></div><p class="section-desc">Domain rules use DNS and IP sets, not URL paths.</p>${btn('Configure device destinations','goto-rules','camera')}`)}</div>`;}
function firewallPage(){return `<div class="admin-grid">${frame('forwarding policy','stateful / deny by default','span-6 tall',`${kv('WAN → LAN',pill('off','DROP'))}${kv('IoT → Home',pill('off','DROP'))}${kv('Guest → Home',pill('off','DROP'))}${kv('Guest → IoT',pill('off','DROP'))}${kv('IoT → WAN',pill('warn','per-device allowlist'))}${kv('Established replies',pill('on','only allowed connections'))}`)}
${frame('conntrack / flow acceleration','live kernel counters','span-6 tall',`<div class="two-metrics">${stat('Conntrack',esc((window.management.state?.conntrack?.count??'n/a')+' / '+(window.management.state?.conntrack?.maximum??'n/a')),'kernel table')}${stat('Capacity',esc(window.management.state?.conntrack?.maximum??'n/a'),'configured maximum')}${stat('rtk_fc',esc(window.management.state?.offload?.mode??'n/a'),'current acceleration mode')}${stat('Safe invalidation',pill('warn','unverified'),'block unsafe changes')}</div>`)}
${frame('port forwarding',`${model.forwards.length} rule(s)`,'span-12 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>NAME</th><th>PROTO</th><th>EXTERNAL</th><th>INTERNAL TARGET</th><th>STATE</th><th>CONTROL</th></tr></thead><tbody>${model.forwards.map(f=>`<tr><td>${esc(f.name)}</td><td>${esc(f.protocol.toUpperCase())}</td><td>${esc(f.external)}</td><td>${esc(f.internalIp+':'+f.internalPort)}</td><td>${pill(f.enabled?'on':'off',f.enabled?'enabled':'disabled')}</td><td>${btn(f.enabled?'Disable':'Enable','forward-toggle',f.id)} ${btn('Delete','forward-delete',f.id,'negative')}</td></tr>`).join('')||'<tr><td colspan="6">No port forwards</td></tr>'}</tbody></table></div><div class="form-actions">${btn('Add port forward','forward-add')}</div>`)}
${frame('device policy engine','per-device inbound + outbound','span-12 compact',`${btn('Open device rules','goto-rules','camera')}`)}</div>`;}
function policyRows(){return model.rules.map(r=>{const c=model.clients.find(x=>x.id===r.device);return `<tr><td>${esc(c?.name||r.device)}</td><td>${esc(r.direction)}</td><td class="${r.action==='allow'?'teal':'rose'}">${esc(r.action.toUpperCase())}</td><td>${esc(r.kind)}</td><td class="cyan">${esc(r.target)}</td><td>${esc(r.protocol.toUpperCase()+':'+r.port)}</td><td>${r.hits}</td><td>${btn(r.enabled?'Disable':'Enable','rule-toggle',r.id)} ${btn('Delete','rule-delete',r.id,'negative')}</td></tr>`}).join('');}
function policiesPage(){if(!model.clients.length)return `<div class="admin-grid">${frame('per-device policy','unavailable','span-12 tall','<p class="cmd-note">No verified policy adapter or device inventory is available.</p>')}</div>`;const c=model.clients.find(x=>x.id===policyDevice)||model.clients[0];return `<div class="admin-grid">${frame('per-device / bidirectional policy','Inbound / outbound','span-12 tall',`<p class="section-desc"><strong class="yellow">IoT outbound: DENY by default</strong></p><div class="log-controls"><select class="tui-select" id="policyDevice">${options(model.clients.map(c=>[c.id,c.name+' · '+model.zones[c.zone].name]),c.id)}</select>${btn('+ Add inbound / outbound rule','rule-add',c.id)}</div><div class="table-wrap"><table class="data-table"><thead><tr><th>DEVICE</th><th>DIRECTION</th><th>ACTION</th><th>TYPE</th><th>REMOTE ENDPOINT</th><th>PROTO:PORT</th><th>HITS</th><th>CONTROL</th></tr></thead><tbody>${policyRows()}</tbody></table></div>`)}
${frame('effective policy / '+c.name,zoneBadge(c.zone),'span-6 medium',`${kv('Device IPv4',esc(c.ip))}${kv('Inbound default',pill('off','DENY unsolicited'))}${kv('Outbound default',c.zone==='iot'?pill('warn','DENY unless allowlisted'):pill('on','ALLOW Internet only'))}${kv('Home LAN reachability',c.zone==='home'?'local home':pill('off','DENY'))}${kv('Custom rules',String(model.rules.filter(r=>r.device===c.id&&r.enabled).length))}<p class="cmd-note">Inbound: to device. Outbound: from device.</p>`)}
${frame('rule matching / enforcement','IP, port, domain','span-6 medium',`${kv('IP/CIDR','Source / destination')}${kv('Domains','DNS-controlled allowlists')}${kv('Protocols','TCP / UDP / ICMP / any')}${kv('Ports','single port or any (*)')}${kv('Logging','rate-limited rule hits')}${kv('Hardware NAT','must not bypass policy')}<p class="cmd-note">DNS and IP enforcement. No HTTPS path filtering.</p>`)}</div>`;}
function ruleEditor(device){const c=model.clients.find(x=>x.id===device)||model.clients[0];openModal('NEW DEVICE RULE / '+c.name,form('rule-add',sel('device','Applies to device',model.clients.map(x=>[x.id,x.name+' / '+x.ip]),c.id)+sel('direction','Direction',[['outbound','Outbound (from device)'],['inbound','Inbound (toward device)']],'outbound')+sel('action','Action',[['allow','ALLOW'],['deny','DENY']],'allow')+sel('kind','Remote endpoint type',[['domain','Domain / wildcard'],['cidr','IP / CIDR']],'domain')+inp('target','Remote endpoint','updates.camera.example','text','required maxlength="253"')+sel('protocol','Protocol',[['tcp','TCP'],['udp','UDP'],['icmp','ICMP'],['any','Any']],'tcp')+inp('port','Destination port','443','text','required maxlength="5"')+``,'Review rule'));
}
function radioPage(){return `<div class="admin-grid">${frame('radio / 2.4 GHz',pill(model.radios.r24.enabled?'on':'off','driver controlled'),'span-6 tall',radioForm('r24'))}${frame('radio / 5 GHz',pill(model.radios.r5.enabled?'on':'off','driver controlled'),'span-6 tall',radioForm('r5'))}
${frame('BSS layout','6 BSSs (unverified)','span-8 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>ZONE</th><th>BAND</th><th>SSID</th><th>BSSID</th><th>VLAN</th></tr></thead><tbody>${ZONE_ORDER.flatMap(z=>[['2.4 GHz',model.zones[z].ssid2],['5 GHz',model.zones[z].ssid5]].map(([band,ssid])=>`<tr><td>${zoneBadge(z)}</td><td>${band}</td><td>${esc(ssid)}</td><td class="dim">driver read-only</td><td>${model.zones[z].vlan}</td></tr>`)).join('')}</tbody></table></div>`)}
${frame('station diagnostics','capability gated','span-4 medium',`${kv('BSSID override','disabled unless verified')}${kv('RX / TX PHY rates','driver-dependent')}${kv('RSSI / noise','driver-dependent')}${kv('Retry counters','driver-dependent')}${kv('Airtime','driver-dependent')}${kv('802.11ax BSS concurrency','not verified')}`)}</div>`;}
function radioWidths(r,channel){const options=Array.isArray(r.channelOptions)?r.channelOptions:[];return [...new Set(options.filter(o=>channel==='auto'||String(o.channel)===String(channel)).flatMap(o=>Array.isArray(o.widths)?o.widths:[]))].filter(w=>[20,40,80].includes(w)).sort((a,b)=>a-b);}
function radioChannelOptions(r){const options=(Array.isArray(r.channelOptions)?r.channelOptions:[]).map(o=>[String(o.channel),String(o.channel)+' / '+o.widths.join('/')+' MHz']);if(r.autoAvailable)options.unshift(['auto','Auto / guarded ACS']);if(!options.some(o=>o[0]===String(r.channel)))options.unshift([String(r.channel),String(r.channel)+' / current, unavailable',true]);return options;}
function radioForm(id){const r=model.radios[id];return form('radio:'+id,chk('enabled','Radio enabled',r.enabled,id+'-enabled')+sel('channel','Channel',radioChannelOptions(r),r.channel,id+'-channel')+sel('width','Requested channel width',radioWidths(r,r.channel).map(w=>[String(w),w+' MHz']),r.width,id+'-width')+kv('Operating width',Number.isFinite(r.operatingWidth)?r.operatingWidth+' MHz':'unavailable')+sel('power','TX power',[['unchanged',r.txpowerPercent?'Current '+r.txpowerPercent+'% / keep':'Current power unavailable / preserved'],['low','Low / 35%'],['medium','Medium / 70%'],['high','High / 100%'],['custom','Custom percentage']],'unchanged',id+'-power')+inp('txpowerPercent','TX power (%)',r.txpowerPercent||'','number','min="1" max="100" step="1"',id+'-txpowerPercent')+`<p class="cmd-note">Channels: ${esc(r.channelSource||'unavailable')}. DFS channels require validated radar/CAC support and remain unavailable. Operating channel: ${esc(r.operatingChannel||'unavailable')}.<br>BSSID: ${esc(r.bssid)}</p>`);}
function routingPage(){const n=model.network;return `<div class="admin-grid">${frame('IPv6 / routing policy','prefix delegation + RA','span-6 tall',form('ipv6',chk('ipv6','Enable IPv6',n.ipv6)+sel('ipv6Mode','WAN IPv6',[['prefix-delegation','DHCPv6-PD'],['slaac','SLAAC'],['static','Static (adapter required)']],n.ipv6Mode)+chk('ra','LAN router advertisements (delegated prefix only)',n.ra)+inp('wanAddress6','Static IPv6 / prefix',n.wanAddress6||'')+inp('wanGateway6','IPv6 gateway',n.wanGateway6||''))+``)}
${frame('static IPv4 routes',`${model.routes.length} configured`,'span-6 tall',`<div class="table-wrap"><table class="data-table"><thead><tr><th>DESTINATION</th><th>VIA</th><th>IFACE</th><th>CONTROL</th></tr></thead><tbody>${model.routes.map(r=>`<tr><td>${esc(r.destination)}</td><td>${esc(r.gateway)}</td><td>${esc(r.iface)}</td><td>${btn('Delete','route-delete',r.id,'negative')}</td></tr>`).join('')}</tbody></table></div><div class="form-actions">${btn('Add static route','route-add')}</div>`)}
${frame('routing invariants','management-safe changes','span-12 compact',`${kv('Home → IoT / Guest','deny by default')}${kv('IoT / Guest → Home','deny always without separately reviewed inter-zone exception')}${kv('Disruptive route changes','90-second confirmation')}${kv('rtk_fc changes','flush or reject when unsafe')}`)}</div>`;}
function routeName(id){const r=model.deviceRoutes[id];if(!r)return 'unavailable';if(r.via==='direct')return 'Direct WAN';if(r.via==='tailscale'){const peer=model.tailscale.peers.find(p=>p.ipv4===r.exitNode);return peer?'TS / '+peer.name:'Tailscale exit';}const p=model.wireguard.profiles.find(x=>x.id===r.via);return p?'WG / '+p.name:'Profile missing / blocked';}
function vpnRouteOptions(selected='direct'){return options([['direct','Direct WAN'],...model.wireguard.profiles.map(p=>[p.id,'WG / '+p.name+(p.enabled?'':' / enable profile first'),!p.enabled]),['tailscale','Tailscale exit node']],selected);}
function wireguardPage(){if(policyDevice==='camera')policyDevice=model.clients.find(c=>c.current===true)?.id||model.clients[0]?.id||'';const w=model.wireguard;return `<div class="admin-grid">
${frame('VPN profiles',`${w.profiles.length} imported`,'span-12 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>PROFILE</th><th>ENDPOINT</th><th>ALLOWED IPs</th><th>INTERFACE</th><th>CONTROL</th></tr></thead><tbody>${w.profiles.length?w.profiles.map(p=>`<tr><td class="teal">${esc(p.name)}</td><td>${esc(p.endpoint||'not set')}</td><td>${esc(p.allowedIps)}</td><td>${esc(p.address||'automatic')}</td><td>${btn(p.enabled?'Disable':'Enable','wg-profile-toggle',p.id)} ${btn('Remove','wg-profile-remove',p.id,'negative')}</td></tr>`).join(''):'<tr><td colspan="5" class="dim">No profiles imported</td></tr>'}</tbody></table></div><div class="form-actions">${btn('Import .conf','wg-import')}</div>`)}
${frame('per-device VPN routing','Policy-based egress','span-8 tall',`${form('vpn-route',sel('device','Device',[...model.clients].sort((a,b)=>Number(b.current===true)-Number(a.current===true)).map(c=>[c.id,c.name+' / '+c.ip+' / '+(c.current===true?'current':c.current===false?'inactive · cached':'unverified')]),policyDevice)+`<div class="form-row"><label for="via">Egress</label><select id="via" name="via" class="tui-select">${vpnRouteOptions(model.deviceRoutes[policyDevice]?.via||'direct')}</select></div>`+sel('mode','Traffic scope',[['all','All Internet'],['allowed','Profile AllowedIPs only']],model.deviceRoutes[policyDevice]?.mode||'all')+chk('failClosed','Block traffic if VPN is down',model.deviceRoutes[policyDevice]?.failClosed??true),'Review route')}<details class="vpn-route-history" open><summary>Device routes (${model.clients.length})</summary><div class="table-wrap" style="margin-top:10px"><table class="data-table vpn-route-table"><thead><tr><th>DEVICE</th><th>EGRESS</th><th>SCOPE</th><th>FAIL CLOSED</th></tr></thead><tbody>${model.clients.map(c=>{const r=model.deviceRoutes[c.id]||{via:'direct',mode:'all',failClosed:false};return `<tr><td>${esc(c.name)}<small class="dim"> ${esc(c.ip)} · ${c.current===true?'current':c.current===false?'inactive / cached':'unverified'}</small></td><td>${esc(routeName(c.id))}</td><td>${r.via==='direct'?'default':r.mode==='all'?'all Internet':'AllowedIPs'}</td><td>${r.via==='direct'?'n/a':r.failClosed?pill('on','yes'):pill('warn','no')}</td></tr>`}).join('')}</tbody></table></div></details>`)}
${frame('route safety','Isolation first','span-4 tall',`${kv('VLAN isolation','always enforced')}${kv('IoT allowlist','applies before VPN')}${kv('Tunnels / hw offload','CPU path')}${kv('IPv6 / DNS leaks','block or tunnel')}${kv('Fallback','kill switch per device')}${kv('Policy change','90s confirmation')}`)}
<div class="span-12"><details class="wg-advanced"><summary>Advanced / WireGuard server <span class="dim">${w.enabled?'enabled':'off'}</span></summary><div class="admin-grid" style="padding-top:18px">${frame('WireGuard server',pill(w.enabled?'on':'off',w.enabled?'enabled':'disabled'),'span-6 medium',form('wg',chk('enabled','Enable server',w.enabled)+inp('port','Listen UDP port',w.port,'number','min="1" max="65535" required')+inp('address','Server IPv4 CIDR',w.address,'text','required')))}
${frame('server peers',`${w.peers.length} configured`,'span-6 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>PEER</th><th>ALLOWED IP</th><th>LAST HANDSHAKE</th><th>CONTROL</th></tr></thead><tbody>${w.peers.map(p=>`<tr><td>${esc(p.name)}</td><td>${esc(p.allowed)}</td><td>${esc(p.handshake)}</td><td>${btn('Delete','wg-peer-delete',p.id,'negative')}</td></tr>`).join('')}</tbody></table></div><div class="form-actions">${btn('Add peer','wg-peer-add')}</div>`)}
</div></details></div>
</div>`;}
function tailPeer(){return model.tailscale.peers.find(p=>p.id===tsSelected)||model.tailscale.peers[0]||{id:'',name:'No peer observation',owner:'n/a',ipv4:'n/a',ipv6:'n/a',os:'n/a',kernel:'n/a',version:'n/a',lastSeen:'n/a',path:'n/a',rtt:'n/a',tx:'n/a',rx:'n/a',routes:'n/a',fqdn:'n/a'};}
function refreshTailSearch(){const q=tsSearch.toLowerCase().trim();let visible=0;document.querySelectorAll('.ts-machine-row').forEach(row=>{const p=model.tailscale.peers.find(x=>x.id===row.dataset.peer);const match=p&&(!q||[p.name,p.owner,p.ipv4,p.ipv6,p.os,p.version,p.fqdn].join(' ').toLowerCase().includes(q))&&(tsFilter==='all'||(tsFilter==='online'?p.online:tsFilter==='offline'?!p.online:p.exit));row.hidden=!match;if(match)visible++;});const n=$('tsVisible');if(n)n.textContent=visible+' / '+model.tailscale.peers.length;const empty=$('tsNoMatches');if(empty)empty.hidden=visible!==0;}
function tailscalePage(){const t=model.tailscale,p=tailPeer();const connected=t.connected;const exitPeers=t.peers.filter(n=>n.exit&&n.approved);
 const ips=t.peers.map(n=>n.ipv4);
 const rows=t.peers.map(n=>`<tr class="ts-machine-row ${n.id===p.id?'selected':''}" data-peer="${esc(n.id)}" data-act="ts-select-peer" data-id="${esc(n.id)}" tabindex="0" aria-selected="${n.id===p.id}">
  <td><div class="ts-node-name">${esc(n.name)}</div><div class="ts-node-sub">${esc(n.owner)}</div>${n.exit?'<span class="ts-tag">EXIT NODE</span>':''}</td>
  <td><span class="cyan">${esc(n.ipv4)}</span><div class="ts-node-sub">${esc(n.os)} / ${esc(n.version)}</div></td>
  <td><span class="${n.online?'ts-online':'ts-offline'}">● ${n.online?'Online':'Offline'}</span></td>
  <td class="ts-small">${esc(n.lastSeen)}</td>
 </tr>`).join('');
 return `<div class="ts-workspace">
  <section class="ts-overview" aria-label="Router Tailscale status">
   <div class="ts-overview-head"><div><div class="ts-kicker">NETWORK / OVERLAY</div><div class="ts-heading">Tailscale <span class="dim">/</span> ${esc(t.node)}</div></div><div class="ts-overview-actions">${pill(connected?'on':t.enabled?'warn':'off',connected?'connected':t.enabled?'not paired':'disabled')}${btn('Pair / login','tailscale-pair')}${btn('Router settings','ts-toggle-settings')}</div></div>
   <div class="ts-overview-info">
    <div class="ts-cell"><span class="ts-key">TAILNET</span><span class="ts-value">${esc(t.tailnet)}</span></div>
    <div class="ts-cell"><span class="ts-key">TAILSCALE IPv4</span><span class="ts-value cyan">${esc(t.addresses?.find(ip=>/^\d+\./.test(ip))||'not assigned')}</span></div>
    <div class="ts-cell"><span class="ts-key">TAILSCALE IPv6</span><span class="ts-value">${esc(t.addresses?.find(ip=>ip.includes(':'))||'not assigned')}</span></div>
    <div class="ts-cell"><span class="ts-key">CLIENT</span><span class="ts-value">${esc(t.version||'not reported')}</span></div>
    <div class="ts-cell"><span class="ts-key">KERNEL</span><span class="ts-value">${esc(window.management.summary?.device?.firmware_version||'n/a')}</span></div>
    <div class="ts-cell"><span class="ts-key">ROUTING</span><span class="ts-value">${esc(t.exitNode||'Direct WAN')}</span></div>
   </div>
  </section>
  <div class="ts-columns">
   <section class="ts-pane" aria-label="Tailnet machines">
    <div class="ts-panehead"><div class="ts-pane-title">machines <span class="dim">/ tailnet peers</span></div><span class="ts-pane-meta" id="tsVisible">${t.peers.length} / ${t.peers.length}</span></div>
    <div class="ts-toolbar"><input class="tui-input" type="search" id="tsSearch" value="${esc(tsSearch)}" placeholder="Search machines, IP, OS" aria-label="Search tailnet machines" autocomplete="off"><select class="tui-select" id="tsFilter" aria-label="Filter tailnet machines">${options([['all','All machines'],['online','Online'],['offline','Offline'],['exit','Exit nodes']],tsFilter)}</select></div>
    <div class="ts-table-scroll"><table class="ts-table"><colgroup><col style="width:34%"><col style="width:32%"><col style="width:17%"><col style="width:17%"></colgroup><thead><tr><th>MACHINE</th><th>ADDRESSES / VERSION</th><th>STATE</th><th>LAST SEEN</th></tr></thead><tbody>${rows}</tbody></table><div class="ts-empty" id="tsNoMatches" hidden>No matching machines</div></div>
    <div class="ts-panefoot"><span><span class="ts-online">●</span> ${t.peers.filter(n=>n.online).length} online <span class="dim">/</span> ${t.peers.length} observed peers</span><span>Local daemon status</span></div>
   </section>
   <section class="ts-pane" aria-label="Selected tailnet device">
    <div class="ts-panehead"><div class="ts-pane-title">device <span class="dim">/ inspection</span></div><span class="ts-pane-meta">${esc(p.id)}</span></div>
    <div class="ts-inspector">
     <div class="ts-device-title"><div><strong>${esc(p.name)}</strong><div class="ts-small">${esc(p.fqdn)}</div></div>${pill(p.online?'on':'off',p.online?'online':'offline')}</div>
     <div class="ts-device-header-actions">${btn('Copy IPv4','ts-copy-ip',p.id)} ${btn('Ping','ts-ping',p.id)} ${btn('Cloud admin','ts-admin',p.id)}</div>
     <div class="ts-sect"><div class="ts-sect-head"><span>identity / link</span><span class="dim">${esc(p.path)}</span></div>
      ${kv('IPv4',`<span class="cyan">${esc(p.ipv4)}</span>`)}${kv('IPv6',esc(p.ipv6))}${kv('OS / Kernel',esc(p.os+' / '+p.kernel))}${kv('Version',esc(p.version))}${kv('Last seen',esc(p.lastSeen))}${kv('Latency',esc(p.rtt))}${kv('RX / TX',esc(p.rx+' / '+p.tx))}${kv('Routes',esc(p.routes))}
     </div>
     <div class="ts-sect"><div class="ts-sect-head">routing / local device</div>
      ${kv('Exit node',p.exit?pill('on','advertised'):pill('off','not available'))}
      ${p.exit?form('ts-device-route',sel('lanDevice','LAN client',model.clients.map(c=>[c.id,c.name+' / '+c.ip]),'camera')+chk('failClosed','Kill switch',true)+`<input type="hidden" name="peerId" value="${esc(p.id)}">`,'Route via '+p.name):`<div class="ts-small">This peer does not advertise an exit node.</div>`}
      <div class="form-actions">${btn('Device route table','tailscale-routes')}</div>
     </div>
     <div class="ts-sect"><div class="ts-sect-head"><span>tailnet administration</span><span class="dim">Cloud API</span></div>
      ${form('ts-peer-admin',inp('alias','Machine name',p.name,'text','maxlength="63" required pattern="[A-Za-z0-9][A-Za-z0-9.-]*"')+chk('keyExpiry','Key expiry',p.keyExpiry)+chk('approved','Authorized',p.approved)+`<input type="hidden" name="peerId" value="${esc(p.id)}">`,'Review peer change')}
      <div class="ts-small" style="margin-top:10px">Remote edits need authorized Tailscale Admin API access.</div>
     </div>
    </div>
    <div class="ts-panefoot"><span>Local controls / Cloud admin actions</span><span class="yellow">LOCAL API</span></div>
   </section>
  </div>
  <details id="tsSettings" class="ts-advanced"><summary>Router settings <span class="dim">/ subnet routes, exit node, client</span></summary>
   <div class="ts-adv-grid"><div><div class="section-title">local tailscaled</div>
    ${form('tailscale',chk('enabled','Enable Tailscale',t.enabled)+chk('advertiseHome','Advertise Home subnet',t.advertiseHome)+chk('advertiseExit','Advertise this router as an exit node',t.advertiseExit)+chk('acceptRoutes','Accept subnet routes',t.acceptRoutes)+sel('exitNode','Use another exit node for router traffic',[['','Direct WAN'],...exitPeers.map(n=>[n.ipv4,n.name+' / '+n.ipv4])],t.exitNode)+chk('allowLanAccess','Allow local LAN via exit',t.allowLanAccess))}
   </div><div><div class="section-title">policy / constraints</div>
    ${kv('Segmentation','Home / IoT / Guest isolated')}${kv('Restricted networks','Device ACL before VPN')}${kv('Subnet / exit advertisement','Approval required in tailnet')}${kv('Remote permissions','Cloud admin token + roles')}${kv('Hardware offload','Not assumed for overlay')}${kv('System daemon','On demand')}
    <div class="form-actions">${btn('WireGuard profiles','tailscale-routes')} ${btn('Admin console','ts-admin')}</div>
   </div></div>
  </details>
 </div>`;}
function parseWireGuard(){throw Error('Profile import requires a verified privileged adapter.');}
function sqmPage(){const s=model.sqm;return `<div class="admin-grid">${frame('CAKE / SQM','software traffic shaping','span-6 tall',form('sqm',chk('enabled','Enable SQM',s.enabled)+sel('algorithm','Queue discipline',[['cake','CAKE']],s.algorithm)+sel('interface','Shape interface',[[s.interface,s.interface+' / WAN']],s.interface)+inp('down','Download limit (Mbps)',s.down,'number','min="1" max="1000" required')+inp('up','Upload limit (Mbps)',s.up,'number','min="1" max="1000" required')+chk('natAware','NAT-aware flow fairness',s.natAware)))}
${frame('offload / SQM interaction','Offload','span-6 tall',`${kv('Configured qdisc',esc(s.algorithm.toUpperCase()))}${kv('Hardware NAT','rtk_fc')}${kv('Hardware bypass risk',pill('warn','Unverified'))}${kv('Queue drops','not exposed')}${kv('Latency under load','not measured')}${kv('Forwarding goal','software / hardware tested separately')}`)}
${frame('traffic visibility','read-only instrumentation','span-12 compact',`${kv('WAN','eth0.8')}${kv('Packet errors / drops','driver-dependent')}${kv('Per-client accounting','disabled unless offload-aware')}${kv('Graphs','Dashboard → interface selector')}<div class="form-actions">${btn('Open dashboard','goto-dashboard')}</div>`)}</div>`;}
function hardwarePage(){const v=window.management.state||{},ct=v.conntrack||{};return `<div class="admin-grid">${frame('Realtek rtk_fc','Runtime mode','span-6 tall',`${kv('Module mode',esc(v.offload?.mode??'unavailable'))}${form('accelerator',sel('mode','Acceleration mode',[[0,'0 · Disable acceleration / trap to stack'],[1,'1 · Hardware + software acceleration'],[2,'2 · Software acceleration only'],[3,'3 · Hardware acceleration only'],[4,'4 · Redirect all packets to CPU']],configurations.get(configKey('accelerator','router'))?.config?.mode??v.offload?.mode??4))}${kv('Safe invalidation',pill('warn','not verified'))}${kv('Policy-sensitive changes','quiesce to CPU before apply')}${kv('Flow-cache table','no verified counter adapter')}`)}${frame('conntrack / netfilter','kernel counters','span-6 tall',`<div class="two-metrics">${stat('Count',esc(ct.count??'n/a'),'live')}${stat('Maximum',esc(ct.maximum??'n/a'),'configured limit')}${stat('Pressure',ct.maximum?((ct.count||0)/ct.maximum*100).toFixed(1)+'%':'n/a','current occupancy')}</div>`)}${frame('switch and physical mapping','netdev observations','span-12 medium',portTable())}</div>`;}
function portTable(){const items=(window.management.snapshot?.interfaces||[]).filter(x=>/^lan[1-4]$/.test(x.id)||x.id==='wan');return `<div class="table-wrap"><table class="data-table"><thead><tr><th>JACK</th><th>SWITCH PORT</th><th>NETDEV</th><th>OBSERVED</th><th>ISSUE</th></tr></thead><tbody>${items.map(x=>`<tr><td>${esc(x.id.toUpperCase())}</td><td>unverified</td><td>${esc(x.name)}</td><td>${x.carrier?'carrier up':'carrier down'}</td><td>Physical mapping requires verification</td></tr>`).join('')}</tbody></table></div>`;}
function administrationPage(){return submenu('administration')+({access:accessPage,shell:shellPage,services:servicesPage,leds:ledsPage,system:systemPage}[sub.administration]());}
function accessPage(){return `<div class="admin-grid">${frame('authentication / authd','15-minute absolute browser session','span-6 tall',`${kv('Password KDF','Argon2id v1.3')}${kv('Reference profile','19 MiB / t2 / p1')}${kv('Hash admission','1 active + 1 queued')}${kv('Web session',sessionValid?pill('on',fmtTime(remainingSession())+' remaining'):pill('off','expired'))}${kv('Session renewal','none / absolute expiry')}${kv('SSH leases',String(model.sshLeases.length)+' active')}<div class="form-actions">${btn('Reset session','session-renewal')} ${btn('Log out','demo-logout','','negative')}</div>`)}
${frame('SSH / time-limited access','LAN only · IPv6/WAN closed','span-6 tall',form('ssh-lease',inp('publicKey','New public key (optional)','','text','maxlength=1024 autocomplete=off')+sel('leaseDuration','SSH lease lifetime',[['5','5 minutes'],['15','15 minutes'],['30','30 minutes'],['60','60 minutes']],'15')+inp('keyFingerprint','SSH public-key fingerprint','','text','required maxlength="160"')+sel('leaseUser','SSH identity',[['admin','admin (non-root)']],'admin'))+`<p class="cmd-note">Key-only leases are managed separately from the existing console and SSH access.</p>`)}
${frame('active SSH leases','revocable / fail closed','span-12 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>USER</th><th>KEY FINGERPRINT</th><th>LEASE EXPIRY</th><th>STATE</th><th>CONTROL</th></tr></thead><tbody>${model.sshLeases.length?model.sshLeases.map(l=>`<tr><td>${esc(l.user)} / ${esc(l.port)}</td><td>${esc(l.fingerprint)}</td><td class="yellow" data-lease-expiry="${l.id}">${fmtTime(Math.max(0,Math.ceil((l.until-Date.now())/1000)))}</td><td>${pill('on','allowed')}</td><td>${btn('Revoke','lease-revoke',l.id,'negative')}</td></tr>`).join(''):'<tr><td colspan="5" class="dim">No SSH leases active</td></tr>'}</tbody></table></div>`)}
${frame('management exposure','LAN only','span-12 compact',`${kv('Web administration','LAN HTTPS only')}${kv('SSH leases','key-only LAN ports 2230–2233')}${kv('SSH root password','Dev only')}${kv('WAN/IPv6 SSH listener','not verified by this API')}${kv('WebShell',model.administration.webshellEnabled?'Enabled':'Disabled')}`)}</div>`;}
function shellPage(){return `<div class="admin-grid">${frame('WebShell / unprivileged PTY',shellOpen?pill('on','attached'):pill('off','offline'),'span-8 tall',`<div class="terminal-frame"><div class="term-status"><span>UID 2104 / no sudo / bounded PTY</span><span>${shellOpen?'ATTACHED':'DISCONNECTED'}</span></div><div class="term-output" id="termOutput" aria-live="polite">${shellHistory.map(s=>`<div>${esc(s)}</div>`).join('')}</div><form id="terminalForm" class="terminal-entry"><span class="t-user">termd@router:~$</span><input id="shellInput" autocomplete="off" spellcheck="false" ${!shellOpen?'disabled placeholder="WebShell unavailable"':''}></form></div>`)}
${frame('WebShell / controls','Disabled by default','span-4 tall',`${kv('Enabled',model.administration.webshellEnabled?pill('on','yes'):pill('off','no'))}${kv('Role','unprivileged UID 2104')}${kv('Time bound','web session expiry')}${kv('Root escalation',pill('off','not exposed'))}${kv('Backend','supervised isolated PTY')}<div class="form-actions">${btn(model.administration.webshellEnabled?'Disable WebShell':'Enable WebShell','shell-toggle','',model.administration.webshellEnabled?'negative':'')}${btn(shellOpen?'Disconnect':'Open shell','shell-connect')}${btn('Clear','shell-clear')}</div>`)}
</div>`;}
function servicesPage(){return `<div class="admin-grid">${frame('management / networking services','Native C services','span-12 tall',`<div class="table-wrap"><table class="data-table"><thead><tr><th>DAEMON</th><th>PURPOSE</th><th>STATE</th><th>PSS</th><th>CONTROL</th></tr></thead><tbody>${model.services.map(s=>`<tr><td>${esc(s.name)}</td><td>${esc(s.purpose)}</td><td>${pill(s.status==='running'?'on':s.status==='on-demand'?'warn':'off',s.status)}</td><td>${esc(s.pss)} MiB</td><td>${s.protected?'<span class="dim">protected</span>':`${btn(s.enabled?'Stop':'Start','service-toggle',s.name)}`}</td></tr>`).join('')}</tbody></table></div><p class="cmd-note">PSS unavailable is shown as n/a; no estimates are invented.</p>`)}
${frame('resource budget','hard 20 MiB / goal 15 MiB','span-6 medium',`${kv('Hard PSS limit','20 MiB')}${kv('Optimization target','15 MiB')}${kv('KDF working allocation','tracked separately')}${kv('Service activation','mgmtd listener')}${kv('Authentication worker','1 active / 1 pending')}`)}
${frame('service lifecycle','safe supervision','span-6 medium',`${kv('Listener','always resident')}${kv('Idle workers','on demand as needed')}${kv('Active transactions','protected from shutdown')}${kv('Rollback timer','mgmtd / 90 seconds')}${kv('Boot recovery','last-known-good if unconfirmed')}`)}</div>`;}
function ledsPage(){const a=model.administration;return `<div class="admin-grid">${frame('GPIO daemon / status patterns','kernel triggers · Config','span-6 tall',form('leds',sel('ledMode','LED behavior',[['normal','Normal status'],['dark','All noncritical LEDs dark'],['identify','Identify this device'],['breathing','Breathing (only if supported)']],a.ledMode)+sel('buttonMode','Former WPS button action',[['disabled','Disabled'],['leds','Toggle LEDs'],['wifi','Toggle Wi-Fi radios']],a.buttonMode))+`<p class="cmd-note">/etc/phoebus/gpio.conf</p>`)}
${frame('board mappings / validation','stock vs BSP differences','span-6 tall',`${kv('Power LED','GPIO0 · stock mapping')}${kv('2.4 GHz LED','GPIO1 · stock mapping')}${kv('5 GHz LED','GPIO25 · stock mapping')}${kv('LAN LED','GPIO16 · stock mapping')}${kv('Internet LEDs','GPIO12 / GPIO34 · stock mapping')}${kv('Former WPS button','GPIO3 · verify actual board')}${kv('Reset button','GPIO2 · protected')}`)}
${frame('daemon safety','small fixed runtime','span-12 compact',`${kv('Pattern configuration','root-owned / strict parser')}${kv('Hardware outputs','allowlisted pins')}${kv('Request boundary','length-checked, authorized typed commands')}${kv('Default service mode','kernel event triggers')}${kv('Boot power indicator','must remain consistent with state')}`)}</div>`;}
function systemPage(){const a=model.administration;return `<div class="admin-grid">${frame('system / identity','RTL9607C · BSP-7','span-6 tall',form('system',inp('hostname','Hostname',a.hostname,'text','required maxlength="63"')+inp('ntpHost','NTP upstream',a.ntpHost,'text','required')+chk('ntp','Enable time synchronization',a.ntp)+sel('timezone','Timezone',[['UTC','UTC'],['Asia/Kolkata','Asia/Kolkata'],['Europe/London','Europe/London']],a.timezone)))}
${frame('firmware / storage','verify before flashing','span-6 tall',`${kv('SoC','Realtek RTL9607C')}${kv('RAM','256 MiB physical')}${kv('NAND','128 MiB')}${kv('Kernel target','7.3 / BSP-7')}${kv('Root filesystem','read-only by default (design)')}${kv('Firmware updating','gated pending verified recovery')}<p class="cmd-note">Firmware update unavailable</p>`)}
${frame('configuration backup / recovery','unavailable without adapter','span-6 medium',`<p class="section-desc">Redacted export. No secrets.</p><div class="form-actions">${btn('Export config','backup')}${btn('Restore preview','restore-open')}${btn('Reboot preview','reboot-demo','','negative')}</div>`)}
${frame('recovery invariants','Rollback','span-6 medium',`${kv('Last-known-good','private RAM snapshot')}${kv('Confirmation','90-second deadline')}${kv('Power loss','image defaults restored')}${kv('configd crash','mgmtd recovery')}${kv('Management interface','never exposes raw root shell')}`)}</div>`;}
function diagnosticsPage(){return submenu('diagnostics')+({tools:toolsPage,ports:portsPage,pon:ponPage,logs:logsPage}[sub.diagnostics]());}
function toolsPage(){return `<div class="admin-grid">${frame('bounded diagnostics','Bounded','span-6 tall',form('diagnostic',sel('tool','Utility',[['ping','Ping'],['traceroute','Traceroute'],['dns','DNS lookup'],['route','Route lookup']], 'ping')+inp('target','Hostname / IP','1.1.1.1','text','required maxlength="253" pattern="[A-Za-z0-9._:-]+"'),'Run')+`<div class="diagnostic-console" id="diagOutput">${esc(diagnosticOutput)}</div>`)}
${frame('diagnostic constraints','Limits','span-6 tall',`${kv('Ping','2 packets')}${kv('Traceroute','5 hops')}${kv('Time bound','1.8 seconds')}${kv('Output cap','4 KiB')}${kv('Expensive jobs','one concurrent')}${kv('Shell interpolation','forbidden')}`)}
${frame('policy verification','Isolation tests','span-12 compact',`<p class="section-desc">Verify VLAN, IPv4/IPv6, DNS and offload isolation.</p>${btn('Inspect network rules','goto-rules','camera')} ${btn('Inspect switch ports','goto-ports')}`)}</div>`;}
function portsPage(){return `<div class="admin-grid">${frame('Ethernet / PHY inspector','Mapping unverified','span-12 tall',portTable())}${frame('link diagnostics','Read only','span-6 medium',`${kv('Carrier','netdev carrier observation')}${kv('Speed / duplex','standard provider where available')}${kv('Cable diagnostics','unverified; disabled')}`)}</div>`;}
function ponPage(){return `<div class="admin-grid">${frame('PON / optical diagnostics','Read only','span-6 medium',`${kv('PON registration','not available from current evidence')}${kv('RX optical power','n/a')}${kv('TX optical power','n/a')}${kv('Laser temperature','n/a')}${kv('Optical LOS','n/a')}${kv('Counters','n/a')}`)}${frame('platform support','Unsupported','span-6 medium',``)}</div>`;}
function logsPage(){return `<div class="admin-grid">${frame('event journal',`${logs.length} server journal entries`,'span-12 tall',`<div class="log-controls"><input class="tui-input" id="logSearch" placeholder="Filter events by text"><select class="tui-select" id="logLevel">${options([['all','All levels'],['INFO','INFO'],['WARN','WARN'],['ERROR','ERROR']],'all')}</select>${btn('Export text','logs-export')}${btn('Clear','logs-clear')}</div><div id="logResults" class="logs-view"></div>`)}</div>`;}
function refreshLogs(){const box=$('logResults');if(!box)return;const text=($('logSearch')?.value||'').toLowerCase(),level=$('logLevel')?.value||'all';box.innerHTML=logs.filter(x=>(level==='all'||x.level===level)&&[x.time,x.level,x.source,x.message].join(' ').toLowerCase().includes(text)).map(x=>`<div class="log-row"><span class="stamp">${esc(x.time)}</span><span class="${x.level==='WARN'?'warning':x.level==='ERROR'?'error':'teal'}">[${esc(x.level)}]</span><span class="tag">${esc(x.source)}</span><span>${esc(x.message)}</span></div>`).join('')||'<p class="cmd-note">Redacted journal adapter unavailable</p>';}
function labelDataCells(){
 for(const table of $('adminPage').querySelectorAll('table.data-table')){
  const headings=[...table.querySelectorAll('thead th')].map(th=>th.textContent.trim());
  for(const tr of table.querySelectorAll('tbody tr')){
   const cells=[...tr.children].filter(el=>el.tagName==='TD');
   if(cells.length===1&&cells[0].hasAttribute('colspan'))continue;
   cells.forEach((td,i)=>td.setAttribute('data-label',headings[i]||''));
  }
 }
}
// Native configuration state is read from configd. Browser models are views.
let navigationRevision = 0;
const configurations = new Map();
const configurationErrors = new Map();
let configTransaction = null;
let configSeen = 0;
let configTimer = null;
let configLoading = false;
let tailscaleTimer = null;
let terminalTimer = null;
function configKey(component, target = 'router') { return component + '/' + target; }
function clientById(id) { return model.clients.find(client => client.id === id); }
function clientTarget(id) { return clientById(id)?.mac || id; }
function hydrateConfig(component, target, config) {
  if (component === 'wifi' || component === 'zone') Object.assign(model.zones[target], config);
  else if (component === 'radio') Object.assign(model.radios[target], config);
  else if (['wan', 'dns', 'ipv6'].includes(component)) Object.assign(model.network, config);
  else if (component === 'routes') model.routes = config.rows || [];
  else if (component === 'forward') model.forwards = config.forwards || [];
  else if (component === 'sqm') Object.assign(model.sqm, config);
  else if (component === 'tailscale') Object.assign(model.tailscale, config);
  else if (component === 'system' || component === 'leds') Object.assign(model.administration, config);
  else if (component === 'terminal') model.administration.webshellEnabled=config.enabled;
  else if (component === 'wireguard' && target === 'all') {
    model.wireguard.profiles = config.profiles || [];
    Object.assign(model.wireguard, config.server || {});
    model.wireguard.peers = (config.peers || config.server?.peers || []).map(peer => ({...peer, id:peer.pubkey, handshake:peer.handshake || 'n/a'}));
  } else if (component === 'wireguard' && target === 'server') {
    Object.assign(model.wireguard,config);
    model.wireguard.peers=(config.peers||[]).map(peer=>({...peer,id:peer.pubkey,handshake:peer.handshake||'n/a'}));
  } else if (component === 'wireguard') {
    model.wireguard.profiles=model.wireguard.profiles.filter(profile=>profile.id!==target);
    if(config.address)model.wireguard.profiles.push(config);
  } else if (component === 'sshlease') {
    model.sshLeases = (config.leases || []).map(lease => ({...lease, until:Date.now() + (lease.remaining_ms ?? Math.max(0,(lease.expires_ms||0) - (window.management.snapshot?.uptime_seconds||0)*1000))}));
  } else if (component === 'services') {
    const entry={name:target,enabled:config.enabled,status:config.enabled?'enabled':'stopped',protected:false,purpose:{ntpd:'Time synchronization','kmsg-relay':'External kernel logging','gpio-daemon':'LED status daemon'}[target],pss:'n/a'};
    const current=model.services.find(item => item.name===target);
    if(current)Object.assign(current,entry);else model.services.push(entry);
  } else if (component === 'rules') {
    const client = model.clients.find(item => item.mac === target);
    const id = client?.id || target;
    model.rules = model.rules.filter(rule => rule.device !== id).concat((config.rules || []).map(rule => ({...rule, device:id, hits:rule.hits ?? 'n/a'})));
  } else if (component === 'device-route') {
    const client = model.clients.find(item => item.mac === target);
    model.deviceRoutes[client?.id || target] = config;
  } else if (component === 'deviceblock' || component === 'reserve') {
    const client = model.clients.find(item => item.mac === target);
    if (client) Object.assign(client, config);
  }
}
async function readConfig(component, target = 'router', revision = navigationRevision) {
  const result = await window.management.api('/settings/read', 'POST', {component, target});
  if (revision !== navigationRevision || !isAuthed()) throw new Error('Settings view changed');
  configurations.set(configKey(component, target), result);
  configurationErrors.delete(configKey(component,target));
  hydrateConfig(component, target, result.config);
  return result;
}
function pageConfigs() {
  if (page === 'wifi') return ZONE_ORDER.flatMap(zone => [['wifi',zone],['zone',zone]]);
  if (page === 'devices') {
    const visible = filteredDevices();
    const selected = visible.find(client => client.id === currentDevice) || visible[0];
    return selected ? ['deviceblock','reserve','device-route'].map(component => [component,selected.mac]) : [];
  }
  if (page === 'network') {
    const sections = {
      zones:ZONE_ORDER.flatMap(zone => [['zone',zone],['wifi',zone]]), wan:[['wan','router'],...ZONE_ORDER.map(zone=>['zone',zone])],
      dns:[['dns','router'],...ZONE_ORDER.map(zone => ['zone',zone])],
      firewall:[['forward','router']], policies:model.clients.map(client => ['rules',client.mac]),
      wireless:[['radio','r24'],['radio','r5'],...ZONE_ORDER.flatMap(zone=>[['wifi',zone],['zone',zone]])], routing:[['routes','router'],['ipv6','router']],
      wireguard:[...['server','wg-ui0','wg-ui1','wg-ui2','wg-ui3'].map(target=>['wireguard',target]),...model.clients.map(client => ['device-route',client.mac])],
      tailscale:[['tailscale','router']], sqm:[['sqm','router']], hardware:[['accelerator','router']]
    };
    return sections[sub.network] || [];
  }
  if (page === 'administration') return ({access:[['sshlease','all'],['terminal','router']],shell:[['terminal','router']],services:[['services','ntpd'],['services','kmsg-relay'],['services','gpio-daemon']],leds:[['leds','router']],system:[['system','router']]})[sub.administration] || [];
  return [];
}
function refreshAdmin() {
  if (page === 'dashboard' || globalModal || inlineDirty) return;
  // Replacing a focused form destroys native menus and in-progress edits.
  if ($('adminPage').contains(document.activeElement) &&
      document.activeElement.matches('input, select, textarea')) {
    gateControls();
    return;
  }
  render();
}
async function loadConfigs() {
  if (configLoading || !isAuthed()) return;
  configLoading = true;
  const revision = navigationRevision;
  try {
    const requests = pageConfigs();
    // Bound concurrent requests so the supervisor can still serve auth and telemetry.
    for (let offset = 0; offset < requests.length; offset += 2) {
      if (revision !== navigationRevision) break;
      await Promise.all(requests.slice(offset, offset + 2).map(async ([component,target]) => {
        try { await readConfig(component,target,revision); }
        catch (error) {
          if (revision === navigationRevision)
            configurationErrors.set(configKey(component,target),error.message);
        }
      }));
    }
    if (revision === navigationRevision && page === 'network' && sub.network === 'tailscale') await refreshTailscale();
  } finally {
    configLoading = false;
    if (revision === navigationRevision) refreshAdmin();
    else loadConfigs();
  }
}
function formAdapter(type, values) {
  if (type.startsWith('wifi:')) return ['wifi',type.split(':')[1],{...values,clientIsolation:type==='wifi:home'?(values.clientIsolation??false):true}];
  if (type.startsWith('zone:')) return ['zone',type.split(':')[1],values];
  if (type.startsWith('radio:')) {const target=type.split(':')[1],params={...values,power:model.radios[target].powerAvailable===false?'unchanged':values.power};if(params.power!=='custom')delete params.txpowerPercent;return ['radio',target,params];}
  if (type === 'wg') return ['wireguard','server',{action:'configure',...values,port:Number(values.port)}];
  if (type === 'wg-peer-add') return ['wireguard','server',{action:'peer-add',...values}];
  if (type === 'ssh-lease') {
    const slot=['ssh-lease0','ssh-lease1','ssh-lease2','ssh-lease3'].find(id => !model.sshLeases.some(lease => lease.id===id));
    return ['sshlease',slot || 'ssh-lease0',{action:'create',...values,leaseDuration:Number(values.leaseDuration)}];
  }
  if (type === 'vpn-route') {
    const {device,...params} = values;
    return ['device-route',clientTarget(device),params];
  }
  if (type === 'ts-device-route') return ['device-route',clientTarget(values.lanDevice),{via:'tailscale',mode:'all',exitNode:model.tailscale.peers.find(peer => peer.id === values.peerId)?.ipv4 || '',failClosed:values.failClosed}];
  if (type === 'tailscale') return ['tailscale','router',{...values,allowLanAccess:values.exitNode?true:values.allowLanAccess}];
  if (type === 'wan') return ['wan','router',{...values,wanMtu:Number(values.wanMtu),wanAddress:values.wanMode==='static'?values.wanAddress:'',wanGateway:values.wanMode==='static'?values.wanGateway:''}];
  if (type === 'ipv6') return ['ipv6','router',{...values,wanAddress6:values.ipv6Mode==='static'?values.wanAddress6:'',wanGateway6:values.ipv6Mode==='static'?values.wanGateway6:''}];
  if (type === 'accelerator') return ['accelerator','router',{mode:Number(values.mode)}];
  if (type === 'sqm') return ['sqm','router',{...values,down:Number(values.down),up:Number(values.up)}];
  if (['dns','ipv6','leds','system','tailscale'].includes(type)) return [type,'router',values];
  return null;
}
async function reviewConfig(component, target, params, displayedRevision) {
  if (!isAuthed()) return;
  try {
    const current = await readConfig(component,target);
    if (displayedRevision && current.revision !== displayedRevision) {
      inlineDirty = false;
      closeModal();
      refreshAdmin();
      toast('Settings changed. Review the current values before applying your edit.');
      return;
    }
    pending = {component,target,revision:current.revision,idempotency_key:crypto.randomUUID(),params};
    const publicValues = Object.fromEntries(Object.entries(params).map(([key,value]) => [key,/password|private|config|publicKey/i.test(key) ? (value ? '[supplied]' : '[unchanged]') : value]));
    openModal('REVIEW / ' + component.toUpperCase(), `<pre class="broker-preview">${esc(JSON.stringify(publicValues,null,2))}</pre><div class="review-warning">${persistentMode()?'Confirmed changes survive reboot.':'Changes are temporary until reboot.'} The router validates and applies this change. Confirm within 90 seconds after a successful apply, or the supervisor restores the previous configuration. Forwarding-policy changes use the CPU path while configured.</div><div class="form-actions">${btn('Cancel','cancel')}${btn('Apply change','config-apply','','primary')}</div>`);
  } catch (error) { toast('Configuration unavailable. ' + error.message); }
}
function showConfigTransaction() {
  if (!configTransaction) return;
  confirming = {remote:true};
  const left = Math.max(0, Math.ceil((configTransaction.remaining_ms - (performance.now()-configSeen))/1000));
  openModal('CONFIGURATION / SERVER TRANSACTION', `<p class="section-desc">${esc(configTransaction.state.replaceAll('_',' '))}</p><div class="confirm-time" id="confirmClock">${configTransaction.state === 'pending_confirmation' ? fmtTime(left) : '…'}</div><div class="review-warning">The router owns the rollback deadline. Reconnect and sign in at the configured LAN address if needed, then confirm. Unconfirmed changes revert after reboot. Confirmed changes are retained on persistent installations.</div><div class="form-actions">${btn('Rollback','config-revert','','negative')}${btn('Confirm change','config-confirm','','primary')}</div>`);
  for (const button of document.querySelectorAll('[data-act="config-confirm"],[data-act="config-revert"]')) button.disabled = configTransaction.state !== 'pending_confirmation';
}
async function applyConfig() {
  if (!pending) return;
  const request = pending;
  closeModal();
  try {
    configTransaction = await window.management.api('/settings/apply','POST',request);
    configSeen = performance.now();
  } catch (error) { toast('Apply response. ' + error.message); }
  // Password/profile text stays out of browser storage and transaction displays.
  request.params = null;
  pollConfig();
}
async function pollConfig() {
  clearTimeout(configTimer);
  if (!isAuthed()) return;
  try {
    configTransaction = await window.management.api('/settings/transaction');
    configSeen = performance.now();
    if (['applying','pending_confirmation','rolling_back'].includes(configTransaction.state)) {
      showConfigTransaction();
      configTimer = setTimeout(pollConfig,1500);
    } else {
      if (confirming?.remote) { confirming = null; closeModal(); }
      if (configTransaction.state === 'recovery_failed') {openModal('CONFIGURATION / RECOVERY',`<p class="section-desc">${esc(configTransaction.component+'/'+configTransaction.target)} recovery failed (${esc(configTransaction.failure||'rollback_failed')}). The previous configuration snapshot is retained.</p><div class="form-actions">${btn('Retry rollback','config-revert','','primary')}${btn('Close','cancel')}</div>`);return;}
      if(configTransaction.failure)persistentError({code:configTransaction.failure,path:configTransaction.component+'/'+configTransaction.target,requestId:configTransaction.transaction_id});
      if(configTransaction.state==='reverted')toast(configTransaction.failure?'Apply failed. The previous configuration was restored.':'Previous configuration restored.');
      if(configTransaction.state==='committed'||configTransaction.state==='reverted')
        recordObservation('Configuration',configTransaction.component+' · '+configTransaction.state);
      if(configTransaction.state==='committed')toast(configTransaction.persistent?'Configuration saved persistently.':'Configuration confirmed in RAM.');
      inlineDirty = false;
      navigationRevision++;
      configurations.clear();
      await loadConfigs();
    }
  } catch (error) { if (error.status !== 401) configTimer = setTimeout(pollConfig,2000); }
}
async function finishConfig(action) {
  if (!configTransaction?.transaction_id) return;
  try { await window.management.api('/settings/'+action,'POST',{transaction_id:configTransaction.transaction_id}); }
  catch (error) { toast(error.message); }
  pollConfig();
}
async function refreshTailscale() {
  const state = await window.management.api('/tailscale');
  Object.assign(model.tailscale,state);
  model.tailscale.peers=(state.peers||[]).map(peer=>({owner:'n/a',ipv6:'n/a',kernel:'n/a',version:'n/a',lastSeen:'n/a',path:'n/a',rtt:'n/a',tx:'n/a',rx:'n/a',routes:'n/a',...peer}));
  return state;
}
async function pairTailscale() {
  try {
    const state = await window.management.api('/tailscale/login','POST',{});
    Object.assign(model.tailscale,state);
  model.tailscale.peers=(state.peers||[]).map(peer=>({owner:'n/a',ipv6:'n/a',kernel:'n/a',version:'n/a',lastSeen:'n/a',path:'n/a',rtt:'n/a',tx:'n/a',rx:'n/a',routes:'n/a',...peer}));
    showPairing();
    clearTimeout(tailscaleTimer);
    tailscaleTimer = setTimeout(pollPairing,1000);
  } catch (error) {
    if((error.code||error.message)==='configuration_recovery_required'||(error.code||error.message)==='transaction_busy') {
      toast((error.code||error.message)==='configuration_recovery_required'?'Restore the previous configuration before starting Tailscale.':'Finish the current configuration transaction before starting Tailscale.');
      pollConfig();
    } else toast('Tailscale registration. '+error.message);
  }
}
function showPairing() {
  const state = model.tailscale;
  const url = state.auth_url;
  const valid = typeof url === 'string' && /^https:\/\/login\.tailscale\.com\/a\/[A-Za-z0-9/_-]+$/.test(url);
  openModal('TAILSCALE / REGISTRATION', `<p class="section-desc">${esc(state.state || 'Starting tailscaled')}</p>${valid ? `<div class="form-actions"><a class="tui-btn primary" href="${esc(url)}" target="_blank" rel="noopener noreferrer">Authorize this router</a></div>` : '<p class="cmd-note">Waiting for the registration link…</p>'}<p class="section-desc">${state.connected ? 'Registration complete.' : 'Approve the device in your Tailscale account.'} Device identity and keys use the configured persistent storage.</p>${btn('Close','cancel')}`);
}
async function pollPairing() {
  if (!isAuthed()) return;
  try {
    await refreshTailscale();
    if (globalModal && $('adminDialogTitle').textContent === 'TAILSCALE / REGISTRATION') showPairing();
    else { render(); return; }
    if (!model.tailscale.connected && model.tailscale.state !== 'start_failed') tailscaleTimer = setTimeout(pollPairing,1500);
  } catch (error) { toast(error.message); }
}
function cleanRules(device) {
  return model.rules.filter(rule => rule.device === device).map(({device,hits,...rule}) => rule);
}
async function saveRule(device, transform) {
  const target = clientTarget(device);
  const config = await readConfig('rules',target);
  reviewConfig('rules',target,{rules:transform(config.config.rules || [])});
}
function newRouteEditor() {
  openModal('NEW / STATIC ROUTE',form('route-add',inp('destination','Destination CIDR','','text','required')+inp('gateway','Next-hop IPv4','','text','required')+sel('iface','Interface',[['br0','Home bridge'],['wan','WAN'],...model.wireguard.profiles.map(profile => [profile.id,profile.name])],'br0')+inp('metric','Metric',50,'number','min="1" max="65535" required')));
}
async function terminalCall(operation, data = {}) {
  return window.management.api('/terminal/'+operation,'POST',data);
}
async function terminalPoll() {
  clearTimeout(terminalTimer);
  if (!shellOpen || !isAuthed()) return;
  try {
    const result = await terminalCall('read');
    if (result.data) {
      const bytes = Uint8Array.from(atob(result.data), character => character.charCodeAt(0));
      const text = new TextDecoder().decode(bytes).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'').replace(/[\x00-\x08\x0b-\x1f\x7f]/g,'');
      shellHistory.push(text);
      shellHistory = shellHistory.slice(-150);
      if (page === 'administration' && sub.administration === 'shell') {
        const output = $('termOutput');
        if (output) { output.textContent = shellHistory.join(''); output.scrollTop = output.scrollHeight; }
      }
    }
    if (result.open === false) { shellOpen = false; render(); return; }
  } catch (error) { shellOpen = false; toast(error.message); render(); return; }
  terminalTimer = setTimeout(terminalPoll,500);
}

const unsupportedActions = new Set(['restore-open','restore-preview','reboot-demo','session-renewal']);
function gateControls() {
  for (const button of document.querySelectorAll('[data-act]')) {
    button.disabled = unsupportedActions.has(button.dataset.act);
    if (['client-block','client-reserve'].includes(button.dataset.act)) {
      const component = button.dataset.act === 'client-block' ? 'deviceblock' : 'reserve';
      button.disabled = !configurations.has(configKey(component, clientTarget(button.dataset.id)));
    }
    if (button.disabled) button.title = button.dataset.act==='session-renewal'?'Sessions expire absolutely after 900 seconds':'This operation requires a verified recovery adapter.';
  }
  for(const button of document.querySelectorAll('[data-act="ts-copy-ip"],[data-act="ts-ping"]')){
    const peer=model.tailscale.peers.find(item=>item.id===button.dataset.id);
    button.disabled=!peer?.ipv4;
  }
  for (const element of document.querySelectorAll('form[data-form]')) {
    if(element.dataset.form.startsWith('radio:')){const radio=model.radios[element.dataset.form.split(':')[1]],power=element.querySelector('[name=power]'),custom=element.querySelector('[name=txpowerPercent]');if(power&&radio.powerAvailable===false){power.disabled=true;power.title='The running driver does not expose the TX power percentage MIB. Channel and width remain configurable.';}if(custom)custom.disabled=radio.powerAvailable===false;}
    if(element.dataset.form==='tailscale'){const exit=element.querySelector('[name=exitNode]');const lan=element.querySelector('[name=allowLanAccess]');if(exit?.value&&lan){lan.checked=true;lan.disabled=true;lan.title='Required to keep LAN administration reachable while using an exit node';}}
    if(element.dataset.form==='wifi:iot'){const isolation=element.querySelector('[name=clientIsolation]');if(isolation){isolation.checked=true;isolation.disabled=true;isolation.title='Mandatory isolation for this zone';}}
    const values = valForm(element);
    const adapter = formAdapter(element.dataset.form, values);
    const ready = element.dataset.form!=='ts-peer-admin' && (!adapter || (!configurationErrors.has(configKey(adapter[0],adapter[1])) && (configurations.has(configKey(adapter[0],adapter[1])) || configurations.has(configKey(adapter[0],'all')))));
    if (adapter && !element.dataset.configRevision) element.dataset.configRevision=configurations.get(configKey(adapter[0],adapter[1]))?.revision||'';
    for (const button of element.querySelectorAll('button[type=submit]')) {
      button.disabled = !ready || !isAuthed();
      button.title = ready ? 'Validate and review this configuration' : 'Waiting for the native configuration adapter';
    }
  }
}

function render(){if(page==='dashboard')return;const view=page+(sub[page]?':'+sub[page]:'');const sameView=$('adminPage').dataset.layout===view;const detailStates=sameView?new Map(Array.from($('adminPage').querySelectorAll('details'),item=>[item.id||item.className,item.open])):new Map();$('adminPage').dataset.layout=view;const content={wifi:wifiPage,devices:devicesPage,network:networkPage,administration:administrationPage,diagnostics:diagnosticsPage}[page]?.();if(!content)return;const failed=pageConfigs().filter(([component,target])=>configurationErrors.has(configKey(component,target)));const warning=failed.length?'<div class="review-warning" role="alert">Configuration reads failed. '+failed.map(([component,target])=>esc(component+'/'+target+' — '+configurationErrors.get(configKey(component,target)))).join('; ')+' '+btn('Retry configuration','config-reload')+'</div>':'';$('adminPage').innerHTML=warning+content;labelDataCells();gateControls();for(const detail of $('adminPage').querySelectorAll('details')){const key=detail.id||detail.className;if(detailStates.has(key))detail.open=detailStates.get(key);}if(!sameView&&matchMedia('(max-width:740px)').matches){$('adminPage').querySelectorAll('.vpn-route-history').forEach(d=>d.open=false);}const st=$('adminPage').querySelector('.section-tabs');if(st){const a=st.querySelector('.section-tab.active');if(a){const ax=a.offsetLeft-st.offsetLeft;st.scrollLeft=Math.max(0,ax-(st.clientWidth-a.offsetWidth)/2);}}if(page==='network'&&sub.network==='tailscale')refreshTailSearch();if(page==='diagnostics'&&sub.diagnostics==='logs')refreshLogs();if(page==='administration'&&sub.administration==='shell'&&shellOpen){const out=$('termOutput');if(out)out.scrollTop=out.scrollHeight;}}
function openMenu(){openModal('PHOEBUS / MENU',`<div class="menu-grid">${tabs.map(([id,key,label,description])=>`<button class="menu-target" data-ui-nav="${id}"><strong>[${key}]</strong> ${esc(label)}<small>${esc(description)}</small></button>`).join('')}</div>`);}
function handleAction(action,id) {
  const run = promise => Promise.resolve(promise).catch(error => toast(error.message));
  switch (action) {
    case 'cancel': closeModal(); break;
    case 'config-reload': inlineDirty=false;run(loadConfigs());break;
    case 'config-apply': run(applyConfig()); break;
    case 'config-confirm': run(finishConfig('confirm')); break;
    case 'config-revert': run(finishConfig('revert')); break;
    case 'wifi-edit': wifiEditor(id); break;
    case 'zone-network': setSub('network','zones'); break;
    case 'zone-devices': deviceZone=id; deviceSearch=''; setPage('devices'); break;
    case 'network-radio': setSub('network','wireless'); break;
    case 'edit-zone': zoneEditor(id); break;
    case 'goto-dashboard': setPage('dashboard'); break;
    case 'goto-ports': setSub('diagnostics','ports'); break;
    case 'goto-network-hardware': setSub('network','hardware'); break;
    case 'goto-rules': case 'device-policy': policyDevice=id; setSub('network','policies'); break;
    case 'device-vpn': policyDevice=id; setSub('network','wireguard'); break;
    case 'tailscale-routes': setSub('network','wireguard'); break;
    case 'select-device': currentDevice=id; setPage('devices'); break;
    case 'tailscale-pair': run(pairTailscale()); break;
    case 'ts-select-peer': tsSelected=id; render(); break;
    case 'ts-toggle-settings': if ($('tsSettings')) $('tsSettings').open=!$('tsSettings').open; break;
    case 'ts-copy-ip': {
      const peer=model.tailscale.peers.find(item => item.id===id);
      if (peer?.ipv4) run(navigator.clipboard.writeText(peer.ipv4).then(() => toast('IPv4 copied.')));
      break;
    }
    case 'ts-admin':
      openModal('TAILSCALE / ADMINISTRATION',`<p class="section-desc">Manage account-wide devices and permissions in Tailscale.</p><a class="tui-btn" href="https://login.tailscale.com/admin/machines" target="_blank" rel="noopener noreferrer">Open Tailscale Admin</a>${btn('Close','cancel')}`);
      break;
    case 'ts-ping': {
      const peer=model.tailscale.peers.find(item => item.id===id);
      if (peer?.ipv4) run(runDiagnostic({tool:'ping',target:peer.ipv4}));
      break;
    }
    case 'wg-import':
      openModal('IMPORT / WIREGUARD',`<label class="field-label" for="wgProfileFile">WireGuard .conf</label><input class="tui-input" id="wgProfileFile" type="file" accept=".conf,.txt,text/plain"><p class="cmd-note">Profile limit 8 KiB. Import stores the profile disabled. Enable it separately after review. Keys are stored privately in router RAM.</p>${btn('Review profile','wg-profile-parse')}`);
      break;
    case 'wg-profile-parse': {
      const file=$('wgProfileFile')?.files?.[0];
      const slot=['wg-ui0','wg-ui1','wg-ui2','wg-ui3'].find(name => !model.wireguard.profiles.some(profile => profile.id===name));
      if (!file || !file.size || file.size>8192 || !slot) return toast('Choose a profile up to 8 KiB and an available profile slot.');
      run(file.text().then(config => reviewConfig('wireguard',slot,{action:'import',name:file.name.replace(/\.conf$/i,'').slice(0,48),config,enabled:false})));
      break;
    }
    case 'wg-profile-remove': run(reviewConfig('wireguard',id,{action:'remove'})); break;
    case 'wg-profile-toggle': {
      const profile=model.wireguard.profiles.find(item => item.id===id);
      if (profile) run(reviewConfig('wireguard',id,{action:'toggle',enabled:!profile.enabled}));
      break;
    }
    case 'wg-peer-add':
      openModal('NEW / WIREGUARD PEER',form('wg-peer-add',inp('name','Peer name','','text','required maxlength="48"')+inp('allowed','AllowedIPs / CIDR','','text','required')+inp('pubkey','Public key','','text','required maxlength="44"')));
      break;
    case 'wg-peer-delete': run(reviewConfig('wireguard','server',{action:'peer-delete',pubkey:id})); break;
    case 'client-block': {
      const client=clientById(id);
      if (client) run(reviewConfig('deviceblock',client.mac,{blocked:!client.blocked}));
      break;
    }
    case 'client-reserve': {
      const client=clientById(id);
      if (client) run(reviewConfig('reserve',client.mac,{reserved:!client.reserved,ip:client.ip}));
      break;
    }
    case 'rule-add': ruleEditor(id || policyDevice); break;
    case 'rule-toggle': case 'rule-delete': {
      const rule=model.rules.find(item => String(item.id)===String(id));
      if (rule) run(saveRule(rule.device, rows => action==='rule-delete' ? rows.filter(item => String(item.id)!==String(id)) : rows.map(item => String(item.id)===String(id) ? {...item,enabled:!item.enabled} : item)));
      break;
    }
    case 'forward-add':
      openModal('NEW / PORT FORWARD',form('forward-add',inp('name','Name','','text','required maxlength="48"')+sel('protocol','Protocol',[['tcp','TCP'],['udp','UDP']],'tcp')+inp('external','WAN port',443,'number','min="1" max="65535" required')+inp('internalIp','Internal IPv4','','text','required')+inp('internalPort','Internal port',443,'number','min="1" max="65535" required')));
      break;
    case 'forward-toggle': case 'forward-delete':
      run(readConfig('forward').then(current => reviewConfig('forward','router',{forwards:current.config.forwards.flatMap(item => String(item.id)!==String(id) ? [item] : action==='forward-delete' ? [] : [{...item,enabled:!item.enabled}])})));
      break;
    case 'route-add': newRouteEditor(); break;
    case 'route-delete': run(readConfig('routes').then(current => reviewConfig('routes','router',{rows:current.config.rows.filter(item => String(item.id)!==String(id))}))); break;
    case 'lease-revoke': run(reviewConfig('sshlease',id,{action:'revoke'})); break;
    case 'shell-toggle': run(reviewConfig('terminal','router',{enabled:!model.administration.webshellEnabled})); break;
    case 'shell-connect':
      if (shellOpen) run(terminalCall('close').then(() => {shellOpen=false; clearTimeout(terminalTimer); render();}));
      else run(terminalCall('open').then(() => {shellOpen=true; shellHistory=[]; render(); terminalPoll();}));
      break;
    case 'shell-clear': shellHistory=[]; render(); break;
    case 'service-toggle': {
      const service=model.services.find(item => item.name===id);
      if (service && !service.protected) run(reviewConfig('services',id,{enabled:!service.enabled}));
      break;
    }
    case 'backup': {
      const config=Object.fromEntries([...configurations.entries()].map(([key,value]) => [key,value.config]));
      const url=URL.createObjectURL(new Blob([JSON.stringify({format:'router-redacted-observation-v1',config},null,2)],{type:'application/json'}));
      const link=document.createElement('a'); link.href=url; link.download='router-redacted-config.json'; link.click(); setTimeout(() => URL.revokeObjectURL(url),3000);
      toast('Exported the configuration sections read during this session. Credentials are excluded.');
      break;
    }
    case 'logs-export': {
      const url=URL.createObjectURL(new Blob([logs.map(item => `${item.time} [${item.level}] ${item.source} ${item.message}`).join('\n')],{type:'text/plain'}));
      const link=document.createElement('a'); link.href=url; link.download='router-events.txt'; link.click(); setTimeout(() => URL.revokeObjectURL(url),3000); break;
    }
    case 'logs-clear': logs=[]; refreshLogs(); break;
    case 'demo-logout': window.management.logout(); break;
    case 'wifi-confirm': finishWifi('confirm'); break;
    case 'wifi-revert': finishWifi('revert'); break;
    default: toast('This operation requires a verified platform adapter.');
  }
}
async function runDiagnostic(values) {
  try {
    const result=await window.management.api('/diagnostic','POST',values);
    diagnosticOutput=(result.output||'')+(result.completed?'':'\nDiagnostic stopped at its time or output bound.');
    const output=$('diagOutput');
    if (output) output.textContent=diagnosticOutput;
    else openModal('DIAGNOSTIC / RESULT',`<pre class="broker-preview">${esc(result.output || '')}</pre>${btn('Close','cancel')}`);
  } catch (error) { toast(error.message); }
}
async function handleForm(element) {
  const type=element.dataset.form;
  const values=valForm(element);
  try {
    if (type==='diagnostic') return runDiagnostic(values);
    if (type==='rule-add') {
      const {device,...rule}=values;
      rule.id=String(Date.now()); rule.enabled=true;
      return saveRule(device,rows => [...rows,rule]);
    }
    if (type==='forward-add') {
      const current=await readConfig('forward');
      return reviewConfig('forward','router',{forwards:[...current.config.forwards,{...values,id:String(Date.now()),external:Number(values.external),internalPort:Number(values.internalPort),enabled:true}]});
    }
    if (type==='route-add') {
      if(values.iface==='wan')values.iface=window.management.snapshot?.interfaces?.find(item=>item.id==='wan')?.name || model.sqm.interface;
      const current=await readConfig('routes');
      return reviewConfig('routes','router',{rows:[...current.config.rows,{...values,id:String(Date.now()),metric:Number(values.metric)}]});
    }
    if(type.startsWith('zone:'))Object.assign(values,zoneParams(values));
    const adapter=formAdapter(type,values);
    if (!adapter) return toast('This form requires a verified platform adapter.');
    return reviewConfig(...adapter,element.dataset.configRevision);
  } catch (error) { toast(error.message); }
}
async function handleShell(command) {
  if (!shellOpen || !command) return;
  try {
    const bytes=new TextEncoder().encode(command+'\n');
    if (bytes.length>768) return toast('Command input exceeds the bounded terminal message.');
    await terminalCall('write',{data:btoa(String.fromCharCode(...bytes))});
    terminalPoll();
  } catch (error) { toast(error.message); }
}

function tick(){if(configTransaction?.state==='pending_confirmation'&&$('confirmClock'))$('confirmClock').textContent=fmtTime(Math.max(0,Math.ceil((configTransaction.remaining_ms-(performance.now()-configSeen))/1000)));if(wifiTransaction?.state==='pending_confirmation'&&$('confirmClock'))$('confirmClock').textContent=fmtTime(Math.max(0,Math.ceil((wifiTransaction.remaining_ms-(performance.now()-wifiSeen))/1000)));sessionValid=remainingSession()>0;const text=$('sessionCountdown');if(text){text.textContent=sessionValid?fmtTime(remainingSession()):'EXPIRED';text.className=sessionValid?'timer':'frozen';}}
let wifiTransaction=null,wifiTimer=null,wifiSeen=0;
async function submitWifi(){if(!pending)return;const request={...pending};closeModal();try{const result=await window.management.api('/wifi/ssid','POST',request);wifiTransaction=result;wifiSeen=performance.now();if(result.state==='idle'||result.state==='committed'||result.state==='reverted'){toast('SSIDs are already configured.');return;}openConfirm();}catch(e){if(e.status&&e.status<500){toast('SSID change rejected: '+e.message);if(e.status!==401)window.management.refresh();return;}toast('Apply response: '+e.message+'. Checking router transaction state.');}pollWifi();}
async function pollWifi(){if(wifiTimer)clearTimeout(wifiTimer);wifiTimer=null;if(!window.management.remaining())return;try{const result=await window.management.api('/wifi/transaction');wifiTransaction=result;wifiSeen=performance.now();if(['applying','pending_confirmation','rolling_back'].includes(result.state)){openConfirm();wifiTimer=setTimeout(pollWifi,1500);}else{confirming=null;closeModal();await window.management.refresh();render();toast(result.state==='committed'?(result.persistent?'SSID change saved persistently.':'SSID change confirmed in RAM.'):result.state==='reverted'?'Previous SSIDs restored.':result.state==='recovery_failed'?'Radio recovery failed; use SSH/console to inspect.':'No pending SSID change.');}}catch(e){if(e.status===401)return;wifiTimer=setTimeout(pollWifi,2000);}}
async function finishWifi(action){if(!wifiTransaction?.transaction_id)return;try{await window.management.api('/wifi/'+action,'POST',{transaction_id:wifiTransaction.transaction_id});}catch(e){toast('Transaction: '+e.message);}pollWifi();}
window.addEventListener('router:logout',()=>{if(wifiTimer)clearTimeout(wifiTimer);wifiTimer=null;wifiTransaction=null;confirming=null;});
// Delegated handlers keep every rebuilt page and modal interactive.
document.addEventListener('click',event=>{const subEl=event.target.closest('[data-sub]');if(subEl){const [group,id]=subEl.dataset.sub.split(':');setSub(group,id);return;}const navEl=event.target.closest('[data-ui-nav]');if(navEl){setPage(navEl.dataset.uiNav);return;}const action=event.target.closest('[data-act]');if(action){event.preventDefault();handleAction(action.dataset.act,action.dataset.id);}},true);
$('adminPage').addEventListener('change',event=>{if(event.target.closest('form[data-form]'))inlineDirty=true;if(event.target.name==='channel'){const f=event.target.closest('form[data-form^="radio:"]');if(f){const r=model.radios[f.dataset.form.split(':')[1]],w=f.querySelector('[name=width]'),previous=Number(w.value),widths=radioWidths(r,event.target.value);w.innerHTML=widths.map(n=>`<option value="${n}">${n} MHz</option>`).join('');if(widths.includes(previous))w.value=String(previous);}}const picker=event.target.closest('select[data-subpicker]');if(picker)setSub(picker.dataset.subpicker,picker.value);});
$('adminPage').addEventListener('keydown',event=>{const r=event.target.closest('.ts-machine-row');if(r&&(event.key==='Enter'||event.key===' ')){event.preventDefault();tsSelected=r.dataset.peer;render();refreshTailSearch();}});
$('adminPage').addEventListener('submit',event=>{const el=event.target;if(el.id==='terminalForm'){event.preventDefault();const input=$('shellInput');const v=input.value;input.value='';handleShell(v);return;}if(el.matches('form[data-form]')){event.preventDefault();handleForm(el);}});
$('adminOverlay').addEventListener('submit',event=>{if(event.target.matches('form[data-form]')){event.preventDefault();handleForm(event.target);}});
$('adminPage').addEventListener('input',event=>{if(event.target.name==='txpowerPercent'&&event.target.closest('form[data-form^="radio:"]'))event.target.closest('form').querySelector('[name=power]').value='custom';if(event.target.closest('form[data-form]'))inlineDirty=true;if(event.target.id==='deviceSearch'){deviceSearch=event.target.value;navigationRevision++;loadConfigs();const start=event.target.selectionStart;render();$('deviceSearch').focus();$('deviceSearch').setSelectionRange(start,start);}else if(event.target.id==='logSearch')refreshLogs();else if(event.target.id==='tsSearch'){tsSearch=event.target.value;refreshTailSearch();}});
$('adminPage').addEventListener('change',event=>{if(event.target.name==='power'&&event.target.closest('form[data-form^="radio:"]')){const form=event.target.closest('form'),radio=model.radios[form.dataset.form.split(':')[1]],preset={low:35,medium:70,high:100,unchanged:radio.txpowerPercent};if(preset[event.target.value])form.querySelector('[name=txpowerPercent]').value=preset[event.target.value];gateControls();}if(event.target.id==='device'&&page==='network'&&sub.network==='wireguard'){policyDevice=event.target.value;render();}else if(event.target.id==='deviceZone'){deviceZone=event.target.value;setPage('devices');}else if(event.target.id==='policyDevice'){policyDevice=event.target.value;render();}else if(event.target.id==='logLevel')refreshLogs();else if(event.target.id==='tsFilter'){tsFilter=event.target.value;refreshTailSearch();}});
$('adminDialogClose').addEventListener('click',()=>{if(confirming){openConfirm();toast('Confirm or roll back the pending change.');}else closeModal();});
$('adminOverlay').addEventListener('click',e=>{if(e.target===$('adminOverlay')&&!confirming)closeModal();});
$('backToTop').addEventListener('click',()=>{$('adminPage').scrollTo({top:0,behavior:'smooth'});});
$('monitorOptions').addEventListener('click',()=>{$('menuButton').dispatchEvent(new Event('monitor-options'));});
document.addEventListener('keydown',e=>{if(!isAuthed()||e.ctrlKey||e.metaKey||e.altKey)return;if(e.key==='Escape'&&!$('adminOverlay').hidden){e.preventDefault();e.stopImmediatePropagation();if(confirming){openConfirm();return;}closeModal();return;}if(!$('adminOverlay').hidden||!$('overlay').hidden)return;const t=document.activeElement?.tagName;if(['INPUT','SELECT','TEXTAREA'].includes(t)||document.activeElement?.isContentEditable)return;const key=e.key.toLowerCase();const chosen=tabs.find(x=>x[1]===key);if(chosen){e.preventDefault();e.stopImmediatePropagation();setPage(chosen[0]);}else if(key==='m'){e.preventDefault();e.stopImmediatePropagation();openMenu();}},true);
window.addEventListener('router:session',()=>{tick();if(!configTransaction)pollConfig();loadConfigs();});
window.addEventListener('router:state',event=>{
 const v=event.detail;if(v.wifi_edit&&['applying','pending_confirmation','rolling_back'].includes(v.wifi_edit.state)&&!wifiTimer&&!confirming)pollWifi();const home=model.zones.home;
 for(const [key,band] of [['band2','r24'],['band5','r5']]) {
   const r=v.wifi?.home?.[key];if(!r)continue;
   if(!configurations.has(configKey('wifi','home'))) {
     home[key]=r.carrier===true;
     home[key==='band2'?'ssid2':'ssid5']=r.ssid||'unavailable';
     if(r.security)home.security=r.security;
   }
   Object.assign(model.radios[band],{operatingChannel:r.channel??null,operatingWidth:r.width_mhz??null});
   if(!configurations.has(configKey('radio',band)))
     Object.assign(model.radios[band],{enabled:r.carrier===true,channel:r.channel??'unknown',width:r.width_mhz??'unknown'});
 }
 if(!configurations.has(configKey('wifi','home')))home.enabled=home.band2||home.band5;
 model.clients=(v.devices?.items||[]).map(c=>({...c,medium:c.medium||'link unknown',rx:'n/a',tx:'n/a',signal:null,blocked:model.clients.find(old=>old.mac===c.mac)?.blocked??false,reserved:model.clients.find(old=>old.mac===c.mac)?.reserved??false}));
 model.services=model.services.filter(service=>!service.protected).concat((v.services||[]).map(x=>({...x,purpose:{mgmtd:'Supervisor',authd:'Argon2id and sessions',webd:'HTTPS and API',statsd:'Read-only sampler',configd:'Configuration gate'}[x.name]||'Service',pss:x.pss_kib==null?'n/a':(x.pss_kib/1024).toFixed(2),protected:true})));
 if(page==='devices' && pageConfigs().some(([c,t])=>!configurations.has(configKey(c,t))))loadConfigs();
 $('managementStatus').textContent=v.persistent_storage?'PERSISTENT / CONFIGURATION':'RAM / CONFIGURATION';refreshAdmin();
});
window.addEventListener('router:snapshot',event=>{const v=event.detail,lan=v.interfaces?.find(x=>x.id==='lan'),wan=v.interfaces?.find(x=>x.id==='wan');if(lan?.ipv4_address)model.zones.home.gateway=lan.ipv4_address;if(wan&&!configurations.has(configKey('wan'))){model.network.wanAddress=wan.ipv4_address||'';model.network.wanMtu=wan.mtu??1500;}if(page==='network'&&['hardware','wan'].includes(sub.network))refreshAdmin();});
window.addEventListener('router:logout',()=>{clearTimeout(configTimer);clearTimeout(tailscaleTimer);clearTimeout(terminalTimer);configTransaction=null;configurations.clear();configurationErrors.clear();sessionValid=false;shellOpen=false;closeModal();logs=[];model.clients=[];model.services=[];model.tailscale.peers=[];model.wireguard.peers=[];model.sshLeases=[];setPage('dashboard');});
window.routerAdmin={openMenu,nav:setPage,sub:setSub};header();setPage('dashboard');setInterval(tick,1000);tick();
})();
