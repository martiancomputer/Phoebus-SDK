
(()=>{'use strict';
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtTime=s=>String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0');
const persistentMode=()=>window.management.state?.persistent_storage===true;
const ZONE_ORDER=['home','iot','guest'];
const model={zones:Object.fromEntries(ZONE_ORDER.map((k,i)=>[k,{name:['Home','IoT','Guest'][i],...{"vlan":"n/a","subnet":"n/a","gateway":"","dhcpStart":"","dhcpEnd":"","enabled":false,"ssid2":"unavailable","ssid5":"unavailable","band2":false,"band5":false,"security":"unknown","passConfigured":false,"clientIsolation":false,"internet":"unavailable","defaultOutbound":"unavailable"}}])),radios:Object.fromEntries(['r24','r5'].map(k=>[k,{"enabled":false,"channel":"unknown","width":"unknown","power":"unknown","bssid":"unavailable","clients":"n/a"}])),"clients":[],"rules":[],"forwards":[],"routes":[],"network":{"wanMode":"dhcp","wanVlan":"","wanAddress":"","wanGateway":"","wanMtu":1500,"dns1":"","dns2":"","forceIoTDns":false,"forceGuestDns":false,"ipv6":false,"ipv6Mode":"unknown","ra":false},"wireguard":{"enabled":false,"port":51820,"address":"","peers":[],"profiles":[]},"deviceRoutes":{},"tailscale":{"enabled":false,"connected":false,"node":"unavailable","tailnet":"unavailable","advertiseHome":false,"acceptRoutes":false,"exitNode":"","allowLanAccess":false,"peers":[]},"sqm":{"enabled":false,"algorithm":"cake","interface":"eth0.8","down":"","up":"","natAware":false},"administration":{"hostname":"","sshMode":"unmanaged","webshellEnabled":false,"ledMode":"normal","buttonMode":"disabled","ntp":false,"ntpHost":"","timezone":"unknown","managementLanOnly":true},"services":[],"sshLeases":[]};
let page='dashboard';
let inlineDirty=false;
let sub={network:'zones',administration:'access',diagnostics:'tools'};
let currentDevice='camera', deviceSearch='',deviceZone='all', policyDevice='camera';
let tsSelected='relay',tsSearch='',tsFilter='all';
let sessionValid=false,shellOpen=false,shellHistory=[];
let pending=null,confirming=null,globalModal=false;
let diagnosticOutput='Select a tool and target. Output appears here after the bounded diagnostic completes.';
const tabs=[['dashboard','d','Dashboard','System monitor'],['wifi','w','Wi-Fi','Wi-Fi zones'],['devices','c','Devices','Clients and rules'],['network','n','Network','Advanced network'],['administration','a','Administration','SSH, WebShell, services'],['diagnostics','x','Diagnostics','Tools and logs']];
const subtabs={
 network:[['zones','Zones / VLANs'],['wan','WAN / LAN'],['dns','DHCP / DNS'],['adguard','AdGuard Home'],['firewall','Firewall / NAT'],['policies','Device Rules'],['wireless','Radio Advanced'],['routing','Routes / IPv6'],['wireguard','WireGuard'],['ipsec','IPsec'],['tailscale','Tailscale'],['sqm','Traffic / SQM'],['performance','Performance'],['hardware','Switch / rtk_fc']],
 administration:[['access','Access / SSH'],['shell','WebShell'],['services','Services'],['leds','GPIO / LEDs'],['system','System / Backup']],
 diagnostics:[['tools','Tools'],['logs','Logs']]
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
const form=(id,html,label='Review change',actions='')=>`<form class="tui-form" data-form="${esc(id)}">${html}<div class="form-actions">${actions}<button class="tui-btn primary" type="submit">${esc(label)} →</button></div></form>`;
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
const observed = value => value===null||value===undefined||value===''?'Unavailable':esc(value);
const hardware = () => window.management.state?.system||{};
const readingMiB = value => Number.isFinite(value)?(value/1048576).toFixed(1)+' MiB':'Unavailable';
function zonePolicy(z){const x=model.zones[z];return configurations.has(configKey('zone',z))?(x.internet?'Internet enabled':'Internet disabled'):'Waiting for zone configuration';}
function policyOverview(){return '<p class="section-desc">Zones use default-deny routed boundaries. Reviewed client links grant explicit exceptions. Device blocks, destination rules and the zone Internet setting determine each client’s access.</p><div class="form-actions">'+btn('Inspect device rules','open-policies')+btn('Inspect client links','open-topology')+'</div>';}
function radioMode(id){const r=model.radios[id];return r.statusAvailable?[[r.ht,'802.11n'],[r.vht,'802.11ac'],[r.he,'802.11ax']].filter(x=>x[0]===1).map(x=>x[1]).join(' + ')||'AP PHY modes unavailable':'Reading AP PHY modes';}
function wifiPage(){const networks=ZONE_ORDER.map(z=>{const x=model.zones[z];return `<article class="zone-card zone-${z}"><div class="zone-heading"><div><span class="zone-kicker">${String(x.vlan).padStart(2,'0')} / VLAN ${x.vlan}</span><h3>${esc(x.name)} network</h3></div>${pill(x.enabled?'on':'off',x.enabled?'Enabled':'Disabled')}</div><p class="section-desc">${esc(zonePolicy(z))}</p><div class="band-grid"><div class="band"><div class="band-title">2.4 GHz <span class="${x.band2?'teal':'rose'}">${x.band2?'● on':'● off'}</span></div><strong>${esc(x.ssid2)}</strong><small>${esc(radioMode('r24'))}</small></div><div class="band"><div class="band-title">5 GHz <span class="${x.band5?'teal':'rose'}">${x.band5?'● on':'● off'}</span></div><strong>${esc(x.ssid5)}</strong><small>${esc(radioMode('r5'))}</small></div></div><div class="zone-summary">${kv('Security',x.security==='mixed'?'WPA2/WPA3 transition':x.security==='wpa3'?'WPA3-SAE':x.security==='wpa2'?'WPA2-AES':'unavailable')}${kv('VLAN','802.1Q VLAN '+x.vlan)}${kv('Client isolation',x.clientIsolation?'enabled':'disabled')}${kv('Internet policy',esc(zonePolicy(z)))}</div><div class="form-actions">${btn('Edit Wi-Fi','wifi-edit',z)} ${btn('View devices','zone-devices',z)} ${btn('VLAN / firewall','zone-network',z)}</div></article>`}).join('');return `<div class="admin-grid">${frame('Wi-Fi / isolated networks','native multi-BSSID configuration','span-12',`<div class="wifi-zones">${networks}</div>`)}
${frame('Network policy','Configured access','span-8 medium',policyOverview())}
${frame('wireless configuration','Radio status','span-4 medium',`${kv('Enabled BSS configurations',String(ZONE_ORDER.reduce((n,z)=>n+(model.zones[z].enabled?Number(model.zones[z].band2)+Number(model.zones[z].band5):0),0)))}${kv('Radios','2.4 GHz + 5 GHz')}${kv('Security','WPA2 / WPA3 only')}${kv('WPS',`<span class="teal">Absent</span>`)}${kv('Isolation','VLAN + firewall, not SSID naming')}<div class="form-actions">${btn('Radio diagnostics','network-radio')}</div>`)}
</div>`;}
function wifiEditor(z){const x={...model.zones[z]},edit=window.management.state?.wifi_edit;if(z==='home'&&edit?.available&&!configurations.has(configKey('wifi',z))){x.ssid2=edit.ssid2;x.ssid5=edit.ssid5;}const revision=configurations.get(configKey('wifi',z))?.revision||edit?.revision||'';openModal('EDIT / '+x.name.toUpperCase()+' WI-FI',form('wifi:'+z,chk('enabled','Network enabled',x.enabled)+inp('ssid2','2.4 GHz SSID',x.ssid2,'text','required maxlength="32"')+chk('band2','Enable 2.4 GHz BSS',x.band2)+inp('ssid5','5 GHz SSID',x.ssid5,'text','required maxlength="32"')+chk('band5','Enable 5 GHz BSS',x.band5)+sel('security','Encryption',[['wpa3','WPA3-SAE'],['mixed','WPA2/WPA3 transition'],['wpa2','WPA2-AES']],x.security)+(z==='guest'?'':chk('clientIsolation','Isolate clients within SSID',x.clientIsolation))+inp('newPassword','New passphrase (optional)','','password','minlength="8" maxlength="63" autocomplete="new-password" placeholder="Leave blank to keep existing"')+`<div class="review-warning">VLAN ${x.vlan} / ${esc(x.subnet)} is managed under Network. It cannot be disabled by renaming this SSID.</div>`,'Review Wi-Fi change').replace('<form ', '<form data-revision="'+esc(revision)+'" '));}
function observedIps(c){return [c.ip,c.alternateIp].filter(Boolean).join(' · ')}
function filteredDevices(){return model.clients.filter(c=>(deviceZone==='history'?c.current===false:c.current!==false&&(deviceZone==='all'||c.zone===deviceZone))&&[c.name,c.ip,c.alternateIp,c.mac,c.medium].join(' ').toLowerCase().includes(deviceSearch.toLowerCase()));}
function devicesPage(){if(!model.clients.length)return `<div class="admin-grid">${frame('device inventory','server observation','span-12 tall','<p class="cmd-note">No readable DHCP leases. Devices are not inferred from demonstration data.</p>')}</div>`;const visibleClients=filteredDevices();const selected=visibleClients.find(x=>x.id===currentDevice)||visibleClients[0];const rows=visibleClients.map(c=>`<tr class="${c===selected?'selected':''}" data-act="select-device" data-id="${esc(c.id)}"><td><button type="button" class="table-link" aria-pressed="${c===selected}">${esc(c.name)}</button><small class="dim"> ${esc(c.mac)}</small></td><td>${zoneBadge(c.zone)}</td><td class="cyan">${esc(observedIps(c))}</td><td>${esc(c.medium)}</td><td>${pill(c.status==='online'?'on':'off',c.status)}</td></tr>`).join('');const c=selected;const rules=model.rules.filter(r=>r.device===c?.id);const inventory=frame('device inventory',`${model.clients.filter(c=>c.current!==false).length} current · ${model.clients.filter(c=>c.current===false).length} cached identities`,'span-12 tall',`<div class="log-controls"><input class="tui-input" id="deviceSearch" placeholder="Search MAC, IP, hostname" value="${esc(deviceSearch)}"><select class="tui-select" id="deviceZone">${options([['all','All active networks'],['home','Home'],['iot','IoT'],['guest','Guest'],['history','Saved / cached identities']],deviceZone)}</select></div><div class="table-wrap"><table class="data-table"><thead><tr><th>DEVICE</th><th>ZONE</th><th>IPv4</th><th>CONNECTION</th><th>STATE</th></tr></thead><tbody>${rows||'<tr><td colspan="5" class="dim">No matching devices</td></tr>'}</tbody></table></div>`);if(!c)return `<div class="admin-grid">${inventory}</div>`;return `<div class="admin-grid">${inventory}
${frame('selected / '+c.name,zoneBadge(c.zone),'span-6 tall',`${kv('IPv4',esc(observedIps(c)))}${kv('MAC',esc(c.mac))}${kv('Medium',esc(c.medium))}${kv('Signal',esc(c.signal||'n/a'))}${kv('RX / TX',esc(c.rx)+' / '+esc(c.tx))}${kv('Reservation',configurations.has(configKey('reserve',c.mac))?(c.reserved?esc(c.reservedIp)+([c.ip,c.alternateIp].includes(c.reservedIp)?'':' · differs from observed IP'):'Dynamic address'):'Reading configuration')}${kv('Traffic state',c.current===true?'Connected':c.current===false?'Cached identity':'No active link observation')}<div class="form-actions">${btn(c.blocked?'Unblock':'Block device','client-block',c.id,c.blocked?'':'negative')}${btn(c.reserved?'Edit reservation':'Reserve IP','client-reserve',c.id)}</div>`)}
${frame('device policy',`${rules.length} device-specific rules`,'span-6 tall',`${kv('Device block',configurations.has(configKey('deviceblock',c.mac))?(c.blocked?'Blocked':'No device block'):'Reading configuration')}${kv('Zone Internet',esc(zonePolicy(c.zone)))}${kv('Cross-zone access','Explicit client links only')}${kv('Custom rules',String(rules.length))}${kv('Domain matching','DNS-backed IP sets')}${kv('VPN egress',esc(routeName(c.id)))}<div class="form-actions">${btn('Edit inbound / outbound','device-policy',c.id)} ${btn('VPN routing','device-vpn',c.id)} ${btn('Rules engine','goto-rules',c.id)}</div>`)}</div>`;}
function sectionPanel(content){return `<div class="page-stack">${content}</div>`;}
function networkPage(){const top=submenu('network');const body={zones:zonesPage,wan:wanPage,dns:dnsPage,adguard:adguardPage,firewall:firewallPage,policies:policiesPage,wireless:radioPage,routing:routingPage,wireguard:wireguardPage,ipsec:ipsecPage,tailscale:tailscalePage,sqm:sqmPage,performance:performancePage,hardware:hardwarePage}[sub.network]();return top+body;}
function zonesPage(){return `<div class="admin-grid"> ${frame('LAN / physical ports','live netdev observations','span-6 tall',`${kv('Bridge',esc(window.management.snapshot?.interfaces?.find(x=>x.id==='lan')?.name||'unavailable'))}${kv('Home VLAN',esc(model.zones.home.vlan))}${kv('IoT VLAN',esc(model.zones.iot.vlan))}${kv('Guest VLAN',esc(model.zones.guest.vlan))}${portTable()}`)}${frame('segmentation / 802.1Q','native bridge and policy configuration','span-12 medium',`<div class="mini-zone-grid">${ZONE_ORDER.map(z=>{const x=model.zones[z];return `<div class="mini-zone zone-${z}"><div class="zone-heading"><strong>${esc(x.name)}</strong>${zoneBadge(z)}</div>${kv('VLAN',String(x.vlan))}${kv('Subnet',esc(x.subnet))}${kv('Gateway',esc(x.gateway))}${kv('Wi-Fi BSS',[x.enabled&&x.band2?'2.4 GHz':'',x.enabled&&x.band5?'5 GHz':''].filter(Boolean).join(' + ')||'disabled')}${btn('Edit network zone','edit-zone',z)}</div>`}).join('')}</div>`)}
${frame('Cross-zone policy','Reviewed exceptions','span-8 medium',policyOverview())}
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

 ${frame('networking capabilities','Linux + vendor adapter','span-12 compact',`<div class="two-metrics">${stat('WAN interface',esc(wan),'observed interface')}${stat('Bridge',esc(bridge),'observed LAN bridge')}${stat('NAT','rtk_fc','offload must honor policy')}${stat('Rollback','System','confirmation settings')}</div>`)}</div>`;
}
async function editReservation(c){
 if(!c)return;
 const {config:r}=await readConfig('reserve',c.mac);
 const ip=r.reserved?r.ip:c.ip,remove=r.reserved?btn('Remove reservation','unreserve',c.mac,'negative'):'';
 openModal('DHCP / '+c.name,kv('MAC',esc(c.mac))+kv('Observed IPv4',esc(observedIps(c)))+
 (r.customAddress?form('reserve:'+c.mac,inp('ip','Reserved IPv4',ip,'text','required maxlength="15" pattern="[0-9.]{7,15}"')+
 '<p class="section-desc">Choose a free address in this subnet, inside or outside the pool. Renew DHCP on the device after confirming. Remove any manual address there.</p>','Review change',remove):
 (r.reserved?kv('Reserved IPv4',esc(ip))+remove:btn('Reserve current IP','map-reserve',c.mac))));
}
function dnsPage(){const n=model.network;return `<div class="admin-grid">${frame('local resolver / upstreams','DNS resolution service','span-6 tall',form('dns',inp('dns1','Primary upstream',n.dns1,'text','placeholder=Automatic')+inp('dns2','Secondary upstream',n.dns2,'text','placeholder=Automatic')+chk('forceIoTDns','Force IoT DNS through router',n.forceIoTDns)+chk('forceGuestDns','Force Guest DNS through router',n.forceGuestDns))+'')}
${frame('per-zone DHCP',pill('on','three separate scopes'),'span-6 tall',ZONE_ORDER.map(z=>{const x=model.zones[z];return `<div class="strip"><div><strong>${esc(x.name)}</strong><small class="dim"> · VLAN ${x.vlan}</small><div class="mono-small">${esc(x.dhcpStart)} - ${esc(x.dhcpEnd)}</div></div>${btn('Edit scope','edit-zone',z)}</div>`}).join(''))}
${frame('DHCP reservations','By device','span-12 medium',model.clients.length?
 sel('leaseDevice','Device',model.clients.map(c=>[c.id,[c.name,c.ip,c.mac].join(' · ')]),currentDevice)+
 '<div class="form-actions">'+btn('Set address','lease-edit')+'</div>':'No clients recorded')}
${frame('domain enforcement / limitations','DNS + IP rule enforcement','span-12 medium',`<div class="flow-steps"><div>Client identity + VLAN</div><span>→</span><div>Allowed domain lookup</div><span>→</span><div>TTL-bound address set</div><span>→</span><div>Outbound IP/port filter</div></div><p class="section-desc">Domain rules use DNS and IP sets, not URL paths.</p>${btn('Configure device destinations','goto-rules','camera')}`)}</div>`;}
function firewallPage(){return `<div class="admin-grid">${frame('forwarding policy','stateful / deny by default','span-6 tall',`${kv('WAN → LAN',pill('off','DROP'))}${kv('IoT → Home',pill('off','DROP'))}${kv('Guest → Home',pill('off','DROP'))}${kv('Guest → IoT',pill('off','DROP'))}${kv('IoT → WAN',pill('warn','per-device allowlist'))}${kv('Established replies',pill('on','only allowed connections'))}`)}
${frame('conntrack / flow acceleration','live kernel counters','span-6 tall',`<div class="two-metrics">${stat('Conntrack',esc((window.management.state?.conntrack?.count??'n/a')+' / '+(window.management.state?.conntrack?.maximum??'n/a')),'kernel table')}${stat('Capacity',esc(window.management.state?.conntrack?.maximum??'n/a'),'configured maximum')}${stat('rtk_fc',esc(window.management.state?.offload?.mode??'n/a'),'current acceleration mode')}${stat('Hardware flows',observed(window.management.state?.flow_counters?.hardware_flows),'Driver counter')}</div>`)}
${frame('port forwarding',`${model.forwards.length} rule(s)`,'span-12 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>NAME</th><th>PROTO</th><th>EXTERNAL</th><th>INTERNAL TARGET</th><th>STATE</th><th>CONTROL</th></tr></thead><tbody>${model.forwards.map(f=>`<tr><td>${esc(f.name)}</td><td>${esc(f.protocol.toUpperCase())}</td><td>${esc(f.external)}</td><td>${esc(f.internalIp+':'+f.internalPort)}</td><td>${pill(f.enabled?'on':'off',f.enabled?'enabled':'disabled')}</td><td>${btn(f.enabled?'Disable':'Enable','forward-toggle',f.id)} ${btn('Delete','forward-delete',f.id,'negative')}</td></tr>`).join('')||'<tr><td colspan="6">No port forwards</td></tr>'}</tbody></table></div><div class="form-actions">${btn('Add port forward','forward-add')}</div>`)}
${frame('device policy engine','per-device inbound + outbound','span-12 compact',`${btn('Open device rules','goto-rules','camera')}`)}</div>`;}
function policyRows(){return model.rules.map(r=>{const c=model.clients.find(x=>x.id===r.device);return `<tr><td>${esc(c?.name||r.device)}</td><td>${esc(r.direction)}</td><td class="${r.action==='allow'?'teal':'rose'}">${esc(r.action.toUpperCase())}</td><td>${esc(r.kind)}</td><td class="cyan">${esc(r.target)}</td><td>${esc(r.protocol.toUpperCase()+':'+r.port)}</td><td>${r.hits}</td><td>${btn(r.enabled?'Disable':'Enable','rule-toggle',r.id)} ${btn('Delete','rule-delete',r.id,'negative')}</td></tr>`}).join('');}
function policiesPage(){if(!model.clients.length)return `<div class="admin-grid">${frame('per-device policy','unavailable','span-12 tall','<p class="cmd-note">No active client inventory is available.</p>')}</div>`;const c=model.clients.find(x=>x.id===policyDevice)||model.clients[0];return `<div class="admin-grid">${frame('per-device / bidirectional policy','Inbound / outbound','span-12 tall',`<p class="section-desc"><strong class="yellow">IoT outbound: DENY by default</strong></p><div class="log-controls"><select class="tui-select" id="policyDevice">${options(model.clients.map(c=>[c.id,c.name+' · '+model.zones[c.zone].name]),c.id)}</select>${btn('+ Add inbound / outbound rule','rule-add',c.id)}</div><div class="table-wrap"><table class="data-table"><thead><tr><th>DEVICE</th><th>DIRECTION</th><th>ACTION</th><th>TYPE</th><th>REMOTE ENDPOINT</th><th>PROTO:PORT</th><th>HITS</th><th>CONTROL</th></tr></thead><tbody>${policyRows()}</tbody></table></div>`)}
${frame('effective policy / '+c.name,zoneBadge(c.zone),'span-6 medium',`${kv('Device IPv4',esc(c.ip))}${kv('Inbound default',pill('off','DENY unsolicited'))}${kv('Outbound default',c.zone==='iot'?pill('warn','DENY unless allowlisted'):pill('on','ALLOW Internet only'))}${kv('Home LAN reachability',c.zone==='home'?'local home':pill('off','DENY'))}${kv('Custom rules',String(model.rules.filter(r=>r.device===c.id&&r.enabled).length))}<p class="cmd-note">Inbound: to device. Outbound: from device.</p>`)}
${frame('rule matching / enforcement','IP, port, domain','span-6 medium',`${kv('IP/CIDR','Source / destination')}${kv('Domains','DNS-controlled allowlists')}${kv('Protocols','TCP / UDP / ICMP / any')}${kv('Ports','single port or any (*)')}${kv('Logging','rate-limited rule hits')}${kv('Hardware NAT','must not bypass policy')}<p class="cmd-note">DNS and IP enforcement. No HTTPS path filtering.</p>`)}</div>`;}
function ruleEditor(device){const c=model.clients.find(x=>x.id===device)||model.clients[0];openModal('NEW DEVICE RULE / '+c.name,form('rule-add',sel('device','Applies to device',model.clients.map(x=>[x.id,x.name+' / '+x.ip]),c.id)+sel('direction','Direction',[['outbound','Outbound (from device)'],['inbound','Inbound (toward device)']],'outbound')+sel('action','Action',[['allow','ALLOW'],['deny','DENY']],'allow')+sel('kind','Remote endpoint type',[['domain','Domain / wildcard'],['cidr','IP / CIDR']],'domain')+inp('target','Remote endpoint','updates.camera.example','text','required maxlength="253"')+sel('protocol','Protocol',[['tcp','TCP'],['udp','UDP'],['icmp','ICMP'],['any','Any']],'tcp')+inp('port','Destination port','443','text','required maxlength="5"')+``,'Review rule'));
}
function radioStatus(id){
 const r=model.radios[id];
 const enabled=r.running===true?'Enabled':r.running===false?'Stopped':'No hostapd response';
 const standards=[[r.ht,'802.11n'],[r.vht,'802.11ac'],[r.he,'802.11ax']].filter(([flag])=>flag===1).map(([,name])=>name).join(' + ');
 return kv('AP state',esc(enabled))+kv('Spatial capability',r.txChains&&r.rxChains?esc(r.txChains+' TX / '+r.rxChains+' RX chains'):'Unavailable from running driver')+kv('Operating channel',observed(r.operatingChannel||null))+
 kv('Frequency',Number.isFinite(r.frequencyMHz)?r.frequencyMHz+' MHz':'Unavailable')+
 kv('BSSID',observed(r.bssid))+kv('Country',observed(r.country))+
 kv('Associated stations',observed(r.stations))+kv('Enabled PHY modes',standards||'Unavailable')+
 kv('Beacon interval',Number.isFinite(r.beaconIntervalTU)?r.beaconIntervalTU+' TU':'Unavailable')+
 kv('DTIM period',observed(r.dtimPeriod))+
 kv('Regulatory maximum',Number.isFinite(r.regulatoryMaxDbm)?r.regulatoryMaxDbm+' dBm':'Unavailable');
}
function radioPage(){
 const bsses=hardware().bsses||[];
 return '<div class="admin-grid">'+['r24','r5'].map((id,i)=>frame('Radio / '+(i?'5 GHz':'2.4 GHz'),'Requested settings and operating state','span-6',configurationErrors.has(configKey('radio',id))?'<p role="status">Radio settings could not be read. Retry configuration to refresh this band.</p>':radioForm(id)+radioStatus(id))).join('')+
 frame('BSS interfaces',bsses.length+' kernel interfaces','span-12','<div class="table-wrap"><table class="data-table"><thead><tr><th>Zone</th><th>Band</th><th>SSID configuration</th><th>Interface</th><th>BSSID</th><th>Carrier</th></tr></thead><tbody>'+
 (bsses.map(b=>'<tr><td>'+esc(b.zone)+'</td><td>'+esc(b.band)+'</td><td>'+esc(model.zones[b.zone]?.[b.band==='5 GHz'?'ssid5':'ssid2']||'Unavailable')+'</td><td>'+esc(b.interface)+'</td><td>'+observed(b.bssid)+'</td><td>'+(b.carrier===true?'Up':b.carrier===false?'Down':'Unavailable')+'</td></tr>').join('')||'<tr><td colspan="6">No BSS interfaces returned.</td></tr>')+'</tbody></table></div>')+'</div>';
}

function radioWidths(r,channel){const options=Array.isArray(r.channelOptions)?r.channelOptions:[];return [...new Set(options.filter(o=>channel==='auto'||String(o.channel)===String(channel)).flatMap(o=>Array.isArray(o.widths)?o.widths:[]))].filter(w=>[20,40,80].includes(w)).sort((a,b)=>a-b);}
function radioChannelOptions(r){const options=(Array.isArray(r.channelOptions)?r.channelOptions:[]).map(o=>[String(o.channel),String(o.channel)+' / '+o.widths.join('/')+' MHz']);if(r.autoAvailable)options.unshift(['auto','Auto / guarded ACS']);if(!options.some(o=>o[0]===String(r.channel)))options.unshift([String(r.channel),String(r.channel)+' / current, unavailable',true]);return options;}
function radioFeatureControls(id){
 const r=model.radios[id];
 const options=[['suBeamforming','SU beamforming'],['muMimo','MU-MIMO / MU beamforming'],['ofdma','OFDMA · combined uplink / downlink'],['twt','TWT AP responder'],['airtimeFairness','Airtime fairness']];
 return options.map(([key,label])=>{
   if(typeof r[key]==='boolean')return chk(key,label,r[key],id+'-'+key);
   if(key==='twt'&&r.twtResponderCapability)return kv(label,'Driver capability · read only');
   return '';
 }).join('');
}
function radioForm(id){const r=model.radios[id];return form('radio:'+id,chk('enabled','Radio enabled',r.enabled,id+'-enabled')+sel('channel','Channel',radioChannelOptions(r),r.channel,id+'-channel')+sel('width','Requested channel width',radioWidths(r,r.channel).map(w=>[String(w),w+' MHz']),r.width,id+'-width')+kv('Operating width',Number.isFinite(r.operatingWidth)?r.operatingWidth+' MHz':'unavailable')+sel('power','TX power scale',[['unchanged',r.txpowerPercent?'Current '+r.txpowerPercent+'% / keep':'Current power unavailable / keep setting'],['low','Low / 35%'],['medium','Medium / 70%'],['high','High / 100%'],['custom','Custom percentage']],'unchanged',id+'-power')+inp('txpowerPercent','TX power scale (%)',r.txpowerPercent||'','number','min="1" max="100" step="1"',id+'-txpowerPercent')+radioFeatureControls(id)+`<p class="cmd-note">Channels: ${esc(r.channelSource||'unavailable')}. DFS channels are not exposed by the current channel adapter. Operating channel: ${esc(r.operatingChannel||'unavailable')}.<br>BSSID: ${esc(r.bssid)}</p>`);}
function routeLinks(){
  const wan=window.management.snapshot?.interfaces?.find(x=>x.id==='wan')?.name;
  return [['br0','Home bridge'],['br-iot','IoT bridge'],['br-guest','Guest bridge'],
    ...(wan?[[wan,'WAN / '+wan]]:[]),['tailscale0','Tailscale'],
    ...model.wireguard.profiles.filter(p=>p.enabled).map(p=>[p.id,'WireGuard / '+p.name])];
}
function routingPage(){
  const n=model.network;
  const rows=model.routes.map(r=>'<tr><td>'+esc(r.destination)+'</td><td>'+esc(r.gateway||'On-link')+'</td><td>'+esc(r.iface)+'</td><td>'+esc(r.metric)+'</td><td>'+btn('Edit','route-edit',r.id)+btn('Duplicate','route-copy',r.id)+btn('Delete','route-delete',r.id,'negative')+'</td></tr>').join('');
  return '<div class="admin-grid">'+frame('Static routes',model.routes.length+' / 24 · IPv4 and IPv6','span-12',
    '<div class="table-wrap route-scroll"><table class="data-table"><thead><tr><th>Destination</th><th>Next hop</th><th>Interface</th><th>Metric</th><th>Actions</th></tr></thead><tbody>'+
    (rows||'<tr><td colspan="5">No static routes configured.</td></tr>')+'</tbody></table></div><div class="form-actions">'+
    btn('Add IPv4 route','route-add','4','primary')+btn('Add IPv6 route','route-add','6')+btn('Live IPv4 table','routes-live','route')+btn('Live IPv6 table','routes-live','route6')+'</div>')+
    frame('IPv6','WAN addressing and Home prefix','span-6',form('ipv6',
      chk('ipv6','Enable IPv6',n.ipv6)+sel('ipv6Mode','Address source',[['prefix-delegation','DHCPv6 address + prefix'],...(window.management.state?.network_options?.dhcp6Modes?[['pd-only','DHCPv6 prefix only'],['dhcp6','DHCPv6 address only']]:[]),['slaac','SLAAC'],['static','Static IPv6']],n.ipv6Mode)+
      chk('ra','Advertise delegated /64 on Home',n.ra)+inp('wanAddress6','WAN address / prefix',n.wanAddress6||'','text','placeholder="2001:db8::2/64"')+
      inp('wanGateway6','IPv6 gateway',n.wanGateway6||'','text','placeholder="2001:db8::1"')+
      '<p id="v6Hint" class="cmd-note"></p>'))+
    frame('Client paths','IPv4 forwarding policy','span-6','<p class="section-desc">Wire a client to WAN, a WireGuard profile or the active Tailscale exit. Local VLAN routes take priority.</p>'+
      '<div class="form-actions">'+btn('Wire clients','open-topology','','primary')+btn('Device rules','open-policies')+'</div>'+
      '<p class="cmd-note">Home IPv6 forwarding conflicts with restricted Home clients. The router rejects changes that could bypass their IPv4 policy.</p>')+'</div>';
}
function ipv6Fields(){
  const v=$('ipv6Mode');
  if(!v)return;
  const available=$('ipv6').checked, manual=available&&v.value==='static';
  for(const field of [$('wanAddress6'),$('wanGateway6')]){
    field.closest('.form-row').hidden=!manual;field.required=manual;
  }
  $('ra').disabled=!available||!['prefix-delegation','pd-only'].includes(v.value);
  if($('ra').disabled)$('ra').checked=false;
  $('v6Hint').textContent=!available?'IPv6 forwarding is disabled.':manual?'Enter a WAN address with its prefix and an IPv6 next hop.':
    v.value==='dhcp6'?'Request a WAN address without delegating a LAN prefix.':v.value==='slaac'?'The WAN learns its address from router advertisements.':'Home advertisements require an upstream delegated prefix.';
}
function newRouteEditor(family,row,copy=false){
  const current=configurations.get('routes/router');
  if(!current)return toast('Wait for the route table to load.');
  const links=routeLinks();
  if(row&&!links.some(x=>x[0]===row.iface))links.push([row.iface,row.iface+' / configured']);
  const v6=family==='6';
  openModal((row&&!copy?'EDIT':'NEW')+' / IPv'+family+' ROUTE',form('route-add',
    inp('destination','Destination CIDR',row?.destination,'text','required maxlength="63" placeholder="'+(v6?'2001:db8:1::/64':'192.0.2.0/24')+'"')+
    inp('gateway','Next hop · blank for on-link',row?.gateway,'text','maxlength="45"')+
    sel('iface','Interface',links,row?.iface||'br0')+inp('metric','Metric',row?.metric||50,'number','min="1" max="65535" required')));
  const editor=$('adminDialogBody').querySelector('form');
  editor.dataset.family=family;editor.dataset.edit=copy?'':row?.id||'';editor.dataset.revision=current.revision;
}
function editRoute(element,values){
  const table=configurations.get('routes/router');
  if(!table||table.revision!==element.dataset.revision)return toast('Routes changed. Reopen the editor.');
  const v6=element.dataset.family==='6';
  const valid6=s=>{try{return !/[\[\]%/\s]/.test(s)&&new URL('http://['+s+']/').hostname.startsWith('[');}catch{return false;}};
  const valid=v6?valid6:validIP;
  const [address,prefix,...extra]=values.destination.split('/');
  if(!valid(address)||extra.length||!/^\d{1,3}$/.test(prefix)||+prefix>(v6?128:32)||values.gateway&&!valid(values.gateway))
    return toast('Use an IPv'+element.dataset.family+' network prefix and a matching next hop.');
  const id=element.dataset.edit, row={...values,id:id||String(Date.now()),metric:Number(values.metric)};
  const rows=table.config.rows;
  if(!id&&rows.length>=24)return toast('The static route table is full.');
  if(rows.some(x=>x.id!==id&&x.destination===row.destination&&x.metric===row.metric))return toast('That destination and metric already exist.');
  return reviewConfig('routes','router',{rows:id?rows.map(x=>x.id===id?row:x):[...rows,row]},table.revision);
}

function routeName(id){const r=model.deviceRoutes[id];if(!r)return 'unavailable';if(r.via==='direct')return 'Direct WAN';if(r.via==='tailscale'){const peer=model.tailscale.peers.find(p=>p.ipv4===r.exitNode);return peer?'TS / '+peer.name:'Tailscale exit';}const p=model.wireguard.profiles.find(x=>x.id===r.via);return p?'WG / '+p.name:'Profile missing / blocked';}
function vpnRouteOptions(selected='direct'){return options([['direct','Direct WAN'],...model.wireguard.profiles.map(p=>[p.id,'WG / '+p.name+(p.enabled?'':' / enable profile first'),!p.enabled]),['tailscale','Tailscale exit node']],selected);}
function wgSubnet(address){
 const [ip,bits]=address.split('/');
 const host=ip.split('.').reduce((v,n)=>v*256+Number(n),0);
 const network=host&(-1<<(32-Number(bits)));
 return [24,16,8,0].map(n=>(network>>>n)&255).join('.')+'/'+bits;
}
function ipsecPage(){
 const x=configurations.get('ipsec/router')?.config||{};
 return '<div class="admin-grid">'+frame('Site to site / IKEv2',esc(x.status),'span-8 tall',form('ipsec',
 chk('enabled','Enable IPsec',x.enabled)+inp('peer','Peer IPv4',x.peer)+inp('remote','Remote subnet / CIDR',x.remote)+
 inp('localId','Local DNS identity',x.localId)+inp('remoteId','Peer DNS identity',x.remoteId)+
 sel('auth','Authentication',[['psk','Pre-shared key'],['pubkey','Certificate']],x.auth)+
 inp('password',x.hasKey?'Replace key (optional)':'Pre-shared key','','password','autocomplete="new-password" maxlength="128"')+
 chk('responder','Respond only',x.responder)+chk('inbound','Allow peer to initiate Home connections',x.inbound)))+
 frame('Home network','XFRM / ESP','span-4 tall','<p>Use a unique random key of 32–128 characters or provision ca.pem, local.pem and key.pem in /etc/phoebus/ipsec/. Peer traffic stays blocked while the tunnel is down.</p>')+'</div>';
}
function wireguardPage(){if(policyDevice==='camera')policyDevice=model.clients.find(c=>c.current===true)?.id||model.clients[0]?.id||'';const w=model.wireguard;return `<div class="admin-grid">
${frame('VPN profiles',`${w.profiles.filter(p=>p.enabled).length} active · ${w.profiles.length} / 4 imported`,'span-12 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>PROFILE</th><th>ENDPOINT</th><th>ALLOWED IPs</th><th>INTERFACE</th><th>STATE</th><th>CONTROL</th></tr></thead><tbody>${w.profiles.length?w.profiles.map(p=>`<tr><td class="teal">${esc(p.name)}</td><td>${esc(p.endpoint||'not set')}</td><td>${esc(p.allowedIps)}</td><td>${esc(p.id)} · ${esc(p.address||'automatic')}</td><td>${pill(p.enabled?'on':'off',p.enabled?'Enabled':'Disabled')}</td><td>${btn(p.enabled?'Disable':'Enable','wg-profile-toggle',p.id)} ${btn('Remove','wg-profile-remove',p.id,'negative')}</td></tr>`).join(''):'<tr><td colspan="6" class="dim">No profiles imported</td></tr>'}</tbody></table></div><div class="form-actions">${btn('Import .conf','wg-import')}</div>`)}
${frame('per-device VPN routing','Policy-based egress','span-8 tall',`${form('vpn-route',sel('device','Device',[...model.clients].sort((a,b)=>Number(b.current===true)-Number(a.current===true)).map(c=>[c.id,c.name+' / '+c.ip+' / '+(c.current===true?'current':c.current===false?'inactive · cached':'no active observation')]),policyDevice)+`<div class="form-row"><label for="via">Egress</label><select id="via" name="via" class="tui-select">${vpnRouteOptions(model.deviceRoutes[policyDevice]?.via||'direct')}</select></div>`+sel('mode','Traffic scope',[['all','All Internet'],['allowed','Profile AllowedIPs only']],model.deviceRoutes[policyDevice]?.mode||'all')+chk('failClosed','Block traffic if VPN is down',model.deviceRoutes[policyDevice]?.failClosed??true),'Review route')}<details class="vpn-route-history" open><summary>Device routes (${model.clients.length})</summary><div class="table-wrap" style="margin-top:10px"><table class="data-table vpn-route-table"><thead><tr><th>DEVICE</th><th>EGRESS</th><th>SCOPE</th><th>FAIL CLOSED</th></tr></thead><tbody>${model.clients.map(c=>{const r=model.deviceRoutes[c.id]||{via:'direct',mode:'all',failClosed:false};return `<tr><td>${esc(c.name)}<small class="dim"> ${esc(c.ip)} · ${c.current===true?'current':c.current===false?'inactive / cached':'unavailable'}</small></td><td>${esc(routeName(c.id))}</td><td>${r.via==='direct'?'default':r.mode==='all'?'all Internet':'AllowedIPs'}</td><td>${r.via==='direct'?'n/a':r.failClosed?pill('on','yes'):pill('warn','no')}</td></tr>`}).join('')}</tbody></table></div></details>`)}
${frame('route safety','Isolation first','span-4 tall',`${kv('VLAN isolation','Default deny · explicit client exceptions')}${kv('IoT allowlist','applies before VPN')}${kv('Tunnels / hw offload','CPU path')}${kv('IPv6 / DNS leaks','block or tunnel')}${kv('Fallback','kill switch per device')}${kv('Policy change','90s confirmation')}`)}
<div class="span-12"><details class="wg-advanced"><summary>WireGuard server / subnet <span class="dim">${w.enabled?'enabled':'off'}</span></summary><div class="admin-grid" style="padding-top:18px">${frame('WireGuard server',pill(w.enabled?'on':'off',w.enabled?'enabled':'disabled'),'span-6 medium',form('wg',chk('enabled','Enable server',w.enabled)+inp('port','Listen UDP port',w.port,'number','min="1" max="65535" required')+(w.address?.includes(',')?inp('address','Server IPv4 CIDRs',w.address,'text','required'):inp('subnet','Server IPv4 subnet',wgSubnet(w.address||'10.30.0.1/24'),'text','required maxlength="18"'))+'<p class="cmd-note">Use a separate network from your VLANs. A new subnet uses its first host as the gateway. Update peer addresses when renumbering. Imported VPN addresses stay unchanged.</p>'))}
${frame('server peers',`${w.peers.length} configured`,'span-6 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>PEER</th><th>ALLOWED IP</th><th>LAST HANDSHAKE</th><th>CONTROL</th></tr></thead><tbody>${w.peers.map(p=>`<tr><td>${esc(p.name)}</td><td>${esc(p.allowed)}</td><td>${esc(p.handshake)}</td><td>${btn('Delete','wg-peer-delete',p.id,'negative')}</td></tr>`).join('')}</tbody></table></div><div class="form-actions">${btn('Add peer','wg-peer-add')}</div>`)}
</div></details></div>
</div>`;}
function tailPeer(){return model.tailscale.peers.find(p=>p.id===tsSelected)||model.tailscale.peers[0]||{id:'',name:'No peer observation',owner:'n/a',ipv4:'n/a',ipv6:'n/a',os:'n/a',kernel:'n/a',version:'n/a',lastSeen:'n/a',path:'n/a',rtt:'n/a',tx:'n/a',rx:'n/a',routes:'n/a',fqdn:'n/a'};}
function refreshTailSearch(){const q=tsSearch.toLowerCase().trim();let visible=0;document.querySelectorAll('.ts-machine-row').forEach(row=>{const p=model.tailscale.peers.find(x=>x.id===row.dataset.peer);const match=p&&(!q||[p.name,p.owner,p.ipv4,p.ipv6,p.os,p.version,p.fqdn].join(' ').toLowerCase().includes(q))&&(tsFilter==='all'||(tsFilter==='online'?p.online:tsFilter==='offline'?!p.online:p.exit));row.hidden=!match;if(match)visible++;});const n=$('tsVisible');if(n)n.textContent=visible+' / '+model.tailscale.peers.length;const empty=$('tsNoMatches');if(empty)empty.hidden=visible!==0;}
function tailscalePage(){
  const t=model.tailscale, p=tailPeer(), peers=t.peers;
  const exits=peers.filter(x=>x.exit&&x.ipv4);
  const choices=[['','Direct WAN'],...exits.map(x=>[x.ipv4,(x.name||x.ipv4)+(x.online?'':' · offline'),!x.online&&x.ipv4!==t.exitNode])];
  if(t.exitNode&&!choices.some(([ip])=>ip===t.exitNode))choices.push([t.exitNode,t.exitNode+' · configured']);
  const rows=peers.map(n=>`<tr class="ts-machine-row ${n.id===p.id?'selected':''}" data-peer="${esc(n.id)}" data-act="ts-select-peer" data-id="${esc(n.id)}" tabindex="0" aria-selected="${n.id===p.id}">
    <td><strong>${esc(n.name||n.ipv4)}</strong><small>${esc(n.os||'—')}</small></td>
    <td>${esc(n.ipv4||'—')}<small>${esc(n.ipv6||'')}</small></td>
    <td>${pill(n.online?'on':'off',n.online?'Online':'Offline')}</td><td>${n.exit?'Exit node':'Peer'}</td></tr>`).join('');
  const tools=btn(t.connected?'Reauthenticate':'Pair router','tailscale-pair','','primary')+btn('Refresh','ts-refresh')+btn('Admin console','ts-admin');
  const status=t.connected?'Connected':(t.state||'Waiting for status').replaceAll('_',' ');
  const address=(t.addresses||[]).join(' · ')||'No address assigned';
  const clients=model.clients.filter(c=>c.current===true);
  const inspector=p.id?[
    kv('DNS name',esc(p.fqdn||'—')),kv('IPv4',esc(p.ipv4||'—')),kv('IPv6',esc(p.ipv6||'—')),
    kv('OS',esc(p.os||'—')),kv('Relay',esc(p.path||'—')),kv('Last seen',esc(p.online?'Online now':p.lastSeen||'Unknown')),
    '<div class="form-actions">'+btn('Copy IPv4','ts-copy-ip',p.id)+btn('Ping','ts-ping',p.id)+'</div>',
    p.exit&&p.ipv4? (p.online&&p.ipv4===t.exitNode&&clients.length?
      form('ts-device-route',sel('lanDevice','Route client',clients.map(c=>[c.id,c.name+' / '+c.ip]),clients.some(c=>c.id===policyDevice)?policyDevice:clients[0].id)+chk('failClosed','Block if exit is down',true)+
        '<input type="hidden" name="peerId" value="'+esc(p.id)+'">','Review client path'):
      '<p class="cmd-note">Client routing requires an online client and this peer selected as the router exit.</p>'):'',
    '<div class="form-actions">'+btn('Wire clients','open-topology')+btn('Device routes','tailscale-routes')+'</div>'
  ].join(''):'<p class="section-desc">Pair the router to see machines in this tailnet.</p>';
  return '<div class="ts-workspace">'+
    '<div class="net-strip"><div><small>Local node</small><strong>'+esc(t.node||'Router')+'</strong>'+pill(t.connected?'on':'off',status)+'</div><div><small>Tailnet</small><strong>'+esc(t.tailnet||'—')+'</strong>'+esc(address)+'</div><div><small>Machines online</small><strong>'+peers.filter(x=>x.online).length+' / '+peers.length+'</strong>'+esc(t.version||'')+'</div><div class="form-actions">'+tools+'</div></div>'+
    '<div class="admin-grid">'+frame('Machines','<span id="tsVisible"></span> · observed peers','span-8',
      '<div class="ts-toolbar"><input type="search" id="tsSearch" class="tui-input" aria-label="Search machines" placeholder="Search name, address or OS" value="'+esc(tsSearch)+'"><select id="tsFilter" aria-label="Filter machines" class="tui-select">'+options([['all','All machines'],['online','Online'],['offline','Offline'],['exit','Exit nodes']],tsFilter)+'</select></div>'+
      '<div class="ts-table-scroll"><table class="ts-table"><thead><tr><th>Machine</th><th>Addresses</th><th>Status</th><th>Role</th></tr></thead><tbody>'+rows+'</tbody></table><p id="tsNoMatches" hidden>No matching machines.</p></div>')+
    frame(p.id?p.name||p.ipv4:'Machine details',p.id?'Selected machine':'No peer selected','span-4',inspector)+
    frame('Router settings','Local Tailscale preferences','span-8',form('tailscale',
      chk('enabled','Enable Tailscale',t.enabled)+(typeof t.shieldsUp==='boolean'?chk('shieldsUp','Block incoming tailnet connections (Shields Up)',t.shieldsUp):'')+chk('advertiseHome','Advertise Home subnet',t.advertiseHome)+chk('advertiseExit','Offer this router as an exit node',t.advertiseExit)+chk('acceptRoutes','Accept subnet routes',t.acceptRoutes)+sel('exitNode','Router egress',choices,t.exitNode)+chk('allowLanAccess','Retain local LAN access',t.allowLanAccess)))+
    frame('Routing','Tailnet approval required for advertised routes','span-4',kv('Selected exit',esc(t.exitNode||'Direct WAN'))+kv('Home subnet',t.advertiseHome?'Advertised':'Off')+kv('Exit advertisement',t.advertiseExit?'Advertised':'Off')+
    (t.shieldsUp?'<p class="cmd-note">Shields Up blocks incoming pings, SSH and web access from other tailnet devices.</p>':'')+
    '<button type="button" data-signal-page="Settings">Web and SSH access</button><p class="cmd-note">Approve advertised routes and manage machine permissions in the Tailscale admin console.</p>'+btn('Open admin console','ts-admin'))+'</div></div>';
}

function parseWireGuard(){throw Error('Import a WireGuard profile using the configuration review form.');}
let sqmRuntime=null, sqmRuntimeError='';
async function refreshSqm(){try{sqmRuntime=await diagnostic('sqm');sqmRuntimeError='';}catch(error){sqmRuntime=null;sqmRuntimeError=error.message;}}
function sqmPage(){const s=model.sqm,r=sqmRuntime;return `<div class="admin-grid">${frame('CAKE / SQM','software traffic shaping','span-6 tall',form('sqm',chk('enabled','Enable SQM',s.enabled)+sel('algorithm','Queue discipline',[['cake','CAKE']],s.algorithm)+sel('interface','Shape interface',[[s.interface,s.interface+' / WAN']],s.interface)+inp('down','Download limit (Mbps)',s.down,'number','min="1" max="1000" required')+inp('up','Upload limit (Mbps)',s.up,'number','min="1" max="1000" required')+inp('overhead','Link overhead (bytes)',s.overhead??38,'number','min="0" max="256" required')+inp('mpu','Minimum packet size (bytes)',s.mpu??84,'number','min="0" max="256" required')+sel('diffserv','DiffServ preset',[['besteffort','Best effort · one tin'],['diffserv3','DiffServ 3'],['diffserv4','DiffServ 4'],['diffserv8','DiffServ 8']],s.diffserv||'diffserv4')+sel('fairness','Flow / host isolation',[['hosts','Per host · source upload / destination download'],['flows','Per flow'],['triple-isolate','Triple isolation']],s.fairness||'hosts')+chk('natAware','NAT-aware flow fairness',s.natAware))+`<p class="section-desc">Start below measured link throughput. Ethernet uses overhead 38 / minimum 84; PPPoE commonly adds 8 bytes. Confirm values for your access link. WAN device changes require disabling SQM first.</p>`)}
${frame('effective SQM / offload','Live observation','span-6 tall',`${kv('Shaping active',r?pill(r.active&&r.bypassPrevented?'ok':'warn',r.active&&r.bypassPrevented?'ACTIVE':'INACTIVE / CHECK'):esc(sqmRuntimeError||'Waiting for status'))}${kv('WAN',r?esc(r.interface):'Unavailable')}${kv('Download device','ifb-mgmt')}${kv('Acceleration mode',r?esc(r.offloadMode===-1?'Not installed':r.offloadMode):'Unavailable')}${kv('Bypass prevention',r?(r.bypassPrevented?'CPU path / acceleration absent':'WARNING · acceleration can bypass SQM'):'Unavailable')}${kv('Configuration','Confirmed settings replay after boot')}${kv('Reconnection','DHCP / PPP callbacks restore owned qdiscs')}${btn('Refresh live status','sqm-refresh')}<p class="section-desc">SQM holds flow acceleration in CPU mode. Disabling SQM restores its previous mode. Hardware latency, throughput, fairness and CPU acceptance measurements remain pending.</p>`)}
${frame('active qdiscs / counters','tc -s · read only','span-12 tall',`<p class="section-desc">Observed rates, backlog, drops and ECN marks appear below when exported by the installed kernel and tc. Missing counters are unavailable.</p><h3>Upload / WAN</h3><pre class="diagnostic-console">${esc(r?.upload||'Unavailable')}</pre><h3>Download / IFB</h3><pre class="diagnostic-console">${esc(r?.download||'Unavailable')}</pre>`)}</div>`;}
function performanceTelemetry(){
 const s=window.management.snapshot;
 if(!s)return;
 const put=(id,text)=>{const el=$(id);if(el&&el.textContent!==text)el.textContent=text;};
 put('perfClock',Number.isFinite(s.cpu_frequency_khz)?s.cpu_frequency_khz/1000+' MHz':'—');
 put('perfTemp',Number.isFinite(s.soc_temperature_millicelsius)?(s.soc_temperature_millicelsius/1000).toFixed(1)+' °C':'—');
 put('perfLoad',Number.isFinite(s.cpu_usage_percent)?s.cpu_usage_percent.toFixed(1)+'%':'—');
}
function performancePage(){
 const p=configurations.get('performance/router')?.config;
 const live=frame('CPU / live','Kernel telemetry','span-6 medium',
  kv('Current clock','<strong id="perfClock">—</strong>')+
  kv('SoC temperature','<strong id="perfTemp">—</strong>')+
  kv('CPU utilization','<strong id="perfLoad">—</strong>')+
  (p?.available?kv('Shared policy','VPE '+esc(p.cpus))+kv('Driver',esc(p.driver))+kv('Clocksource',esc(p.clock))+
   kv('Effective limits',esc(p.minKhz/1000+' – '+p.maxKhz/1000+' MHz'))+kv('Active governor',esc(p.governor))+kv('Boost',p.boost?(p.frequencyKhz===1600000?'Super Boost':'Normal Boost'):'Off'):''));
 let controls=p?'No compatible shared CPU policy detected.':'Reading CPU policy…';
 if(p?.available&&!p.lxReady)controls='Frequency selection requires the independent LX clocksource.';
 if(p?.available&&p.lxReady){
  const turbo=p.turboAvailable||p.superBoostAvailable;
  const speeds=p.frequencies.map(n=>[n,n/1000+' MHz'+(n===900000?' · factory':''),n>p.maxKhz||n<p.minKhz]);
  if(p.turboAvailable)speeds.push([1400000,'1400 MHz · Normal Boost',p.maxKhz<1200000||p.minKhz>1400000]);
  if(p.superBoostAvailable)speeds.push([1600000,'1600 MHz · Super Boost',p.maxKhz<1200000||p.minKhz>1600000]);
  controls=form('performance',
   sel('governor','Scaling governor',p.governors.map(g=>[g,g==='userspace'?'userspace · manual':g]),p.governor)+
   chk('timingValidated','Manual transitions and LX timing verified on this build',false)+
   sel('frequencyKhz','Frequency',speeds,p.frequencyKhz||900000)+
   (turbo?chk('boost','Enable boost for this boot',false):'')+
   '<p class="cmd-note">Performance holds the selected ceiling across all four VPEs.</p>'+
   (turbo?'<p class="cmd-note">Boost is a supported overclock for this boot. Thermal limits apply.</p>':''));
 }
 queueMicrotask(performanceTelemetry);
 return '<div class="admin-grid">'+live+frame('Frequency scaling','Linux CPUFreq · policy0','span-6 medium',controls)+'</div>';
}

function hardwarePage(){const v=window.management.state||{},ct=v.conntrack||{};return `<div class="admin-grid">${frame('Realtek rtk_fc','Runtime mode','span-6 tall',`${kv('Module mode',esc(v.offload?.mode??'unavailable'))}${form('accelerator',sel('mode','Acceleration mode',[[0,'0 · Disable acceleration / trap to stack'],[1,'1 · Hardware + software acceleration'],[2,'2 · Software acceleration only'],[3,'3 · Hardware acceleration only'],[4,'4 · Redirect all packets to CPU']],configurations.get(configKey('accelerator','router'))?.config?.mode??v.offload?.mode??4))}${kv('Apply handling','CPU forwarding during policy updates')}${kv('Policy-sensitive changes','quiesce to CPU before apply')}${kv('Hardware flows',observed(v.flow_counters?.hardware_flows))}${kv('Cache entries',observed(v.flow_counters?.cache_entries))}`)}${frame('conntrack / netfilter','kernel counters','span-6 tall',`<div class="two-metrics">${stat('Count',esc(ct.count??'n/a'),'live')}${stat('Maximum',esc(ct.maximum??'n/a'),'configured limit')}${stat('Pressure',ct.maximum?((ct.count||0)/ct.maximum*100).toFixed(1)+'%':'n/a','current occupancy')}</div>`)}${frame('switch and physical mapping','netdev observations','span-12 medium',portTable())}</div>`;}
function portTable(){
 const items=(window.management.snapshot?.interfaces||[]).filter(x=>/^lan[1-4]$/.test(x.id)||x.id==='wan');
 const mapping=hardware().ports||[];
 return '<div class="table-wrap"><table class="data-table"><thead><tr><th>Interface role</th><th>Switch port</th><th>Netdev</th><th>Link</th><th>Source</th></tr></thead><tbody>'+items.map(x=>{
   const port=mapping.find(p=>p.interface===x.name);
   return '<tr><td>'+esc(x.id.toUpperCase())+'</td><td>'+observed(port?.switch_port)+'</td><td>'+esc(x.name)+'</td><td>'+ (x.carrier===true?'Up':x.carrier===false?'Down':'Unavailable')+'</td><td>'+(port?'NIC driver mapping':'No driver mapping returned')+'</td></tr>';
 }).join('')+'</tbody></table></div>';
}
function administrationPage(){return submenu('administration')+({access:accessPage,shell:shellPage,services:servicesPage,leds:ledsPage,system:systemPage}[sub.administration]());}
let sshInventory={keys:[],sessions:[]},sshInventoryError='';
async function loadSSH(){
 try{const [keys,sessions]=await Promise.all([diagnostic('sshkeys','all'),diagnostic('sshsessions')]);sshInventory={keys:keys.keys||[],sessions:sessions.sessions||[]};sshInventoryError='';}
 catch(e){sshInventoryError=e.message||'SSH observations unavailable';}
 if(page==='administration'&&sub.administration==='access'&&!inlineDirty)render();
}
function sshPanel(){
 const state=configurations.get(configKey('sshpolicy','router'))?.config;
 const durations=[['15','15 minutes'],['30','30 minutes'],['60','60 minutes'],['120','120 minutes']];
 const idle=[['0','Disabled'],['5','5 minutes'],...durations];
 const policy=state?form('ssh-policy',sel('adminLifetime','Admin absolute lifetime',durations,state.adminLifetime)+sel('adminIdle','Admin idle timeout',idle,state.adminIdle)+sel('rootLifetime','Root absolute lifetime',durations,state.rootLifetime)+sel('rootIdle','Root idle timeout',idle,state.rootIdle)+chk('rootEnabled','Allow root SSH (explicit root key required)',state.rootEnabled)+chk('adminTailscale','Allow admin SSH over Tailscale',state.adminTailscale)+chk('rootTailscale','Allow root SSH over Tailscale',state.rootTailscale)):'<p class="cmd-note">Reading SSH policy…</p>';
 const keys=sshInventory.keys.map(k=>`<tr><td>${esc(k.enrollmentLabel||k.label)}<small>${esc(k.deviceIdentity||'Device identity unavailable')} · MAC ${esc(k.mac||'unavailable')}</small></td><td>${esc(k.account)}</td><td>${esc(k.algorithm)}</td><td><code>${esc(k.compactFingerprint)}</code> ${btn('Copy full','ssh-copy',k.id)} ${btn('Revoke '+k.account,k.id.startsWith('ssh-lease')?'lease-revoke':'ssh-key-revoke',k.id,'negative')}</td><td>${esc(k.authorization)}${k.grantExpires?`<small>${esc(new Date(k.grantExpires).toLocaleString())}</small>`:''}</td><td>${esc(k.enrolledBy||'Unavailable (legacy key)')}<small>${esc(k.enrolledAt?new Date(k.enrolledAt*1000).toLocaleString():'Enrollment time unavailable')}</small></td></tr>`).join('');
 const uptime=window.management.snapshot?.uptime_seconds;
 const relative=t=>Number.isFinite(uptime)?fmtTime(Math.max(0,Math.ceil(uptime-t)))+' ago':'Boot + '+t+' seconds';
 const sessions=sshInventory.sessions.map(s=>`<tr><td>${esc(s.device||model.clients.find(c=>c.ip===s.source||c.ipv4===s.source)?.name||'Hostname unavailable')}<small>${esc(s.source)}</small></td><td>${esc(s.account)}<small>${esc(s.network)}</small></td><td>${esc(s.method)}<small>${esc(s.fingerprint==='unavailable'?'Fingerprint unavailable':s.fingerprint)}</small></td><td>${esc(relative(s.started))}</td><td>${esc(relative(s.lastActivity))}</td><td>${Number.isFinite(uptime)?fmtTime(Math.max(0,Math.ceil(s.expires-uptime)))+' remaining':esc('Boot + '+s.expires+' seconds')}</td><td>${btn('Terminate','ssh-terminate',s.id,'negative')}</td></tr>`).join('');
 return frame('enroll SSH key','Explicit account grant · persistent key authorization','span-12 medium',form('ssh-key',inp('label','Device / key label','','text','required maxlength=127')+inp('deviceIdentity','Recorded device identity (metadata)','','text','maxlength=127')+inp('publicKey','SSH public key','','text','required maxlength=3071 autocomplete=off')+sel('account','Grant account access',[['admin','admin'],['root','root (requires global root policy)']],'admin'),'Review key enrollment')+'<p class="cmd-note">Ed25519, ECDSA, FIDO2 or ML-DSA-44 + Ed25519. RSA is disabled.</p>')+frame('SSH permissions / session policy','Independent admin and root access','span-12 tall',policy+'<p class="cmd-note">Absolute lifetime starts at successful authentication. Idle time measures received channel data and channel requests; transport keepalives do not renew it. Expiry disconnects the session and preserves its key. New limits apply at the next SSH authentication. Existing sessions can be terminated below. Root keys come only from root’s own authorized-key file. Cloudflare Mesh is reserved and unavailable.</p>')+
 frame('enrolled SSH keys','Effective account key sources · server-computed SHA-256','span-12 medium',`<p class="cmd-note">${esc(sshInventoryError||'The five-character digest is a compact display label. Copy the full fingerprint to verify a key. Missing historical enrollment identity is shown as unavailable.')}</p><div class="table-wrap"><table class="data-table"><thead><tr><th>DEVICE / KEY</th><th>ACCOUNT ACCESS</th><th>ALGORITHM</th><th>FINGERPRINT</th><th>AUTHORIZATION</th><th>ENROLLED BY</th></tr></thead><tbody>${keys||'<tr><td colspan="6" class="dim">No readable authorized keys</td></tr>'}</tbody></table></div><div class="form-actions">${btn('Refresh SSH observations','ssh-refresh')}</div>`)+
 frame('active SSH sessions','Observed daemon sessions','span-12 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>DEVICE / SOURCE</th><th>ACCOUNT / NETWORK</th><th>AUTHENTICATION</th><th>STARTED</th><th>LAST ACTIVITY</th><th>EXPIRY</th><th>CONTROL</th></tr></thead><tbody>${sessions||'<tr><td colspan="7" class="dim">No active managed SSH sessions</td></tr>'}</tbody></table></div>`);
}
function handleSSHAction(action,id){
 if(action==='ssh-key-revoke'){const key=sshInventory.keys.find(k=>k.id===id);if(key)reviewConfig('sshkey',key.account,{action:'revoke',fingerprint:key.fingerprint});return true;}
 if(action==='ssh-refresh'){loadSSH();return true;}
 if(action==='ssh-copy'){const key=sshInventory.keys.find(k=>k.id===id);if(key)navigator.clipboard.writeText(key.fingerprint).then(()=>toast('Full fingerprint copied.')).catch(()=>toast('Clipboard unavailable. Fingerprint: '+key.fingerprint));return true;}
 if(action==='ssh-terminate'){diagnostic('sshterminate',id).then(()=>loadSSH()).catch(e=>toast(e.message));return true;}
 return false;
}


let adguardResource='status',adguardData=null,adguardError='',adguardLoading=false;
const adguardResources=[['status','Engine status'],['dns','Upstreams / encrypted DNS'],['protection','Protection'],['filters','Filter subscriptions'],['filter-add','Add subscription'],['filter-set','Edit subscription'],['filter-remove','Remove subscription'],['rules','Custom rules / exceptions'],['rewrites','DNS rewrites'],['rewrite-add','Add DNS rewrite'],['rewrite-delete','Delete DNS rewrite'],['clients','Client policies'],['client-add','Add client policy'],['client-update','Edit client policy'],['client-delete','Delete client policy'],['querylog','Query log (10 entries)'],['querylog-config','Query-log resources'],['stats','Statistics'],['stats-config','Statistics resources'],['schedule','Blocked services / schedule'],['access','DNS access policies'],['safesearch','Safe Search'],['dhcp','DHCP status (udhcpd owns DHCP)']];
function adguardEditor(){
 const examples={protection:chk('enabled','Protection enabled',adguardData?.protection_enabled),
 'filter-add':inp('name','Subscription name','','text','required maxlength="128"')+inp('url','Subscription HTTPS URL','','url','required')+chk('whitelist','Allowlist subscription',false),
 'filter-remove':inp('url','Subscription URL','','url','required')+chk('whitelist','Allowlist subscription',false),
 rules:'<label for="aghRules">One filtering or exception rule per line</label><textarea id="aghRules" name="rules" class="tui-input" rows="10" maxlength="5000">'+esc((adguardData?.user_rules||[]).some(rule=>String(rule).includes('[redacted]'))?'':(adguardData?.user_rules||[]).join('\n'))+'</textarea>'+chk('replaceAllRules','Replace the complete custom rule / exception list (including hidden entries)',false).replace('type="checkbox"','type="checkbox" required'),
 'rewrite-add':inp('domain','Domain / wildcard','','text','required maxlength="253"')+inp('answer','Answer (IP or canonical name)','','text','required maxlength="253"'),
 'rewrite-delete':inp('domain','Exact domain','','text','required maxlength="253"')+inp('answer','Exact answer','','text','required maxlength="253"'),
 dns:'<label for="aghUpstreams">Replace upstream DNS servers (write-only; existing provider URLs are hidden)</label><textarea id="aghUpstreams" name="upstream_dns" class="tui-input" rows="6" maxlength="4000">'+''+'</textarea>'};
 if(examples[adguardResource]!==undefined)return form('adguard-feature',examples[adguardResource],'Review feature change');
 return '<p class="section-desc">Advanced engine JSON request. The engine validates its schema; changes use the normal review and rollback transaction.</p><textarea id="adguardBody" class="tui-input" rows="10" maxlength="6400" aria-label="AdGuard API JSON request" spellcheck="false">{}</textarea><div class="form-actions">'+btn('Review feature change','adguard-write')+'</div>';
}
const adguardWritable=new Set(['dns','protection','filters','filter-add','filter-set','filter-remove','rules','rewrite-add','rewrite-delete','client-add','client-update','client-delete','querylog-config','stats-config','schedule','access','safesearch']);
function adguardPage(){
 const state=configurations.get(configKey('adguard','router'))?.config||{};
 const body=adguardData===null?'':JSON.stringify(adguardData,null,2);
 return `<div class="admin-grid">${frame('AdGuard Home','v1.0.2 engine / native Phoebus controls','span-6 tall',`${kv('Installed',state.installed?'Yes':'No — install the signed adguard-home package')}${kv('Requested lifecycle',state.enabled?'Enabled':'Disabled')}${kv('DNS ownership','dnsmasq :53 → loopback AdGuard :5353')}${kv('DHCP ownership','udhcpd / native zone scopes')}${kv('Private configuration size',(state.configBytes||0)+' bytes / '+(state.nativeEditLimitBytes||1048576)+' byte native snapshot limit')}<p class="section-desc">Existing engine configuration is retained. The first upstream is used only when provisioning a new configuration. The Go memory limit is a soft target; filter lists and configured history are preserved.</p>${state.installed?form('adguard-lifecycle',chk('enabled','Enable filtering engine',state.enabled)+inp('upstream','Initial upstream (IP or hostname)','','text','maxlength="253" autocomplete="off"')+inp('memoryMiB','Go memory target (MiB)',state.memoryMiB||32,'number','min="16" max="128" required'),'Review lifecycle'):''}`)}
 ${frame('DNS protection / feature settings','Upstream API readback','span-6 tall',`<div class="form-row"><label for="adguardResource">Feature</label><select id="adguardResource" class="tui-select">${options(adguardResources,adguardResource)}</select></div><div class="form-actions">${state.installed&&state.enabled?btn(adguardLoading?'Reading…':'Read engine state','adguard-read'):''}</div>${adguardError?`<p class="review-warning" role="alert">${esc(adguardError)}</p>`:''}<pre class="broker-preview">${esc(body||'Read engine state to inspect actual values. The engine must be enabled.')}</pre>${state.enabled&&state.installed&&adguardWritable.has(adguardResource)?adguardEditor():''}`)}
 ${frame('Parity / operating limits','Explicit integration coverage','span-12 medium','<p class="section-desc">Subscriptions, rules and exceptions, client policies, rewrites, encrypted upstream DNS, logs, statistics, Safe Search, access policies and blocked-service schedules use native engine APIs. Query-log output is bounded to 10 entries and 8 KiB per response; oversized responses return a bounded explanation. Existing upstream addresses and subscription URLs are hidden to protect embedded provider credentials. DHCP remains with udhcpd. Inbound encrypted DNS certificates, engine users, setup, update, mobile profiles, safe-browsing and parental toggles still require integration. This page is an initial native API workspace; full upstream form parity and hardware RAM/DNS-latency measurements remain pending.</p>')}</div>`;
}
async function loadAdguard(){
 if(adguardLoading||!isAuthed())return;
 adguardLoading=true;adguardError='';
 const revision=navigationRevision;
 try{
   const current=configurations.get('adguard/router')?.config;
   if(!current?.enabled||!current.installed){adguardData=null;return;}
   const data=await diagnostic('adguard-get',adguardResource);
   if(revision===navigationRevision&&isAuthed())adguardData=data;
 }
 catch(error){adguardError=error.message;adguardData=null;}
 finally{adguardLoading=false;if(page==='network'&&sub.network==='adguard')refreshAdmin();}
}
function handleAdguardAction(action){
 if(action==='adguard-read'){if(adguardLoading)return true;inlineDirty=false;adguardData=null;adguardResource=$('adguardResource')?.value||'status';loadAdguard();return true;}
 if(action==='adguard-write'){
  try{const body=$('adguardBody').value;JSON.parse(body);if(body.length>6400)throw Error('Request exceeds 6400 characters');reviewConfig('adguard','router',{action:adguardResource,body});}catch(error){toast(error.message);}return true;
 }
 return false;
}
document.addEventListener('submit',event=>{
 const element=event.target;
 if(element.dataset.form==='adguard-feature'){
 event.preventDefault();event.stopImmediatePropagation();
 const body=Object.fromEntries(new FormData(element));
 if(adguardResource==='protection'){body.enabled=element.elements.enabled.checked;body.duration=0;}
 if(['filter-add','filter-remove'].includes(adguardResource))body.whitelist=element.elements.whitelist.checked;
 if(adguardResource==='rules'){if(!element.elements.replaceAllRules.checked)return;delete body.replaceAllRules;body.rules=body.rules.split(/\r?\n/).filter(Boolean);}
 if(adguardResource==='dns'){body.upstream_dns=body.upstream_dns.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);if(!body.upstream_dns.length){toast('Supply at least one replacement upstream. Existing credentials are never read into this form.');return;}}
 reviewConfig('adguard','router',{action:adguardResource,body:JSON.stringify(body)});return;
 }
 if(element.dataset.form!=='adguard-lifecycle')return;
 event.preventDefault();event.stopImmediatePropagation();
 const values=Object.fromEntries(new FormData(element));
 reviewConfig('adguard','router',{action:'lifecycle',enabled:element.elements.enabled.checked,memoryMiB:Number(values.memoryMiB),upstream:values.upstream});
},true);

let sessions=[],guardState=null,guardOffset=0,accessError='';
let historyFilters={account:'',type:'',source:'',when:''};
const sessionCall=(action,id='')=>window.management.api('/auth/sessions','POST',{action,id});
const onAccess=()=>isAuthed()&&page==='administration'&&sub.administration==='access';
async function loadAccess(){
  const rev=navigationRevision;
  if(!onAccess())return;
  readJournal('events');
  const [a,g]=await Promise.allSettled([sessionCall('list'),diagnostic('guard-list',String(guardOffset))]);
  if(!onAccess()||rev!==navigationRevision)return;
  sessions=a.value?.sessions||[];
  guardState=g.value||null;
  accessError=a.reason?.message||g.reason?.message||'';
  await loadSSH();
  if(onAccess())refreshAdmin();
}
function sessionControls(){
  const policy=configurations.get('webaccess/router')?.config;
  const fields=policy?form('webaccess',sel('minutes','Absolute lifetime',[15,30,60].map(n=>[n,n+' minutes']),policy.minutes)+
    chk('two','Allow two simultaneous sessions',policy.two)+chk('tailscale','Web administration over Tailscale',policy.tailscale)+
    inp('burst','Tailnet connections per source / second',policy.burst,'number','min=4 max=20 required')+
    inp('requests','Tailnet requests per source / second',policy.requests,'number','min=4 max=20 required')+
    inp('handshakes','Concurrent tailnet TLS handshakes',policy.handshakes,'number','min=1 max=3 required')+
    '<p class="cmd-note">New sessions use this deadline. In single-session mode, the next successful login replaces earlier sessions.</p>'):'<p>Reading policy…</p>';
  return frame('Web access','Session policy','span-6',fields+'<details><summary>Login method</summary>'+
    kv('Password verification','Argon2id v1.3')+kv('Memory / passes / lanes','19 MiB / 2 / 1')+kv('Queue','One active · one waiting')+kv('Sliding renewal','Off')+'</details>')+
    frame('Active web sessions',esc(accessError||'Absolute expiry · server clock'),'span-6',sessions.map(s=>{
      const device=model.clients.find(c=>c.ip===s.source);
      const stamp=n=>new Date(n*1000).toLocaleString();
      return '<div class="strip"><strong>'+esc(s.source)+' · '+esc(device?.name||'Hostname unavailable')+'</strong>'+
        (s.current?pill('on','This session'):btn('End session','session-end',s.id))+'</div>'+
        kv('Administrator',esc(s.network)+' · Password')+kv('Started',esc(stamp(s.started)))+
        kv('Last authenticated request',esc(stamp(s.activity)))+kv('Expires',esc(stamp(s.expires)));
    }).join('')+'<div class="form-actions">'+btn('Refresh','access-refresh')+btn('Log out others','session-others')+btn('Log out all','session-all','','negative')+'</div>');
}
function guardPanel(){
  const g=configurations.get('guard/router')?.config,r=guardState;
  const fields=g?form('guard',
    inp('Failures','Failed credentials',g.Failures,'number','required min=2 max=50')+
    inp('Window','Counting window · seconds',g.Window,'number','required min=10 max=3600')+
    inp('Duration','Authentication ban · seconds',g.Duration,'number','required min=10 max=3600')+
    inp('Flood','Connection block · seconds',g.Flood,'number','required min=10 max=600')+
    chk('Escalate','Double repeat bans up to one hour',g.Escalate)+
    inp('Trusted','Authentication exceptions · IPs separated by spaces',g.Trusted,'text','maxlength=400')):'';
  return frame('Access protection','Authentication and connection limits','span-6',fields+
    '<p class="cmd-note">Trusted sources still share the listener limits. SSH command exits and timeouts do not count as bad credentials.</p>')+
    frame('Blocked sources',r?esc(r.total+' blocked · '+r.failures+' credential failures · '+r.overloads+' overloads'):'Guard unavailable','span-6',
    kv('Kernel block list',r?.kernel?'Installed':'Unavailable')+
    (r?.blocked||[]).map(b=>'<div class="strip"><span>'+esc(b.source)+' · '+esc(b.reason)+(b.reason==='quarantine'?'':' · '+esc(b.remaining)+' s')+'</span>'+
    btn(b.reason==='quarantine'?'Release':'Unblock',b.reason==='quarantine'?'guard-release':'guard-unblock',b.source)+'</div>').join('')+
    (guardOffset?btn('Previous','guard-prev'):'')+(r?.total>guardOffset+32?btn('Next','guard-next'):'')+
    '<div class="form-actions">'+btn('Refresh','access-refresh')+btn('Quarantine source','guard-add','','negative')+btn('Tailscale admin','ts-admin')+'</div><p class="cmd-note">Quarantine persists until release. Remove a compromised machine from the trusted Tailscale admin console as well.</p>');
}
function historyTable(){
  const labels={login:'Web login','web-failure':'Web failure','web-expired':'Web expiry','web-revoked':'Web revocation','web-replaced':'Web replacement','web-logout':'Web logout','ssh-success':'SSH login','ssh-failure':'SSH failure','ssh-revoked':'SSH revocation','ssh-expiry':'SSH expiry','ssh-enrolled':'Key enrollment','ssh-blocked':'SSH blocked'};
  const rows=[];
  for(const line of (journal.events.text||'').split('\n').reverse()){
    const m=line.match(/router-event ([a-z-]+)\s*(.*)$/);
    if(!m||!Object.hasOwn(labels,m[1]))continue;
    const [source,account,method,fp,network]=m[2].trim().split(/\s+/);
    const time=line.slice(0,15);
    if(historyFilters.type&&historyFilters.type!==m[1]||historyFilters.account&&historyFilters.account!==account||
        !String(source||'').toLowerCase().includes(historyFilters.source.toLowerCase())||!time.toLowerCase().includes(historyFilters.when.toLowerCase()))continue;
    rows.push('<tr>'+[time,source,account,method==="pwd"?"Password":method==="argon2id"?"Password · Argon2id":method,fp,network,labels[m[1]]].map(v=>'<td>'+esc(!v||v==='-'?'Unavailable':v)+'</td>').join('')+'</tr>');
  }
  return rows.join('')||'<tr><td colspan="7">No matching login events in the retained journal.</td></tr>';
}
function historyPanel(){
 return frame('Login history','Events · current boot','span-12',
 '<div class="log-controls" id="accessFilters">'+
 '<select class="tui-select" name="account" aria-label="Account">'+options([['','All accounts'],['admin','Admin'],['root','Root']],historyFilters.account)+'</select>'+
 '<select class="tui-select" name="type" aria-label="Event type">'+options([['','All events'],...['login','web-failure','web-expired','web-revoked','web-replaced','web-logout','ssh-success','ssh-failure','ssh-revoked','ssh-expiry','ssh-enrolled','ssh-blocked'].map(x=>[x,x.replaceAll('-',' ')])],historyFilters.type)+'</select>'+
 ['source','when'].map((x,i)=>'<input type="search" class="tui-input" name="'+x+'" placeholder="'+(i?'Date or time':'Source address')+'" value="'+esc(historyFilters[x])+'">').join('')+'</div>'+
 '<div class="table-wrap service-scroll"><table class="data-table"><thead><tr><th>Time</th><th>Source</th><th>Account</th><th>Method</th><th>Fingerprint</th><th>Network</th><th>Event</th></tr></thead><tbody id="loginRecords">'+historyTable()+'</tbody></table></div>');
}
$('adminPage').addEventListener('input',ev=>{
 if(ev.target.closest('#accessFilters')){historyFilters[ev.target.name]=ev.target.value;$('loginRecords').innerHTML=historyTable();labelDataCells();}
});
async function accessAction(action,id){
 if(action==='access-refresh')return loadAccess();
 if(action.startsWith('session-')){
   const result=await sessionCall(action.slice(8),id);
   if(!result.sessions.some(x=>x.current))return window.management.expired('All sessions have been revoked.');
   return loadAccess();
 }
 const op=action.slice(6);
 if(op==='next'||op==='prev'){guardOffset=Math.max(0,guardOffset+(op==='next'?32:-32));return loadAccess();}
 if(op==='add')return openModal('Quarantine management source',form('quarantine',inp('source','Source IP address','','text','required maxlength=45')+'<p class="review-warning">This stops management access from that address until you explicitly release it. Include every known address of a compromised machine.</p>','Quarantine'));
 await diagnostic(op,id);closeModal();return loadAccess();
}

function accessPage(){return `<div class="admin-grid">${sessionControls()}${sshPanel()}${guardPanel()}${historyPanel()}
${frame('SSH / time-limited access','LAN only · IPv6/WAN closed','span-6 tall',form('ssh-lease',inp('publicKey','New public key (optional)','','text','maxlength=3071 autocomplete=off')+sel('leaseDuration','SSH lease lifetime',[['5','5 minutes'],['15','15 minutes'],['30','30 minutes'],['60','60 minutes']],'15')+inp('keyFingerprint','SSH public-key fingerprint','','text','required maxlength="160"')+sel('leaseUser','SSH identity',[['admin','admin (non-root)']],'admin'))+`<p class="cmd-note">Key-only leases are managed separately from the existing console and SSH access.</p>`)}
${frame('active SSH leases','revocable / fail closed','span-12 medium',`<div class="table-wrap"><table class="data-table"><thead><tr><th>USER</th><th>KEY FINGERPRINT</th><th>LEASE EXPIRY</th><th>STATE</th><th>CONTROL</th></tr></thead><tbody>${model.sshLeases.length?model.sshLeases.map(l=>`<tr><td>${esc(l.user)} / ${esc(l.port)}</td><td>${esc(l.fingerprint)}</td><td class="yellow" data-lease-expiry="${l.id}">${fmtTime(Math.max(0,Math.ceil((l.until-Date.now())/1000)))}</td><td>${pill('on','allowed')}</td><td>${btn('Revoke','lease-revoke',l.id,'negative')}</td></tr>`).join(''):'<tr><td colspan="5" class="dim">No SSH leases active</td></tr>'}</tbody></table></div>`)}
</div>`;}
function shellPage(){return `<div class="admin-grid shell-layout">${frame('WebShell / unprivileged PTY',shellOpen?pill('on','attached'):pill('off','offline'),'span-8 tall',`<div class="terminal-frame"><div class="term-status"><span>UID 2104 / no sudo / bounded PTY</span><span>${shellOpen?'ATTACHED':'DISCONNECTED'}</span></div><div class="term-output" role="log" tabindex="0" aria-label="Terminal output" id="termOutput" aria-live="polite">${shellHistory.map(s=>`<div>${esc(s)}</div>`).join('')}</div><form id="terminalForm" class="terminal-entry"><span class="t-user">termd@router:~$</span><input id="shellInput" autocomplete="off" spellcheck="false" ${!shellOpen?'disabled placeholder="Open a shell to enter commands"':''}></form></div>`)}
${frame('WebShell / controls','Disabled by default','span-4 tall',`${kv('Enabled',model.administration.webshellEnabled?pill('on','yes'):pill('off','no'))}${kv('Role','unprivileged UID 2104')}${kv('Time bound','web session expiry')}${kv('Root escalation',pill('off','not exposed'))}${kv('Backend','supervised isolated PTY')}<div class="form-actions">${btn(model.administration.webshellEnabled?'Disable WebShell':'Enable WebShell','shell-toggle','',model.administration.webshellEnabled?'negative':'')}${btn(shellOpen?'Disconnect':'Open shell','shell-connect')}${btn('Clear','shell-clear')}</div>`)}
</div>`;}
function servicesPage(){const services=serviceRows();return `<div class="admin-grid">${frame('Supervised services',services.length+' services · '+esc(serviceNote||'Management and s6')+' '+btn('Refresh','service-refresh'),'span-12 tall',`<div class="table-wrap service-scroll" tabindex="0" aria-label="Supervised services"><table class="data-table"><thead><tr><th>DAEMON</th><th>PURPOSE</th><th>STATE</th><th>PSS</th><th>CONTROL</th></tr></thead><tbody>${services.map(s=>`<tr><td>${esc(s.name)}</td><td>${esc(s.purpose)}</td><td>${pill(s.status==='running'?'on':s.status==='on-demand'?'warn':'off',s.status)}</td><td>${s.pss==='n/a'?'—':esc(s.pss)+' MiB'}</td><td>${s.protected?'<span class="dim">protected</span>':`${btn(s.enabled?'Stop':'Start','service-toggle',s.name)}`}</td></tr>`).join('')}</tbody></table></div>`)}</div>`;}
function ledsPage(){const a=model.administration;return `<div class="admin-grid">${frame('GPIO daemon / status patterns','kernel triggers · Config','span-6 tall',form('leds',sel('ledMode','LED behavior',[['normal','Normal status'],['dark','All noncritical LEDs dark'],['identify','Identify this device'],['breathing','Breathing (only if supported)']],a.ledMode)+sel('buttonMode','Former WPS button action',[['disabled','Disabled'],['leds','Toggle LEDs'],['wifi','Toggle Wi-Fi radios']],a.buttonMode))+`<p class="cmd-note">/etc/phoebus/gpio.conf</p>`)}
${frame('LED outputs','Kernel LED class','span-6 tall',(hardware().leds||[]).map(x=>kv(x.name,observed(x.brightness))).join('')||'<p class="cmd-note">No LED class outputs returned.</p>')}
</div>`;}
const backupSections={
 system:'hostname ntpHost ntp timezone',leds:'ledMode buttonMode',webaccess:'minutes two tailscale burst requests handshakes',
 sshpolicy:'adminLifetime adminIdle rootLifetime rootIdle rootEnabled adminTailscale rootTailscale',
 guard:'Failures Window Duration Flood Escalate Trusted',recovery:'seconds',accelerator:'mode',
 dns:'dns1 dns2 forceIoTDns forceGuestDns',ipv6:'ipv6 ipv6Mode ra wanAddress6 wanGateway6',
 sqm:'enabled algorithm interface down up natAware overhead mpu diffserv fairness',
 wifi:'enabled band2 band5 ssid2 ssid5 security clientIsolation',zone:'vlan subnet gateway dhcpStart dhcpEnd',
 radio:'enabled channel width power txpowerPercent suBeamforming muMimo ofdma twt airtimeFairness',services:'enabled',
 routes:'rows',forward:'forwards'
};
const backupTargets=Object.keys(backupSections).flatMap(k=>(['zone','wifi'].includes(k)?ZONE_ORDER:k==='radio'?['r24','r5']:k==='services'?['ntpd','kmsg-relay','gpio-daemon']:['router']).map(t=>k+'/'+t));
function restoreParams(key,c){
 if(!backupTargets.includes(key)||!c||Array.isArray(c)||typeof c!=='object')return null;
 const component=key.split('/')[0],params={};
 for(const field of backupSections[component].split(' ')){
   if(c[field]==null){if(component==='radio'||component==='sqm')continue;return null;}
   params[field]=c[field];
 }
 if(component==='radio'){
   if(!params.channel||!params.width||typeof params.enabled!=='boolean')return null;
   // Readback groups percentages into presets. Restore the exact value,
   // including exports from older firmware, without guessing missing power.
   if(c.powerAvailable!==false&&Number.isInteger(c.txpowerPercent)&&c.txpowerPercent>=1&&c.txpowerPercent<=100)
     params.power='custom';
   else {
     if(c.powerAvailable===false||!params.power||params.power==='custom')params.power='unchanged';
     delete params.txpowerPercent;
   }
 }
 if(component==='wifi'&&(!params.ssid2||!params.ssid5)||component==='zone'&&!params.gateway)return null;
 return params;
}
let restoreFile=null;
async function exportSettings(){
 const config={},skipped=[];
 for(const key of backupTargets){
  if(!isAuthed())return;
  try{
   const [component,target]=key.split('/');
   const {config:data}=await window.management.api('/settings/read','POST',{component,target});
   const values=restoreParams(key,data);
   if(values)config[key]=values;else skipped.push(key);
  }catch{skipped.push(key);}
 }
 if(!Object.keys(config).length)throw Error('No configuration sections readable.');
 download('phoebus-settings.json',JSON.stringify({format:'phoebus-settings-v2',config,skipped},null,2),'application/json');
 toast(Object.keys(config).length+' sections exported.'+(skipped.length?' Skipped '+skipped.join(', '):''));
}
async function loadBackup(file){
 restoreFile=null;
 if(!file||file.size>262144)throw Error('Choose a JSON export up to 256 KiB.');
 const value=JSON.parse(await file.text());
 if(!isAuthed())return;
 if(!['router-redacted-observation-v1','phoebus-settings-v2'].includes(value?.format)||!value.config)throw Error('Unsupported backup format.');
 const pairs=Object.entries(value.config).map(([key,c])=>[key,restoreParams(key,c)]).filter(x=>x[1]);
 if(!pairs.length)throw Error('No restorable settings.');
 restoreFile=new Map(pairs);
 openModal('RESTORE / SETTINGS',sel('restoreSection','Section',pairs.map(([k])=>[k,k]),pairs[0][0])+
 '<p>Review and apply one section at a time. Existing credentials are retained. '+(Object.keys(value.config).length-pairs.length)+' unsupported sections skipped.</p><div class="form-actions">'+btn('Cancel','cancel')+btn('Review section','restore-review','','primary')+'</div>');
}
function recoveryPanel(){
 const p=configurations.get('recovery/router')?.config;
 return frame('Rollback','Configuration changes','span-6 medium',!p?'Reading policy…':form('recovery',
 chk('timed','Require confirmation after apply',p.seconds!==0)+inp('seconds','Confirmation window · seconds',p.seconds||90,'number','min="15" max="600" required')+
 '<p class="cmd-note">15–600 seconds. With confirmation off, successful changes are saved immediately and may disconnect you. Failed applies still revert. Changes to this policy require confirmation within 90 seconds.</p>'));
}
function systemPage(){const a=model.administration;return `<div class="admin-grid">${frame('system / identity',observed(hardware().board||window.management.summary?.device?.platform),'span-6 tall',form('system',inp('hostname','Hostname',a.hostname,'text','required maxlength="63"')+inp('ntpHost','NTP upstream',a.ntpHost,'text','required')+chk('ntp','Enable time synchronization',a.ntp)+sel('timezone','Timezone',[['UTC','UTC'],['Asia/Kolkata','Asia/Kolkata'],['Europe/London','Europe/London']],a.timezone)))}
${frame('Running system','Kernel and storage providers','span-6 tall',
 kv('Board',observed(hardware().board))+kv('SoC compatible',observed(hardware().compatible))+
 kv('Architecture',observed(hardware().architecture))+kv('Running kernel',observed(hardware().kernel||window.management.summary?.device?.firmware_version))+
 kv('Linux usable RAM',readingMiB(window.management.snapshot?.memory_total_bytes))+
 kv('Physical flash partitions',(hardware().mtd||[]).length?readingMiB(hardware().mtd.reduce((n,p)=>n+p.bytes,0)):'Unavailable')+
 kv('Configuration storage',persistentMode()?'Persistent UBIFS':'RAM session')+
 kv('Firmware updates','Signed XPKG kernel-volume updates')+
 '<p class="cmd-note">Use xpkg firmware status to inspect the installed firmware transaction. Linux usable RAM excludes kernel and reserved memory.</p>')}
${frame('Backup & restart','Local administration','span-6 medium',`<p>Export supported public settings or restore a section from a JSON backup. Passwords, VPN profiles and private keys stay on the router.</p><div class="form-actions">${btn('Export settings','backup')}${btn('Restore settings','restore-open')}<input type="file" accept=".json,application/json" id="settingsFile" hidden></div><div class="form-actions">${btn('Reboot router','reboot-open','','negative')}</div>`)}
${recoveryPanel()}</div>`;}
function diagnosticsPage(){return submenu('diagnostics')+({tools:toolsPage,logs:logsPage}[sub.diagnostics]());}
function toolsPage(){return `<div class="admin-grid">${frame('bounded diagnostics','Bounded','span-6 tall',form('diagnostic',sel('tool','Utility',[['ping','Ping'],['traceroute','Traceroute'],['dns','DNS lookup'],['route','Route lookup']], 'ping')+inp('target','Hostname / IP','1.1.1.1','text','required maxlength="253" pattern="[A-Za-z0-9._:-]+"'),'Run')+`<div class="diagnostic-console" id="diagOutput">${esc(diagnosticOutput)}</div>`)}
${frame('diagnostic constraints','Limits','span-6 tall',`${kv('Ping','2 packets')}${kv('Traceroute','5 hops')}${kv('Time bound','1.8 seconds')}${kv('Output cap','4 KiB')}${kv('Expensive jobs','one concurrent')}${kv('Shell interpolation','forbidden')}`)}
${frame('policy verification','Isolation tests','span-12 compact',`<p class="section-desc">Verify VLAN, IPv4/IPv6, DNS and offload isolation.</p>${btn('Inspect network rules','goto-rules','camera')} ${btn('Inspect switch ports','goto-ports')}`)}</div>`;}

const diagnostic = (tool,target='') => window.management.api('/diagnostic','POST',{tool,target});
let supervision=[], serviceNote='', logQuery='', logLevel='all';
const journal = {journal:{},events:{}};
function readJournal(kind) {
  const stream=journal[kind];
  if (!isAuthed() || stream.busy || document.hidden) return;
  if (!window.management.state?.logs?.paging) {
    stream.error=window.management.state ? 'Boot journal requires updated router firmware.' : 'Waiting for the router…';
    displayJournal(kind);
    return;
  }
  stream.busy=true;
  stream.error='';
  async function read(){
    for(let page=0;page<240;page++){
      const result=await diagnostic(kind,stream.cursor||'start');
      if(journal[kind]!==stream || !isAuthed())return;
      if(result.reset){
        stream.cursor=''; stream.text=''; stream.rotated=true;
        continue;
      }
      if(typeof result.output!=='string')throw Error('Invalid journal page');
      stream.cursor=result.cursor||stream.cursor;
      stream.text=(stream.text||'')+result.output;
      if(stream.text.length>810000){stream.text='';stream.cursor='';stream.rotated=true;continue;}
      if(!result.more)return;
      if(page%12===0)displayJournal(kind);
      if(document.hidden || !onAccess()&&current!==(kind==='events'?'Events':'Logs'))return;
    }
    throw Error('Journal changed during transfer. Refresh to continue.');
  }
  read().catch(error=>{stream.error=error.message;}).finally(()=>{
    stream.busy=false;
    if(journal[kind]===stream)displayJournal(kind);
  });
}
function displayJournal(kind) {
  if(kind==='events'&&onAccess()&&$('loginRecords')){$('loginRecords').innerHTML=historyTable();labelDataCells();}
  if(kind==='events' && current==='Events' && $('eventRows')) renderEvents();
  if(kind==='journal' && current==='Logs') refreshLogs();
}
function logsPage(){
  return frame('System journal','Kernel and userspace · current boot','span-12',
    '<div class="log-controls"><input type="search" class="tui-input" id="logSearch" aria-label="Filter logs" placeholder="Search boot logs" value="'+esc(logQuery)+'">'+
    '<select class="tui-select" id="logLevel" aria-label="Log level">'+options([['all','All levels'],['info','Info'],['warn','Warnings'],['err','Errors'],['debug','Debug']],logLevel)+'</select>'+
    btn('Refresh','journal-refresh')+btn('Latest','journal-end')+btn('Export text','logs-export')+'</div>'+
    '<p id="logCount" class="cmd-note"></p><pre class="logs-view" id="logResults" tabindex="0" aria-label="System log records"></pre>');
}
function refreshLogs(){
  const box=$('logResults');
  if(!box)return;
  const stream=journal.journal;
  const lines=(stream.text||'').split('\n').filter(line=>line && line.toLowerCase().includes(logQuery.toLowerCase()) &&
    (logLevel==='all'||(logLevel==='err'?/\.(?:err|crit|alert|emerg)\b/i.test(line):line.includes('.'+logLevel))));
  const scroll=box.scrollTop;
  const text=lines.join('\n');
  if(box.textContent!==text)box.textContent=text;
  box.scrollTop=scroll;
  $('logCount').textContent=stream.error||((stream.busy?'Reading… · ':'')+lines.length+' records · Boot retained separately · Recent records rotate in RAM · Sensitive entries withheld');
}
function deviceEvents(text,clients){
  const identities=new Map();
  const fallback=new Map(clients.map(c=>[c.mac.toLowerCase(),{ip:c.ip,name:c.name===c.ip?'':c.name}]));
  const rows=[],seen=new Set();
  for(const line of text.split('\n')){
    const match=line.match(/router-event (login|web-[a-z]+|ssh-[a-z]+|wan-(?:up|down|bound|renew)|authorized|deauthorized|lease)\b\s*(.*)$/);
    if(!match)continue;
    const [,type,detail]=match, [id='',ip='',name='']=detail.trim().split(/\s+/);
    const row={time:line.slice(0,15),type,source:'Router'};
    if(type==='login'||type.startsWith('web-')||type.startsWith('ssh-')){
      row.label=type==='login'?'Administrator signed in':type.replace('-',' ');
      row.text=id||'Source unavailable';
    }
    else if(type.startsWith('wan-')){
      row.label={'wan-up':'WAN connected','wan-down':'WAN disconnected','wan-bound':'WAN DHCP lease acquired','wan-renew':'WAN DHCP lease renewed'}[type];
      row.text=[id,ip].join(' ');
    }else{
      const mac=id.toLowerCase();
      if(!/^(?:[\da-f]{2}:){5}[\da-f]{2}$/.test(mac))continue;
      if(type==='lease'){
        row.label=seen.has(mac)?'DHCP lease acknowledged':'Device registered';
        seen.add(mac);identities.set(mac,{ip,name});
      }else row.label=type==='authorized'?'Wi-Fi authorized':'Wi-Fi deauthorized';
      row.mac=mac;row.identity=identities.get(mac);
    }
    rows.push(row);
  }
  return rows.reverse().map(row=>{
    if(row.mac){
      const device=row.identity||identities.get(row.mac)||fallback.get(row.mac);
      row.text=[row.mac,device?.ip||'—',device?.name||'—'].join(' · ');
    }
    return row;
  });
}
function renderEvents(){
  if(!$('eventRows'))return;
  const feed=journal.events, entries=deviceEvents(feed.text||'',model.clients);
  const rows=[...observations.filter(x=>!entries.length||!['Session','WAN'].includes(x.label))
    .map(x=>({...x,time:new Date(x.time).toLocaleTimeString()})),...entries];
  const box=$('eventRows'),scroll=box.scrollTop;
  box.innerHTML=rows.map(x=>'<div class="record"><time>'+esc(x.time)+'</time><strong>'+esc(x.label)+'</strong><span>'+esc(x.text)+'</span></div>').join('')||'<p>No events yet.</p>';
  box.scrollTop=scroll;
  $('eventMeta').textContent=feed.error||rows.length+' events · Newest first within each source';
}
function eventPage(){
  return frame('Router activity','WAN · sign-in · Wi-Fi authorization · DHCP','span-12',
    '<div class="strip"><span id="eventMeta"></span>'+btn('Refresh','event-refresh')+'</div>'+
    '<div class="record headings"><span>Time</span><span>Event</span><span>MAC / IP / Hostname</span></div><div id="eventRows" tabindex="0" aria-label="Router events"></div>');
}
async function loadServices(){
  if(!window.management.state?.supervision || !isAuthed()){serviceNote='Full s6 inventory requires updated firmware.';return;}
  const revision=navigationRevision;
  try {
    const data=await diagnostic('services');
    if(revision!==navigationRevision||!isAuthed())return;
    supervision=data.services||[];
    serviceNote=data.truncated?'Service list truncated at the response limit.':'';
  }catch(error){if(revision===navigationRevision)serviceNote=error.message;}
  if(revision===navigationRevision)refreshAdmin();
}
function serviceRows(){
  const rows=new Map(model.services.map(s=>[s.name,{...s,status:s.status||(s.pid?'running':'unknown')}]));
  for(const s of supervision){
    const prev=rows.get(s.name)||{protected:true,purpose:'s6 supervised',pss:'n/a'};
    rows.set(s.name,{...prev,...s});
  }
  return [...rows.values()].sort((a,b)=>a.name.localeCompare(b.name));
}

function labelDataCells(){
 for(const table of $('adminPage').querySelectorAll('table.data-table,table.ts-table')){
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
    if (client) Object.assign(client,component==='reserve'?{reserved:config.reserved,reservedIp:config.ip}:config);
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
  if (page === 'wifi') return [...ZONE_ORDER.flatMap(zone => [['wifi',zone],['zone',zone]]),['radio','r24'],['radio','r5']];
  if (page === 'devices') {
    const visible = filteredDevices();
    const selected = visible.find(client => client.id === currentDevice) || visible[0];
    return selected ? ['deviceblock','reserve','device-route','rules'].map(component => [component,selected.mac]) : [];
  }
  if (page === 'network') {
    if (sub.network === 'policies') return model.clients.map(client => ['rules',client.mac]);
    if (sub.network === 'wireguard') return [
      ...['server','wg-ui0','wg-ui1','wg-ui2','wg-ui3'].map(target=>['wireguard',target]),
      ...model.clients.map(client => ['device-route',client.mac])
    ];
    const sections = {
      zones:ZONE_ORDER.flatMap(zone => [['zone',zone],['wifi',zone]]), wan:[['wan','router'],...ZONE_ORDER.map(zone=>['zone',zone])],
      adguard:[['adguard','router']],dns:[['dns','router'],...ZONE_ORDER.map(zone => ['zone',zone])],
      firewall:[['forward','router']],
      wireless:[['radio','r24'],['radio','r5'],...ZONE_ORDER.map(zone=>['wifi',zone])], routing:[['routes','router'],['ipv6','router'],['wireguard','all']],
      ipsec:[['ipsec','router']],
      tailscale:[['tailscale','router'],], sqm:[['sqm','router']], performance:[['performance','router']], hardware:[['accelerator','router']]
    };
    return sections[sub.network] || [];
  }
  if (page === 'administration') return ({access:[['webaccess','router'],['guard','router'],['sshpolicy','router'],['sshlease','all'],['terminal','router']],shell:[['terminal','router']],services:[['services','ntpd'],['services','kmsg-relay'],['services','gpio-daemon']],leds:[['leds','router']],system:[['system','router'],['recovery','router']]})[sub.administration] || [];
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
    // Refill either slot as it opens. Reserve capacity for auth and telemetry.
    let next = 0;
    async function worker() {
      while (next < requests.length && revision === navigationRevision && isAuthed()) {
        const [component,target] = requests[next++];
        try { await readConfig(component,target,revision); }
        catch (error) {
          if (revision === navigationRevision && isAuthed())
            configurationErrors.set(configKey(component,target),error.message);
        }
      }
    }
    await Promise.all([worker(), worker()]);
    if (revision === navigationRevision && page === 'network' && sub.network === 'tailscale') {
      try { await refreshTailscale(); } catch(error){toast(error.message);}
    }
    if(revision===navigationRevision && page==='network' && sub.network==='tailscale') {
      const client=model.clients.find(c=>c.current&&c.id===policyDevice)||model.clients.find(c=>c.current);
      if(client&&model.tailscale.exitNode)await readConfig('device-route',client.mac).catch(()=>{});
    }
    if(revision===navigationRevision&&onAccess())await loadAccess();
    if(revision===navigationRevision&&page==='network'&&sub.network==='adguard')await loadAdguard();
    if(revision===navigationRevision && page==='network'&&sub.network==='sqm')await refreshSqm();
    if(revision===navigationRevision && page==='administration'&&sub.administration==='services')await loadServices();
  } finally {
    configLoading = false;
    if (revision === navigationRevision) refreshAdmin();
    else loadConfigs();
  }
}
function formAdapter(type, values) {
  if(type==='ipsec')return [type,'router',{password:'',...values}];
  if(type.startsWith('reserve:'))return ['reserve',type.slice(8),{reserved:true,ip:values.ip.trim()}];
  if(type==='performance'){
    const {governor:g,frequencyKhz:f,boost,timingValidated}=values,m=g==='userspace',t=[1400000,1600000].includes(+f)&&(m||g==='performance');
    return [type,'router',{governor:g,frequencyKhz:m||t?+f:0,boost:t&&!!boost,timingValidated:!m&&!!timingValidated}];
  }
  if(type==='recovery')return ['recovery','router',{seconds:values.timed?+values.seconds:0}];
  if(type==='webaccess')return [type,'router',{...values,minutes:Number(values.minutes),burst:+values.burst,requests:+values.requests,handshakes:+values.handshakes}];
  if(type==='guard')return [type,'router',{...values,Failures:+values.Failures,Window:+values.Window,Duration:+values.Duration,Flood:+values.Flood}];
  if(type==='ssh-policy')return ['sshpolicy','router',{...values,adminLifetime:+values.adminLifetime,adminIdle:+values.adminIdle,rootLifetime:+values.rootLifetime,rootIdle:+values.rootIdle}];
  if (type.startsWith('wifi:')) return ['wifi',type.split(':')[1],{...values,clientIsolation:type==='wifi:home'?(values.clientIsolation??false):true}];
  if (type.startsWith('zone:')) return ['zone',type.split(':')[1],values];
  if (type.startsWith('radio:')) {const target=type.split(':')[1],params={...values,power:model.radios[target].powerAvailable===false?'unchanged':values.power};if(params.power!=='custom')delete params.txpowerPercent;for(const key of ['suBeamforming','muMimo','ofdma','twt','airtimeFairness'])if(typeof model.radios[target][key]!=='boolean')delete params[key];return ['radio',target,params];}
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
  if (type === 'sqm') return ['sqm','router',{...values,down:Number(values.down),up:Number(values.up),overhead:Number(values.overhead),mpu:Number(values.mpu)}];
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
    // Older firmware has a fixed 90-second window and no recovery adapter.
    const seconds=current.confirm_seconds??90;
    pending = {component,target,revision:current.revision,idempotency_key:crypto.randomUUID(),params};
    const publicValues = Object.fromEntries(Object.entries(params).map(([key,value]) => [key,/password|private|config|publicKey/i.test(key)||component==='adguard'&&key==='body' ? (value ? '[supplied]' : '[unchanged]') : value]));
    const subject=model.clients.find(c=>c.mac===target);
    const identity=subject?'<p class="section-desc">'+esc([subject.name,subject.ip,subject.mac].join(' · '))+'</p>':'';
    openModal('REVIEW / ' + component.toUpperCase(), `${identity}<pre class="broker-preview">${esc(JSON.stringify(publicValues,null,2))}</pre><div class="review-warning">${component==='performance'&&params.boost?'Boost ends on reboot.':persistentMode()?'Confirmed changes survive reboot.':'Changes are temporary until reboot.'} The router validates and applies this change. ${seconds?'Confirm within '+seconds+' seconds after apply or the previous settings will be restored.':'Confirmation is disabled. Successful changes are saved immediately.'} Forwarding changes temporarily pause acceleration during apply.</div><div class="form-actions">${btn('Cancel','cancel')}${btn('Apply change','config-apply','','primary')}</div>`);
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
  } catch (error) { toast(({reservation_conflict:'Another device owns this address.',reservation_outside_zone:'Use a host address in the device subnet, excluding the gateway.',reservation_check_failed:'Cannot verify leases or neighbors. Try again.',wireguard_subnet_conflict:'Choose a subnet outside Home, IoT and Guest.',wireguard_invalid_subnet:'Enter a network address and prefix, for example 192.0.2.0/24.'})[error.code]||'Apply response. '+error.message); }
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
      if(current==='Topology')topology.mount();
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
  const rev=navigationRevision;
  const state = await window.management.api('/tailscale');
  if(rev!==navigationRevision||!isAuthed())return;
  const {enabled,...status}=state;
  Object.assign(model.tailscale,{node:'',tailnet:'',addresses:[],version:'',peers:[]},status);
  return state;
}
async function pairTailscale() {
  try {
    const state = await window.management.api('/tailscale/login','POST',{});
    const {enabled,...status}=state;
  Object.assign(model.tailscale,{node:'',tailnet:'',addresses:[],version:'',peers:[]},status);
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

const unsupportedActions = new Set();
function gateControls() {
  for (const button of document.querySelectorAll('[data-act]')) {
    button.disabled = unsupportedActions.has(button.dataset.act);
    if (['client-block','client-reserve'].includes(button.dataset.act)) {
      const component = button.dataset.act === 'client-block' ? 'deviceblock' : 'reserve';
      button.disabled = !configurations.has(configKey(component, clientTarget(button.dataset.id)));
    }
    if (button.disabled) button.title = 'This recovery operation is not available in the web console.';
  }
  for(const button of document.querySelectorAll('[data-act="ts-copy-ip"],[data-act="ts-ping"]')){
    const peer=model.tailscale.peers.find(item=>item.id===button.dataset.id);
    button.disabled=!peer?.ipv4;
  }
  for (const element of document.querySelectorAll('form[data-form]')) {
    if(element.dataset.form.startsWith('radio:')){const radio=model.radios[element.dataset.form.split(':')[1]],power=element.querySelector('[name=power]'),custom=element.querySelector('[name=txpowerPercent]');if(power&&radio.powerAvailable===false){power.disabled=true;power.title='The running driver does not expose the TX power percentage MIB. Channel and width remain configurable.';}if(custom)custom.disabled=radio.powerAvailable===false;}
    if(element.dataset.form==='ipsec')element.elements.password.disabled=element.elements.auth.value==='pubkey';
    if(element.dataset.form==='ipv6')ipv6Fields();
    if(element.dataset.form==='performance'){
      const fields=element.elements,g=fields.governor.value,manual=g==='userspace',perf=g==='performance'&&configurations.get('performance/router')?.config.performanceBoost,f=fields.frequencyKhz;
      f.disabled=!manual&&!perf;
      f.options[0].hidden=perf;
      if(perf&&f.value==='900000')f.value='1200000';
      fields.timingValidated.closest('.form-row').hidden=manual;
      fields.timingValidated.disabled=manual;
      fields.timingValidated.required=!manual;
      if(manual)fields.timingValidated.checked=false;
      if(fields.boost){
        const khz=f.value,box=fields.boost;
        const row=box.closest('.form-row');
        box.disabled=f.disabled||!['1400000','1600000'].includes(khz);
        row.hidden=box.disabled;
        if(box.disabled||box.dataset.rate!==g+khz)box.checked=false;
        box.dataset.rate=g+khz;
        box.required=!box.disabled;
        if(!box.disabled)row.querySelector('label').textContent=khz==='1600000'
          ?'Enable Super Boost at 1600 MHz'
          :'Enable Normal Boost at 1400 MHz';
      }
    }
    if(element.dataset.form==='recovery')element.elements.seconds.disabled=!element.elements.timed.checked;
    if(element.dataset.form==='tailscale'){const exit=element.querySelector('[name=exitNode]');const lan=element.querySelector('[name=allowLanAccess]');if(lan)lan.disabled=false;if(exit?.value&&lan){lan.checked=true;lan.disabled=true;lan.title='Required to keep LAN administration reachable while using an exit node';}}
    if(element.dataset.form==='wifi:iot'){const isolation=element.querySelector('[name=clientIsolation]');if(isolation){isolation.checked=true;isolation.disabled=true;isolation.title='Mandatory isolation for this zone';}}
    const values = valForm(element);
    const adapter = formAdapter(element.dataset.form, values);
    const ready = element.dataset.form!=='ts-peer-admin' && (!adapter || (!configurationErrors.has(configKey(adapter[0],adapter[1])) && (configurations.has(configKey(adapter[0],adapter[1])) || configurations.has(configKey(adapter[0],'all')))));
    if (adapter && (!element.dataset.configRevision || element.dataset.configKey!==configKey(adapter[0],adapter[1]))) element.dataset.configRevision=configurations.get(configKey(adapter[0],adapter[1]))?.revision||'';
    if(adapter)element.dataset.configKey=configKey(adapter[0],adapter[1]);
    for (const button of element.querySelectorAll('button[type=submit]')) {
      button.disabled = !ready || !isAuthed();
      button.title = ready ? 'Validate and review this configuration' : 'Waiting for the native configuration adapter';
    }
  }
}

function render(){if(page==='dashboard')return;const savedScroll=$('adminPage').querySelector('.service-scroll,#logResults')?.scrollTop||0;const view=page+(sub[page]?':'+sub[page]:'');const sameView=$('adminPage').dataset.layout===view;const detailStates=sameView?new Map(Array.from($('adminPage').querySelectorAll('details'),item=>[item.id||item.className,item.open])):new Map();$('adminPage').dataset.layout=view;const content={wifi:wifiPage,devices:devicesPage,network:networkPage,administration:administrationPage,diagnostics:diagnosticsPage}[page]?.();if(!content)return;const failed=pageConfigs().filter(([component,target])=>configurationErrors.has(configKey(component,target)));const warning=failed.length?'<div class="review-warning" role="alert">Configuration reads failed. '+failed.map(([component,target])=>esc(component+'/'+target+' — '+configurationErrors.get(configKey(component,target)))).join('; ')+' '+btn('Retry configuration','config-reload')+'</div>':'';$('adminPage').innerHTML=warning+content;labelDataCells();gateControls();for(const detail of $('adminPage').querySelectorAll('details')){const key=detail.id||detail.className;if(detailStates.has(key))detail.open=detailStates.get(key);}if(!sameView&&matchMedia('(max-width:740px)').matches){$('adminPage').querySelectorAll('.vpn-route-history').forEach(d=>d.open=false);}const st=$('adminPage').querySelector('.section-tabs');if(st){const a=st.querySelector('.section-tab.active');if(a){const ax=a.offsetLeft-st.offsetLeft;st.scrollLeft=Math.max(0,ax-(st.clientWidth-a.offsetWidth)/2);}}if(page==='network'&&sub.network==='tailscale')refreshTailSearch();if(page==='diagnostics'&&sub.diagnostics==='logs')refreshLogs();const scrollBox=$('adminPage').querySelector('.service-scroll,#logResults');if(scrollBox&&sameView)scrollBox.scrollTop=savedScroll;if(page==='administration'&&sub.administration==='shell'&&shellOpen){const out=$('termOutput');if(out)out.scrollTop=out.scrollHeight;}}
function openMenu(){openModal('PHOEBUS / MENU',`<div class="menu-grid">${tabs.map(([id,key,label,description])=>`<button class="menu-target" data-ui-nav="${id}"><strong>[${key}]</strong> ${esc(label)}<small>${esc(description)}</small></button>`).join('')}</div>`);}
function handleAction(action,id) {
  if(action.startsWith('map-'))return topology.command(action,id);
  const run = promise => Promise.resolve(promise).catch(error => toast(error.message));
  if(handleSSHAction(action,id)||handleAdguardAction(action,id))return;
  if(action==='access-refresh'||action.startsWith('session-')||action.startsWith('guard-'))return run(accessAction(action,id));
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
    case 'goto-ports': navigate('Ethernet ports'); break;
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
      openModal('IMPORT / WIREGUARD',`<label class="field-label" for="wgProfileFile">WireGuard .conf</label><input class="tui-input" id="wgProfileFile" type="file" accept=".conf,.txt,text/plain"><p class="cmd-note">Profile limit 8 KiB. Import stores the profile disabled. Enable it separately after review. Each profile can run independently.</p>${btn('Review profile','wg-profile-parse')}`);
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
    case 'lease-edit': return run(editReservation(clientById($('leaseDevice').value)));
    case 'client-reserve': return run(editReservation(clientById(id)));
    case 'unreserve': {
      const r=configurations.get(configKey('reserve',id));
      if(r)run(reviewConfig('reserve',id,{reserved:false,ip:r.config.ip},r.revision));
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
    case 'open-topology': navigate('Topology'); break;
    case 'open-policies': navigate('Device rules'); break;
    case 'sqm-refresh': run(refreshSqm().then(refreshAdmin)); break;
    case 'ts-refresh': run(refreshTailscale().then(refreshAdmin)); break;
    case 'event-refresh': readJournal('events'); break;
    case 'journal-refresh': readJournal('journal'); break;
    case 'journal-end': $('logResults').scrollTop=$('logResults').scrollHeight;break;
    case 'service-refresh': run(loadServices());break;
    case 'routes-live': run(runDiagnostic({tool:id,target:''}));break;
    case 'route-add': newRouteEditor(id); break;
    case 'route-edit': case 'route-copy': {
      const row=model.routes.find(r=>r.id===id);
      if(row)newRouteEditor(row.destination.includes(':')?'6':'4',row,action==='route-copy');
      break;
    }
    case 'route-delete': {
      const table=configurations.get('routes/router');
      if(table)run(reviewConfig('routes','router',{rows:table.config.rows.filter(r=>r.id!==id)},table.revision));
      break;
    }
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
    case 'backup': run(exportSettings());break;
    case 'restore-open': {
      const input=$('settingsFile');
      input.value='';input.onchange=()=>run(loadBackup(input.files[0]));input.click();break;
    }
    case 'restore-review': {
      const key=$('restoreSection').value,params=restoreFile?.get(key);
      if(params){closeModal();run(reviewConfig(...key.split('/'),params));}
      break;
    }
    case 'reboot-open':
      openModal('REBOOT / ROUTER','<p>Disconnect all clients and restart the router? Saved settings and keys will be retained.</p><div class="form-actions">'+btn('Cancel','cancel')+btn('Reboot now','reboot-now','','negative')+'</div>');break;
    case 'reboot-now':
      closeModal();run(diagnostic('reboot','confirm').then(()=>window.management.expired('Restart requested. Reconnect after the router boots.')));break;
    case 'logs-export': download('router-boot.log',journal.journal.text||'','text/plain');break;
    case 'demo-logout': window.management.logout(); break;
    case 'wifi-confirm': finishWifi('confirm'); break;
    case 'wifi-revert': finishWifi('revert'); break;
    default: toast('This operation is not supported by the running backend.');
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
    if(type==='performance'&&values.governor!=='userspace'&&!values.timingValidated)return toast('Verify manual transitions and LX timing first.');
    if(type==='performance'&&[1400000,1600000].includes(+values.frequencyKhz)&&!values.boost)
      return toast('Confirm boost for the selected frequency first.');
    if(type==='ssh-key')return reviewConfig('sshkey',values.account,{action:'enroll',publicKey:values.publicKey,label:values.label,deviceIdentity:values.deviceIdentity});
    if(type==='quarantine')return await accessAction('guard-quarantine',values.source.trim());
    if(type==='map-acl')return await topology.submit(element,values);
    if(type.startsWith('reserve:')&&model.clients.some(c=>c.current&&[c.ip,c.alternateIp].includes(values.ip.trim())&&c.mac!==type.slice(8)))return toast('Another device uses this address.');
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
    if(type==='route-add')return editRoute(element,values);
    if(type.startsWith('zone:'))Object.assign(values,zoneParams(values));
    const adapter=formAdapter(type,values);
    if (!adapter) return toast('This form has no supported backend operation.');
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

function tick(){if(page==='network'&&sub.network==='performance')performanceTelemetry();if(configTransaction?.state==='pending_confirmation'&&$('confirmClock'))$('confirmClock').textContent=fmtTime(Math.max(0,Math.ceil((configTransaction.remaining_ms-(performance.now()-configSeen))/1000)));if(wifiTransaction?.state==='pending_confirmation'&&$('confirmClock'))$('confirmClock').textContent=fmtTime(Math.max(0,Math.ceil((wifiTransaction.remaining_ms-(performance.now()-wifiSeen))/1000)));sessionValid=remainingSession()>0;const text=$('sessionCountdown');if(text){text.textContent=sessionValid?fmtTime(remainingSession()):'EXPIRED';text.className=sessionValid?'timer':'frozen';}}
let wifiTransaction=null,wifiTimer=null,wifiSeen=0;
async function submitWifi(){if(!pending)return;const request={...pending};closeModal();try{const result=await window.management.api('/wifi/ssid','POST',request);wifiTransaction=result;wifiSeen=performance.now();if(result.state==='idle'||result.state==='committed'||result.state==='reverted'){toast('SSIDs are already configured.');return;}openConfirm();}catch(e){if(e.status&&e.status<500){toast('SSID change rejected: '+e.message);if(e.status!==401)window.management.refresh();return;}toast('Apply response: '+e.message+'. Checking router transaction state.');}pollWifi();}
async function pollWifi(){if(wifiTimer)clearTimeout(wifiTimer);wifiTimer=null;if(!window.management.remaining())return;try{const result=await window.management.api('/wifi/transaction');wifiTransaction=result;wifiSeen=performance.now();if(['applying','pending_confirmation','rolling_back'].includes(result.state)){openConfirm();wifiTimer=setTimeout(pollWifi,1500);}else{confirming=null;closeModal();await window.management.refresh();render();toast(result.state==='committed'?(result.persistent?'SSID change saved persistently.':'SSID change confirmed in RAM.'):result.state==='reverted'?'Previous SSIDs restored.':result.state==='recovery_failed'?'Radio recovery failed; use SSH/console to inspect.':'No pending SSID change.');}}catch(e){if(e.status===401)return;wifiTimer=setTimeout(pollWifi,2000);}}
async function finishWifi(action){if(!wifiTransaction?.transaction_id)return;try{await window.management.api('/wifi/'+action,'POST',{transaction_id:wifiTransaction.transaction_id});}catch(e){toast('Transaction: '+e.message);}pollWifi();}
window.addEventListener('router:logout',()=>{if(wifiTimer)clearTimeout(wifiTimer);wifiTimer=null;wifiTransaction=null;confirming=null;});
// Delegated handlers keep every rebuilt page and modal interactive.
document.addEventListener('click',event=>{const subEl=event.target.closest('[data-sub]');if(subEl){const [group,id]=subEl.dataset.sub.split(':');setSub(group,id);return;}const navEl=event.target.closest('[data-ui-nav]');if(navEl){setPage(navEl.dataset.uiNav);return;}const action=event.target.closest('[data-act]');if(action){event.preventDefault();handleAction(action.dataset.act,action.dataset.id);}},true);
$('adminPage').addEventListener('change',event=>{if(event.target.name==='leaseDevice')currentDevice=event.target.value;if(event.target.closest('form[data-form]'))inlineDirty=true;if(event.target.name==='lanDevice'){
    policyDevice=event.target.value;
    readConfig('device-route',clientTarget(policyDevice)).then(gateControls).catch(err=>toast(err.message));
  }
  gateControls();
  if(event.target.name==='channel'){const f=event.target.closest('form[data-form^="radio:"]');if(f){const r=model.radios[f.dataset.form.split(':')[1]],w=f.querySelector('[name=width]'),previous=Number(w.value),widths=radioWidths(r,event.target.value);w.innerHTML=widths.map(n=>`<option value="${n}">${n} MHz</option>`).join('');if(widths.includes(previous))w.value=String(previous);}}const picker=event.target.closest('select[data-subpicker]');if(picker)setSub(picker.dataset.subpicker,picker.value);});
$('adminPage').addEventListener('keydown',event=>{const r=event.target.closest('.ts-machine-row');if(r&&(event.key==='Enter'||event.key===' ')){event.preventDefault();tsSelected=r.dataset.peer;render();refreshTailSearch();}});
$('adminPage').addEventListener('submit',event=>{const el=event.target;if(el.id==='terminalForm'){event.preventDefault();const input=$('shellInput');const v=input.value;input.value='';handleShell(v);return;}if(el.matches('form[data-form]')){event.preventDefault();handleForm(el);}});
$('adminOverlay').addEventListener('submit',event=>{if(event.target.matches('form[data-form]')){event.preventDefault();handleForm(event.target);}});
$('adminPage').addEventListener('input',event=>{if(event.target.name==='txpowerPercent'&&event.target.closest('form[data-form^="radio:"]'))event.target.closest('form').querySelector('[name=power]').value='custom';if(event.target.name==='leaseDevice')currentDevice=event.target.value;if(event.target.closest('form[data-form]'))inlineDirty=true;if(event.target.id==='deviceSearch'){deviceSearch=event.target.value;navigationRevision++;loadConfigs();const start=event.target.selectionStart;render();$('deviceSearch').focus();$('deviceSearch').setSelectionRange(start,start);}else if(event.target.id==='logSearch'){logQuery=event.target.value;refreshLogs();}else if(event.target.id==='tsSearch'){tsSearch=event.target.value;refreshTailSearch();}});
$('adminPage').addEventListener('change',event=>{if(event.target.name==='power'&&event.target.closest('form[data-form^="radio:"]')){const form=event.target.closest('form'),radio=model.radios[form.dataset.form.split(':')[1]],preset={low:35,medium:70,high:100,unchanged:radio.txpowerPercent};if(preset[event.target.value])form.querySelector('[name=txpowerPercent]').value=preset[event.target.value];gateControls();}if(event.target.id==='device'&&page==='network'&&sub.network==='wireguard'){policyDevice=event.target.value;render();}else if(event.target.id==='deviceZone'){deviceZone=event.target.value;setPage('devices');}else if(event.target.id==='policyDevice'){policyDevice=event.target.value;render();}else if(event.target.id==='logLevel'){logLevel=event.target.value;refreshLogs();}else if(event.target.id==='tsFilter'){tsFilter=event.target.value;refreshTailSearch();}});
$('adminDialogClose').addEventListener('click',()=>{if(confirming){openConfirm();toast('Confirm or roll back the pending change.');}else closeModal();});
$('adminOverlay').addEventListener('click',e=>{if(e.target===$('adminOverlay')&&!confirming)closeModal();});
$('backToTop').addEventListener('click',()=>{$('adminPage').scrollTo({top:0,behavior:'smooth'});});
$('monitorOptions').addEventListener('click',()=>{$('menuButton').dispatchEvent(new Event('monitor-options'));});
document.addEventListener('keydown',e=>{if(!isAuthed()||e.ctrlKey||e.metaKey||e.altKey)return;if(e.key==='Escape'&&!$('adminOverlay').hidden){e.preventDefault();e.stopImmediatePropagation();if(confirming){openConfirm();return;}closeModal();return;}if(!$('adminOverlay').hidden||!$('overlay').hidden)return;const t=document.activeElement?.tagName;if(['INPUT','SELECT','TEXTAREA'].includes(t)||document.activeElement?.isContentEditable)return;const key=e.key.toLowerCase();const chosen=tabs.find(x=>x[1]===key);if(chosen){e.preventDefault();e.stopImmediatePropagation();setPage(chosen[0]);}else if(key==='m'){e.preventDefault();e.stopImmediatePropagation();openMenu();}},true);
window.addEventListener('router:summary',()=>{if(page==='administration'&&sub.administration==='system')refreshAdmin();});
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
 const blockedByMac=new Map(model.clients.map(c=>[c.mac,c.blocked]));
 model.clients=(v.devices?.items||[]).map(c=>({...c,medium:c.medium||'link unknown',rx:'n/a',tx:'n/a',signal:null,blocked:blockedByMac.get(c.mac)??false,reserved:configurations.get(configKey('reserve',c.mac))?.config.reserved,reservedIp:configurations.get(configKey('reserve',c.mac))?.config.ip}));
 model.services=model.services.filter(service=>!service.protected).concat((v.services||[]).map(x=>({...x,purpose:{mgmtd:'Supervisor',authd:'Argon2id and sessions',webd:'HTTPS and API',statsd:'Read-only sampler',configd:'Configuration gate'}[x.name]||'Service',pss:x.pss_kib==null?'n/a':(x.pss_kib/1024).toFixed(2),protected:true})));
 if(onAccess()&&!inlineDirty&&!globalModal&&!configLoading)loadAccess();
 if(current==='Topology')topology.sync();
 if(current==='Logs'||current==='Events')readJournal(current==='Logs'?'journal':'events');
 if(page==='administration'&&sub.administration==='services')loadServices();
 if(page==='network'&&sub.network==='tailscale'&&!inlineDirty&&!globalModal&&!configLoading){
   const c=model.clients.find(x=>x.current&&x.id===policyDevice)||model.clients.find(x=>x.current);
   if(c&&model.tailscale.exitNode&&!configurations.has(configKey('device-route',c.mac)))loadConfigs();
   else refreshTailscale().then(refreshAdmin).catch(()=>{});
 }
 if(page==='network'&&sub.network==='wireless'&&!inlineDirty&&!globalModal)loadConfigs();
 if(page==='devices' && pageConfigs().some(([c,t])=>!configurations.has(configKey(c,t))))loadConfigs();
 $('managementStatus').textContent=v.persistent_storage?'PERSISTENT / CONFIGURATION':'RAM / CONFIGURATION';refreshAdmin();
});
let linkView;
window.addEventListener('router:snapshot',({detail})=>{
 const i=detail.interfaces||[],lan=i.find(x=>x.id==='lan'),wan=i.find(x=>x.id==='wan');
 if(lan?.ipv4_address)model.zones.home.gateway=lan.ipv4_address;if(wan&&!configurations.has(configKey('wan'))){model.network.wanAddress=wan.ipv4_address||'';model.network.wanMtu=wan.mtu??1500;}
 if(page==='network'&&['hardware','wan'].includes(sub.network)){
  const key=JSON.stringify(i.map(x=>[x.id,x.name,x.carrier,x.ipv4_address,x.mtu]));
  if(key!==linkView)refreshAdmin();
  linkView=key;
 }else linkView=null;
});
window.addEventListener('router:logout',()=>{linkView=null;topology.reset();restoreFile=null;sessions=[];guardState=adguardData=null;sshInventory={keys:[],sessions:[]};historyFilters={account:'',type:'',source:'',when:''};clearTimeout(configTimer);clearTimeout(tailscaleTimer);clearTimeout(terminalTimer);configTransaction=null;configurations.clear();configurationErrors.clear();sessionValid=false;shellOpen=false;closeModal();journal.events={};journal.journal={};supervision=[];serviceNote='';logQuery='';logLevel='all';tsSelected=tsSearch='';tsFilter='all';model.tailscale={peers:[]};model.deviceRoutes={};model.wireguard.profiles=[];model.clients=[];model.services=[];model.tailscale.peers=[];model.wireguard.peers=[];model.sshLeases=[];setPage('dashboard');});
// The diagram is a view of native routes and rules. Gestures change only a
// draft. reviewConfig re-reads the revision before accepting any mutation.
const topology=(()=>{
  let layer='policy',selected='',zoom=1,offsets=new Map(),history=[],future=[];
  let serial=0, draft=null, route=null, rules=null, loading=false, problem='',drag=null;
  const clients=()=>model.clients.filter(c=>c.current===true);
  const chosen=()=>clients().find(c=>c.mac===selected);
  const label=c=>c.name||c.ip||c.mac;
  const active=()=>current==='Topology'&&isAuthed()&&$('mapCanvas');
  function reset(){
    serial++;selected='';draft=route=rules=drag=null;offsets.clear();history=[];future=[];loading=false;problem='';zoom=1;layer='policy';
  }
  function view(){
    return '<section class="network-map"><div class="map-tools"><div class="ranges">'+
      ['policy','physical'].map(x=>'<button data-map="'+x+'" aria-pressed="'+(layer===x)+'">'+(x==='policy'?'Policies':'Physical')+'</button>').join('')+
      '</div><div class="map-actions">'+[['undo','Undo'],['redo','Redo'],['minus','−'],['plus','+'],['fit','Fit'],['reset','Arrange'],['refresh','Refresh']].map(([id,title])=>'<button class="tui-btn" data-map="'+id+'">'+title+'</button>').join('')+
      '</div></div><div class="map-layout"><div id="mapCanvas" tabindex="0" aria-label="Connection map"><div id="mapSpace"><div id="mapPlane"></div></div></div><aside id="mapInspector"></aside></div></section>';
  }
  function paths(){
    const ts=model.tailscale;
    return [{id:'direct',name:'Direct WAN',detail:window.management.snapshot?.interfaces?.find(i=>i.id==='wan')?.name||'WAN'},
      ...model.wireguard.profiles.filter(p=>p.enabled).map(p=>({id:p.id,name:p.name,detail:'WireGuard · '+p.id})),
      ...(ts.exitNode&&ts.enabled?[{id:'tailscale',name:'Tailscale exit',detail:ts.exitNode}]:[])];
  }
  function edit(next){
    history.push(draft);if(history.length>32)history.shift();
    draft=next;future=[];draw();
  }
  function connect(id){
    if(!route||!chosen()||!paths().some(x=>x.id===id))return;
    const wg=id.startsWith('wg-ui');
    const profile=model.wireguard.profiles.find(x=>x.id===id);
    const all=!wg||/(^|[,\s])0\.0\.0\.0\/0([,\s]|$)/.test(profile?.allowedIps||'');
    edit({via:id,mode:all?'all':'allowed',exitNode:id==='tailscale'?model.tailscale.exitNode:'',failClosed:id!=='direct'});
  }
  async function select(mac,reload=false){
    const id=++serial;
    selected=mac;draft=route=rules=null;history=[];future=[];loading=true;problem='';draw();
    try{
      if(reload){
        await Promise.all([readConfig('wireguard','all'),readConfig('tailscale')]);
        if(id!==serial||!active())return;
      }
      if(!mac||!chosen())return;
      const [path,acl]=await Promise.all([readConfig('device-route',mac),readConfig('rules',mac)]);
      if(id!==serial||!active())return;
      route=path;rules=acl;draft={...path.config};
    }catch(err){if(id===serial)problem=err.message;}
    finally{if(id===serial){loading=false;draw();}}
  }
  function mount(){
    if(!active())return;
    select(chosen()?.mac||clients()[0]?.mac||'',true);
  }
  function sync(){
    if(!active()||drag||globalModal)return;
    const picker=$('wiredClient');
    const changed=picker&&(picker.options.length!==clients().length||clients().some((c,i)=>picker.options[i]?.value!==c.mac||picker.options[i]?.text!==label(c)+' · '+c.ip));
    if(!chosen()&&(selected||clients().length))return select(clients()[0]?.mac||'',true);
    if(!$('mapPlane').childElementCount)return mount();
    draw(Boolean(changed));
  }
  function diagram(){
    const nodes=[],edges=[];
    const node=(id,col,row,title,detail,kind,action='',value='',on=false)=>{
      const [x,y]=offsets.get(layer+id)||[32+col*300,38+row*117];
      nodes.push({id,x,y,title,detail,kind,action,value,on});
    };
    const link=(from,to,emphasis=false)=>edges.push({from,to,emphasis});
    const list=clients();
    if(layer==='physical'){
      const interfaces=window.management.snapshot?.interfaces||[],wan=interfaces.find(x=>x.id==='wan');
      node('wan',0,1,'Internet',wan?.carrier?wan.ipv4_address||'Link up':wan?'No carrier':'Unknown','WAN','page','Internet');
      node('router',1,1,'Router',interfaces.find(x=>x.id==='lan')?.ipv4_address||'LAN bridge','Gateway','page','System');
      link('wan','router',wan?.carrier);
      const links=new Map();
      for(const port of interfaces.filter(x=>/^lan[1-4]$/.test(x.id))){
        links.set(port.name,port.id);
        node(port.id,2,links.size-1,'LAN '+port.id.slice(3),port.carrier?'Link up':'No carrier',port.name,'page','Ethernet ports');
        link('router',port.id,port.carrier);
      }
      for(const [key,band] of [['wlan0','band5'],['wlan1','band2']]){
        const radio=window.management.state?.wifi?.home?.[band];
        links.set(key,key);
        node(key,2,links.size-1,band==='band5'?'5 GHz':'2.4 GHz',radio?.carrier?'Channel '+(radio.channel||'—'):'No active AP reported',key,'page','Wireless');
        link('router',key,radio?.carrier);
      }
      list.forEach((c,i)=>{
        const parent=links.get(c.medium)||[...links.keys()].find(k=>k.startsWith('wlan')&&c.medium?.startsWith(k));
        node('c'+i,3,i,label(c),c.ip,c.medium,'select',c.mac,c.mac===selected);
        link(parent||'router','c'+i,c.mac===selected);
      });
    }else{
      list.forEach((c,i)=>node('c'+i,0,i,label(c),c.ip,c.zone,'select',c.mac,c.mac===selected));
      const index=list.findIndex(c=>c.mac===selected);
      const targets=paths();
      targets.forEach((p,i)=>node('p'+i,2,i,p.name,p.detail,'Egress','connect',p.id,draft?.via===p.id));
      if(index>=0){
        node('policy',1,0,draft?.mode==='allowed'?'Allowed IPs':'Internet route',loading?'Reading policy…':draft?.via==='direct'?'Normal forwarding':draft?.failClosed?'Kill switch on':'Kill switch off','IPv4','focus','',true);
        link('c'+index,'policy',true);
        const end=targets.findIndex(p=>p.id===draft?.via);
        if(end>=0)link('policy','p'+end,true);
        const base=Math.max(1,targets.length);
        (rules?.config.rules||[]).forEach((r,i)=>{
          node('r'+i,1,base+i,r.action==='deny'?'Block':'Allow',r.protocol.toUpperCase()+' / '+r.port,r.enabled?r.direction:'Disabled','rule',i);
          node('d'+i,2,base+i,clients().find(c=>c.mac===r.target)?.name||r.target,r.kind,'Destination','rule',i);
          const chain=['c'+index,'r'+i,'d'+i];
          if(r.direction==='inbound')chain.reverse();
          link(chain[0],chain[1],r.enabled);link(chain[1],chain[2],r.enabled);
        });
      }
    }
    return {nodes,edges};
  }
  function draw(inspect=true){
    if(!active())return;
    const {nodes,edges}=diagram(),byId=new Map(nodes.map(n=>[n.id,n]));
    const width=Math.max(300,...nodes.map(n=>n.x+258)),height=Math.max(420,...nodes.map(n=>n.y+122));
    const plane=$('mapPlane'),space=$('mapSpace');
    space.style.width=width*zoom+'px';space.style.height=height*zoom+'px';
    Object.assign(plane.style,{width:width+'px',height:height+'px',transform:'scale('+zoom+')'});
    const wires=edges.map(({from,to,emphasis})=>{
      const a=byId.get(from),b=byId.get(to);
      const dir=a.x<=b.x?1:-1,x=a.x+(dir>0?222:0),y=a.y+44,end=b.x+(dir<0?222:0),z=b.y+44;
      return '<path class="'+(emphasis?'active':'')+'" d="M'+x+' '+y+' C'+(x+dir*52)+' '+y+' '+(end-dir*52)+' '+z+' '+end+' '+z+'"/>';
    }).join('');
    plane.innerHTML='<svg width="'+width+'" height="'+height+'" aria-hidden="true">'+wires+'</svg>'+
      nodes.map(n=>`<div class="map-node ${n.on?'chosen':''}" data-node="${n.id}" style="left:${n.x}px;top:${n.y}px">
        <div class="map-grip" title="Drag card">${esc(n.kind)} <span>⠿</span></div>
        <button data-map="${n.action}" data-value="${esc(n.value)}"><strong>${esc(n.title)}</strong><small>${esc(n.detail)}</small></button>
        ${layer==='policy'&&['select','connect'].includes(n.action)?'<button class="pin '+n.action+'" data-map="'+n.action+'" data-value="'+esc(n.value)+'" aria-label="'+(n.action==='select'?'Connect from ':'Route to ')+esc(n.title)+'"></button>':''}</div>`).join('');
    for(const [action,disabled] of [['undo',!history.length],['redo',!future.length]])
      document.querySelector('[data-map="'+action+'"]').disabled=disabled||layer==='physical';
    if(!inspect)return;
    const c=chosen();
    $('mapInspector').innerHTML='<h2>'+(layer==='physical'?'Link inspection':'Client policy')+'</h2>'+
      (c?sel('wiredClient','Client',clients().map(x=>[x.mac,label(x)+' · '+x.ip]),selected)+
      '<p class="map-identity">'+esc(c.mac)+'<br>'+esc(c.ip)+' · '+esc(c.medium)+'</p>':'<p class="cmd-note">No active clients reported.</p>')+
      (layer==='physical'?'<p class="section-desc">Select a link to inspect it. Clients with unknown attachment are shown at the gateway.</p>':
      !c?'':problem?'<p role="alert">'+esc(problem)+'</p>':!draft?'<p>Reading current policy…</p>':
      '<p class="cmd-note">Select an exit or drag a client pin to an exit or another client. Local VLAN routes take priority.</p>'+
      sel('mapExit','Egress',[...paths().map(p=>[p.id,p.name]),...(paths().some(x=>x.id===draft.via)?[]:[[draft.via,'Unavailable · '+draft.via,true]])],draft.via)+
      (draft.via.startsWith('wg-ui')?sel('mapScope','Scope',[['all','All Internet'],['allowed','Allowed IPs only']],draft.mode):'')+
      (draft.via!=='direct'?chk('mapKill','Block if unavailable',draft.failClosed):'')+
      '<div class="form-actions">'+btn('Review route','map-review','','primary')+btn('Direct WAN','map-direct')+'</div>'+
      '<h2>Destination rules</h2><p class="cmd-note">IPv4 routed traffic only. Denies take priority. Same-bridge traffic stays on the local link.</p>'+
      '<div class="form-actions">'+btn('Add rule','map-rule')+btn('Wire to client','map-client')+'</div>'+
      (rules?.config.rules||[]).map((r,i)=>'<div class="strip">'+btn(r.action+' / '+r.target,'map-edit',i)+btn('Remove','map-remove',i)+'</div>').join(''));
  }
  function rule(index,client=false,peer=''){
    if(!rules||!chosen())return;
    const r=rules.config.rules[index]||{},others=clients().filter(c=>c.mac!==selected&&c.zone!==chosen().zone);
    client=client||r.kind==='client';
    if(client&&!window.management.state?.network_options?.clientLinks)return toast('Client links require updated router firmware.');
    if(client&&peer&&!others.some(x=>x.mac===peer))return toast('Same-bridge traffic stays on the local link.');
    if(client&&r.target&&!others.some(x=>x.mac===r.target))return toast('Destination unavailable. Remove this link or reconnect the destination.');
    if(client&&!others.length)return toast('No other routed zone has an active client. Same-bridge traffic is switched locally.');
    openModal('IPv4 RULE / '+label(chosen()),form('map-acl',
      (client?'<p class="review-warning">Allow this client to initiate a connection across zones. Only established replies may return. The destination must have a DHCP reservation.</p>'+
      '<input type="hidden" name="direction" value="outbound"><input type="hidden" name="action" value="allow"><input type="hidden" name="kind" value="client">'+
      sel('target','Destination',others.map(x=>[x.mac,label(x)+' · '+x.ip+' · '+x.zone]),peer||r.target||others[0].mac):
      sel('action','Action',[['allow','Allow'],['deny','Block']],r.action||'deny')+
      sel('direction','Direction',[['outbound','From client'],['inbound','From WAN']],r.direction||'outbound')+
       sel('kind','Destination type',[['ip','IPv4 address'],['cidr','IPv4 network'],['domain','Domain']],r.kind||'ip')+inp('target','Remote endpoint',r.target,'text','required maxlength="253"'))+
      sel('protocol','Protocol',[['any','Any'],['tcp','TCP'],['udp','UDP'],['icmp','ICMP']],r.protocol||(client?'tcp':'any'))+
      inp('port','Port · * for all',r.port||(client?'443':'*'),'text','required maxlength="5"')+chk('enabled','Enabled',r.enabled!==false),'Review rule'));
    const f=$('adminDialogBody').querySelector('form');
    f.dataset.mac=selected;f.dataset.revision=rules.revision;f.dataset.index=index??'';
  }
  async function changeRule(index,values){
    if(!rules||!chosen())return;
    if(values?.kind==='client'&&values.enabled){
      const mac=selected, destination=clients().find(x=>x.mac===values.target);
      if(!destination||destination.zone===chosen().zone)return toast('Choose a connected client on another zone.');
      const entry=await readConfig('reserve',values.target);
      if(mac!==selected||!active()||!globalModal)return;
      if(!entry.config.reserved){
        openModal('RESERVE / '+label(destination),'<p class="section-desc">Reserve '+esc(destination.ip)+' for '+esc(destination.mac)+' first. After confirmation, reconnect the two cards to review access.</p>'+
          btn('Review reservation','map-reserve',destination.mac,'primary')+btn('Cancel','cancel'));
        return;
      }
      if(entry.config.ip!==destination.ip)return toast('The reserved address differs from the active address. Renew DHCP before wiring.');
    }
    const rows=rules.config.rules.slice();
    if(!values)rows.splice(index,1);
    else {
      if(['icmp','any'].includes(values.protocol))values.port='*';
      const row={...values,id:rows[index]?.id||String(Date.now())};
      if(index==='')rows.push(row);else rows[index]=row;
    }
    return reviewConfig('rules',selected,{rules:rows},rules.revision);
  }
  function command(action,id){
    if(action==='map-review'&&route&&chosen()){
      if(!paths().some(p=>p.id===draft.via))return toast('Select an available exit first.');
      return reviewConfig('device-route',selected,{...draft},route.revision);
    }
    if(action==='map-direct')connect('direct');
    if(action==='map-rule')rule();
    if(action==='map-client')rule(undefined,true);
    if(action==='map-edit')rule(id);
    if(action==='map-remove')return changeRule(id);
    if(action==='map-reserve'){
      const peer=clients().find(c=>c.mac===id);
      const reservation=configurations.get(configKey('reserve',id));
      if(peer&&reservation)return reviewConfig('reserve',id,{reserved:true,ip:peer.ip},reservation.revision);
    }
  }
  document.addEventListener('change',ev=>{
    if(!active())return;
    const el=ev.target;
    if(el.id==='wiredClient')select(el.value);
    if(el.id==='mapExit')connect(el.value);
    if(el.id==='mapKill')edit({...draft,failClosed:el.checked});
    if(el.id==='mapScope')edit({...draft,mode:el.value});
  });
  document.addEventListener('click',ev=>{
    const b=ev.target.closest('[data-map]');
    if(!b||!active())return;
    const a=b.dataset.map,v=b.dataset.value;
    if(a==='select')return v===selected?undefined:select(v);
    if(a==='connect')return connect(v);
    if(a==='rule')return rule(v);
    if(a==='page')return navigate(v);
    if(a==='focus')return $('mapExit')?.focus();
    if(a==='refresh'){window.management.refresh();return mount();}
    if(a==='policy'||a==='physical'){
      layer=a;zoom=1;
      document.querySelectorAll('.map-tools .ranges button').forEach(el=>el.setAttribute('aria-pressed',String(el.dataset.map===a)));
    }
    if(a==='undo'&&history.length){future.push(draft);draft=history.pop();}
    if(a==='redo'&&future.length){history.push(draft);draft=future.pop();}
    if(a==='plus')zoom=Math.min(1.6,zoom+.15);
    if(a==='minus')zoom=Math.max(.3,zoom-.15);
    if(a==='fit')zoom=Math.min(1,$('mapCanvas').clientWidth/$('mapPlane').offsetWidth);
    if(a==='reset'){offsets.clear();zoom=1;}
    draw();
  });
  document.addEventListener('pointerdown',ev=>{
    const hit=ev.target.closest('.map-grip,.pin.select');
    if(!hit||!active()||ev.button!==0)return;
    const node=hit.closest('[data-node]');
    drag={pin:hit.classList.contains('pin'),mac:hit.dataset.value,key:layer+node.dataset.node,
      id:ev.pointerId,x:ev.clientX,y:ev.clientY,left:node.offsetLeft,top:node.offsetTop};
    if(drag.pin)hit.setPointerCapture(ev.pointerId);
    else $('mapCanvas').setPointerCapture(ev.pointerId);
  });
  document.addEventListener('pointermove',ev=>{
    if(!drag||ev.pointerId!==drag.id||!active())return;
    if(drag.pin){
      const box=$('mapPlane').getBoundingClientRect(),svg=$('mapPlane').querySelector('svg');
      let wire=$('draftWire');
      if(!wire){wire=document.createElementNS('http://www.w3.org/2000/svg','path');wire.id='draftWire';wire.setAttribute('class','active');svg.append(wire);}
      wire.setAttribute('d','M'+(drag.left+222)+' '+(drag.top+44)+' L'+(ev.clientX-box.left)/zoom+' '+(ev.clientY-box.top)/zoom);
    }else{
      offsets.set(drag.key,[Math.min(3000,Math.max(14,drag.left+(ev.clientX-drag.x)/zoom)),Math.min(5000,Math.max(0,drag.top+(ev.clientY-drag.y)/zoom))]);
      draw(false);
    }
  });
  document.addEventListener('pointercancel',()=>{drag=null;$('draftWire')?.remove();});
  document.addEventListener('pointerup',async ev=>{
    if(!drag||ev.pointerId!==drag.id)return;
    const from=drag;drag=null;$('draftWire')?.remove();
    if(!from.pin||!active())return;
    const target=document.elementFromPoint(ev.clientX,ev.clientY)?.closest('.map-node')?.querySelector('[data-map="connect"],[data-map="select"]');
    if(!target)return;
    ev.target.addEventListener('click',e=>e.stopPropagation(),{once:true});
    const via=target.dataset.value;
    if(from.mac!==selected)await select(from.mac);
    if(!active()||from.mac!==selected)return;
    if(target.dataset.map==='select'){
      if(via!==selected)rule(undefined,true,via);
    }else connect(via);
  });
  return {view,mount,sync,reset,command,submit:(el,values)=>{
    if(el.dataset.mac!==selected||el.dataset.revision!==rules?.revision)return toast('Selection changed. Reopen the rule.');
    return changeRule(el.dataset.index,values);
  }};
})();

window.routerAdmin={topology,openMenu,nav:setPage,sub:setSub,eventPage,readJournal,renderEvents};header();setPage('dashboard');setInterval(tick,1000);tick();
})();
