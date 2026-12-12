import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const ui=n=>fs.readFileSync(new URL('../ui/'+n+'.js',import.meta.url),'utf8');
const m=ui('monitor'),a=ui('admin');
const disk=vm.runInNewContext('('+m.slice(m.indexOf('function storageParts('),m.indexOf('function storageView('))+')');
const d={boot:1048576,env:1048576,system:126*1048576,used:5200*1024,available:57188*1024,
  kernel:39926305,kernelCapacity:397*126976,unallocated:23*126976};
const {parts,total,used}=disk(d);
assert.equal(parts.reduce((sum,x)=>sum+x[1],0),total);
assert.equal(total,128*1048576);
assert.equal(used,d.used+d.kernel);
assert.throws(()=>disk({...d,kernel:d.kernelCapacity+1}));
const tabs=m.slice(m.indexOf("const SignalPages="),m.indexOf("const pageLabels ="));assert(!/Optics|Recovery|Updates/.test(tabs));
assert(!a.includes('daemon safety')&&!a.includes('reboot-demo'));
const ctx={ZONE_ORDER:['home','iot','guest']};
vm.runInNewContext(a.slice(a.indexOf('const backupSections='),a.indexOf('let restoreFile=')),ctx);
const wifi={enabled:true,band2:true,band5:true,ssid2:'fixture',ssid5:'second',security:'mixed',clientIsolation:false};
const params=ctx.restoreParams('wifi/home',{...wifi,newPassword:'excluded',command:'excluded'});
assert.deepEqual({...params},wifi);
assert.equal(ctx.restoreParams('sshkey/root',{}),null);
assert.equal(ctx.restoreParams('leds/router',{ledMode:'dark'}),null);
assert.equal(ctx.restoreParams('system/router',{password:'excluded'}),null);
console.log('PASS physical storage sum, navigation, backup allowlist and omitted credentials');
for (const [power,txpowerPercent] of [['low',25],['medium',52],['high',96]]) {
 const p=ctx.restoreParams('radio/r5',{enabled:true,channel:'149',width:80,power,txpowerPercent,powerAvailable:true});
 assert.equal(p.power,'custom');
 assert.equal(p.txpowerPercent,txpowerPercent);
}
const absent=ctx.restoreParams('radio/r24',{enabled:true,channel:'6',width:20,power:'unchanged',txpowerPercent:0,powerAvailable:false});
assert.equal(absent.power,'unchanged');
assert(!('txpowerPercent' in absent));
console.log('PASS radio exports retain exact TX power or preserve unknown hardware state');
