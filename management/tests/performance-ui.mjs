import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const source=fs.readFileSync(new URL('../ui/admin.js',import.meta.url),'utf8');
const part=(a,b)=>source.slice(source.indexOf(a),source.indexOf(b,source.indexOf(a)));
const config={available:true,cpus:'0 1 2 3',clock:'realtek_otto_timer',driver:'cpufreq-dt',
  governor:'userspace',minKhz:900000,maxKhz:1200000,frequencyKhz:900000,governors:['userspace','schedutil'],
  frequencies:[900000,1200000],turboAvailable:true,lxReady:true,boost:false};
const mock={configurations:new Map([['performance/router',{config}]]),queueMicrotask(){},
  frame:(a,b,c,d)=>d,kv:(a,b)=>a+b,form:(k,b)=>b,esc:String,chk:(k,l)=>l,
  sel:(k,l,o,v)=>o.map(row=>row[1]).join(' ')};
vm.createContext(mock);
vm.runInContext(part('function performanceTelemetry()', 'function hardwarePage()')+
  part('function formAdapter(', 'async function reviewConfig('),mock);
const page=mock.performancePage();
for(const key of ['schedutil','900 MHz','1200 MHz','1400 MHz','Current clock','cpufreq-dt','Manual transitions'])assert(page.includes(key));
assert(page.includes('1400 MHz · Normal Boost'));
assert(!page.includes('Super Boost'));
config.superBoostAvailable=true;
assert(mock.performancePage().includes('1600 MHz · Super Boost'));
assert.match(mock.performancePage(),/supported overclock/);
assert.doesNotMatch(source,/experimental (boost|1400|1600)/i);
config.turboAvailable=false;
assert(!mock.performancePage().includes('1400 MHz'));
config.superBoostAvailable=false;
assert(!mock.performancePage().includes('1600 MHz'));
config.lxReady=false;
assert(!mock.performancePage().includes('Super Boost'));
const adapt=data=>JSON.parse(JSON.stringify(mock.formAdapter('performance',data)[2]));
assert.deepEqual(adapt({governor:'schedutil',frequencyKhz:1400000,boost:true,timingValidated:true}),
  {governor:'schedutil',frequencyKhz:0,boost:false,timingValidated:true});
assert.equal(adapt({governor:'userspace',frequencyKhz:'1200000',boost:true}).boost,false);
assert.equal(adapt({governor:'userspace',frequencyKhz:'1400000',boost:true}).boost,true);
assert.equal(adapt({governor:'userspace',frequencyKhz:'1600000',boost:true}).boost,true);
assert.equal(adapt({governor:'userspace',frequencyKhz:'1600000',boost:false}).boost,false);
assert.equal(adapt({governor:'userspace',frequencyKhz:'1650000',boost:true}).boost,false);
for(const frequencyKhz of [1400000,1600000]){
 const req={governor:'performance',frequencyKhz,boost:true,timingValidated:true};
 assert.deepEqual(adapt(req),req);
 assert.equal(adapt({...req,boost:false}).boost,false);
}
assert.equal(adapt({governor:'performance',frequencyKhz:1200000,boost:true}).frequencyKhz,0);
console.log('PASS CPU policy controls, unavailable LX, governor payload and explicit boost');
