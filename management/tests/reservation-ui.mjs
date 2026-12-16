// Exercise the shipped UI functions with a synthetic two-address LAN client.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../ui/admin.js',import.meta.url),'utf8');
function part(a,b){
 const i=source.indexOf(a),j=source.indexOf(b,i);
 assert(i>=0 && j>i);
 return source.slice(i,j);
}
const mac='02:00:00:00:00:01';
const client={mac,id:mac,ip:'192.0.2.10',alternateIp:'192.0.2.20',zone:'home',current:true,name:'Client'};
const ctx=vm.createContext({model:{clients:[client],rules:[],zones:{home:{name:'Home'}}},configurations:new Map(),
  deviceSearch:'.20',deviceZone:'all',currentDevice:mac});
for(const [a,b] of [
 ['function observedIps(','function devicesPage('],
 ['function configKey(', 'function clientById('],
 ['function hydrateConfig(','async function readConfig('],
 ['function formAdapter(', 'async function reviewConfig(']
])vm.runInContext(part(a,b),ctx);
ctx.hydrateConfig('reserve',mac,{reserved:true,ip:'192.0.2.72'});
assert.equal(client.ip,'192.0.2.10');
assert.equal(client.reservedIp,'192.0.2.72');
assert.equal(ctx.filteredDevices()[0],client);
assert.equal(ctx.observedIps(client),'192.0.2.10 · 192.0.2.20');
assert.deepEqual(Array.from(ctx.formAdapter('reserve:'+mac,{ip:'192.0.2.72'}),v=>structuredClone(v)),
 ['reserve',mac,{reserved:true,ip:'192.0.2.72'}]);
const devices=part('function devicesPage()', 'function networkPage()');
assert(devices.includes('<tr class=') && devices.includes('data-act="select-device"'));
assert(!devices.includes('Inspect'));
console.log('PASS reservation editor, observed IPs, alias search and MAC targeting');
