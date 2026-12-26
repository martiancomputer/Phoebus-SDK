// Exercise the real request scheduler with deterministic, out-of-order replies.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

const src = readFileSync(new URL('../ui/admin.js',import.meta.url),'utf8');
const active = [], issued = [], errors = new Map();
let peak = 0;
const ctx = vm.createContext({
  page:'network',sub:{network:'wireless'},ZONE_ORDER:['home','iot','guest'],
  model:{clients:[]},navigationRevision:1,configLoading:false,
  isAuthed:()=>true,onAccess:()=>false,refreshAdmin:()=>{},
  configKey:(name,id)=>name+'/'+id,configurationErrors:errors,
  readConfig:(name,id)=>new Promise((resolve,reject)=>{
    issued.push(name+'/'+id);
    active.push({resolve,reject});
    peak = Math.max(peak,active.length);
  })
});
vm.runInContext(src.slice(src.indexOf('function pageConfigs()'),src.indexOf('function refreshAdmin()'))+
                src.slice(src.indexOf('async function loadConfigs()'),src.indexOf('function formAdapter(')),ctx);
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const load = ctx.loadConfigs();
assert.deepEqual(issued,['radio/r24','radio/r5']);
active.pop().resolve();
await tick();
assert.equal(issued[2],'wifi/home'); // The first radio is still pending.
active.pop().reject(new Error('test failure'));
await tick();
assert.equal(errors.get('wifi/home'),'test failure');
while (active.length) {active.shift().resolve();await tick();}
await load;
assert.deepEqual(issued,['radio/r24','radio/r5','wifi/home','wifi/iot','wifi/guest']);
assert.equal(peak,2);
ctx.sub.network='zones';
assert.equal(ctx.pageConfigs().length,6);
const stale = ctx.loadConfigs();
ctx.navigationRevision++;
ctx.page='dashboard';
active.splice(0).forEach(r=>r.reject(new Error('stale')));
await stale;
await tick();
assert.equal(errors.size,1);
assert.equal(issued.length,7);
assert.equal(ctx.configLoading,false);
console.log('PASS two concurrent reads, no redundant zone requests, error isolation, navigation cancellation');

let snapshot, draws=0;
const view = {
  window:{addEventListener:(_,fn)=>{snapshot=fn;}},page:'network',sub:{network:'hardware'},
  configurations:new Map(),configKey:key=>key,model:{network:{},zones:{home:{}}},
  refreshAdmin:()=>draws++
};
vm.runInNewContext(src.slice(src.indexOf('let linkView;'),src.lastIndexOf("window.addEventListener('router:logout'")),view);
const link = {id:'wan',name:'net0',carrier:true,mtu:1500};
const sample = () => snapshot({detail:{interfaces:[link]}});
sample();
for(let i=0;i<60;i++){link.rx_bytes=i*1024;sample();}
assert.equal(draws,1);
link.carrier=false;
sample();
assert.equal(draws,2);
view.sub.network='wan';
link.mtu=1450;
sample();
assert.equal(draws,3);
assert.equal(view.model.network.wanMtu,1450);
console.log('PASS counter-only samples preserve the DOM and link changes still update');
