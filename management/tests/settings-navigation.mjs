// Exercise the real navigation/render functions with a delayed backend.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../ui/admin.js',import.meta.url),'utf8');
const extract=(start,end)=>source.slice(source.indexOf(start),source.indexOf(end,source.indexOf(start)));
let backendPending=false;
let rendered='';
let value='previous';
const panel={dataset:{},hidden:true,scrollTop:0,
 querySelectorAll:()=>[],querySelector:()=>null,
 set innerHTML(html){rendered=html;},get innerHTML(){return rendered;}};
const configurations=new Map([['wifi/home',{revision:'verified',config:{ssid2:'verified-value'}}]]);
const context={page:'dashboard',inlineDirty:false,navigationRevision:0,sub:{},
 tabs:[['wifi']],configurations,configurationErrors:new Map(),
 configKey:(component,target)=>component+'/'+target,
 pageConfigs:()=>[['wifi','home']],hydrateConfig:(_component,_target,config)=>{value=config.ssid2;},
 $:()=>panel,document:{getElementById:()=>({hidden:false})},window:{dispatchEvent:()=>{}},
 CustomEvent:class{},Event:class{},header:()=>{},closeModal:()=>{},labelDataCells:()=>{},gateControls:()=>{},
 matchMedia:()=>({matches:false}),esc:String,btn:()=>'',
 wifiPage:()=>'<form>'+value+'</form>',devicesPage:()=>'',networkPage:()=>'',
 administrationPage:()=>'',diagnosticsPage:()=>'',
 loadConfigs:()=>{backendPending=true;return new Promise(()=>{});}};
vm.createContext(context);
vm.runInContext(extract('function render(){','function openMenu()'),context);
vm.runInContext(extract('function setPage(id){','function setSub('),context);
context.setPage('wifi');
assert.equal(backendPending,true);
assert.equal(rendered,'<form>verified-value</form>');
assert.equal(panel.hidden,false);
// A response belonging to an old view must never repopulate its cache.
let resolveResponse;
const stale=new Map();
const reading={navigationRevision:1,configurations:stale,configurationErrors:new Map(),
 isAuthed:()=>true,configKey:(component,target)=>component+'/'+target,
 hydrateConfig:()=>{throw Error('stale hydration');},
 window:{management:{api:()=>new Promise(resolve=>{resolveResponse=resolve;})}}};
vm.createContext(reading);
vm.runInContext(extract('async function readConfig(','function pageConfigs()'),reading);
const response=reading.readConfig('wifi','home');
reading.navigationRevision=2;
resolveResponse({revision:'old',config:{ssid2:'old'}});
await assert.rejects(response,/Settings view changed/);
assert.equal(stale.size,0);
console.log('PASS verified settings render immediately during a delayed refresh; stale-view responses cannot replace them');
