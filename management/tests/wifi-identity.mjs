import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const src=readFileSync(new URL('../ui/admin.js',import.meta.url),'utf8');
const model={zones:{home:{ssid2:'old2',ssid5:'old5',name:'Home'},guest:{name:'Guest'}}};
const state={wifi_edit:{available:true,ssid2:'current2',ssid5:'current5'}};
const ctx=vm.createContext({model,window:{management:{state}},ZONE_ORDER:['home','guest'],
 configKey:(a,b)=>a+'/'+b,configurations:new Map(),esc:String,radioMode:()=>'',pill:()=>'',kv:()=>'',btn:()=>'',zonePolicy:()=>'',policyOverview:()=>'',frame:(a,b,c,d)=>d});
vm.runInContext(src.slice(src.indexOf('function wifiPage()'),src.indexOf('function wifiEditor(')),ctx);
let html=ctx.wifiPage();
assert(html.includes('current2')&&html.includes('current5')&&!html.includes('old2'));
ctx.configurations.set('wifi/home',{config:{ssid2:'new2',ssid5:'new5'}});
html=ctx.wifiPage();
assert(html.includes('new2')&&html.includes('new5')&&!html.includes('current2'));
ctx.configurations.clear();state.wifi_edit=null;
assert(!ctx.wifiPage().includes('old5'));
console.log('PASS current hostapd snapshot, verified settings, missing data and stale model fallback');
