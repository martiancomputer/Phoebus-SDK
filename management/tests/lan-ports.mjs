import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const source=readFileSync(new URL('../ui/monitor.js',import.meta.url),'utf8');
const nodes=new Map();
const element=id=>{
  if(!nodes.has(id))nodes.set(id,{id,clientWidth:540,clientHeight:220});
  return nodes.get(id);
};
const ctx=vm.createContext({performance,setInterval(){},
  document:{hidden:false,getElementById:element,querySelectorAll:()=>[]},
  getComputedStyle:()=>({paddingLeft:'12',paddingRight:'12'}),
  signalSnapshot:{interfaces:[1,2,3,4].map(n=>({id:'lan'+n,name:'test'+n}))},
  signalState:{system:{ports:[1,2,3,4].map(n=>({switch_port:n-1,interface:'test'+n}))}}
});
vm.runInContext(source.slice(0,source.indexOf('const pageLabels')),ctx);
assert.equal(vm.runInContext("SignalPages.find(g=>g[1].some(p=>p[0]==='Ethernet ports'))[0]",ctx),'Observe');
const t=vm.runInContext('Telemetry',ctx);
const feed=(at,up)=>t.push({schema:'phoebus.telemetry.v1',timestamp:new Date().toISOString(),boottime:at,
  interfaces:[4,1,3,2].map(n=>({id:'lan'+n,role:'lan',carrier:n!==2&&up,
   duplex:n===3?'half':'full',speedMbps:[0,1000,1000,100,10][n],rxMbps:n,txMbps:n*10})),
  wan:{rxMbps:777,txMbps:888}});
feed(1000,true);
vm.runInContext("current='Ethernet ports'",ctx);
feed(2000,false);feed(3000,true);feed(3000,true);
assert.equal(t.ports().match(/class="tl-chart"/g).length,4);
assert.match(element('link1').textContent,/1000 Mb\/s · full duplex/);
assert.equal(element('link2').textContent,'No carrier');
assert.match(element('link3').textContent,/100 Mb\/s · half duplex/);
assert.match(element('link4').textContent,/10 Mb\/s/);
assert.equal(element('map1').textContent,'Switch port 0 → test1 → LAN 1');
for(const n of [1,2,3,4]){
 const pts=element('lan'+n).plot.points;
 assert.equal(pts.length,3);
 assert.equal(pts[1].tx,null);
 assert.equal(pts[2].rx,n===2?null:n);
 assert.equal(pts[2].tx,n===2?null:n*10);
}
t.setRange(900);
assert.equal(element('lan3').plot.start,3000-900000);
feed(1,true);
assert.equal(element('lan1').plot.points.length,1);
console.log('PASS independent LAN histories, mapping, link transitions, ranges and boot reset');
