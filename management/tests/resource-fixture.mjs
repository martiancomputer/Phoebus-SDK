// Exercise the shipped SVG code and sample ingestion without a live router.
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';

const source=fs.readFileSync(new URL('../ui/monitor.js',import.meta.url),'utf8');
function part(begin,end) {
  const start=source.indexOf(begin), stop=source.indexOf(end,start);
  assert(start>=0 && stop>start,begin);
  return source.slice(start,stop);
}
export function monitor() {
  const nodes=new Map();
  function element(id) {
    if(!nodes.has(id))nodes.set(id,{dataset:{},setAttribute(k,v){this[k]=v;}});
    return nodes.get(id);
  }
  const document={hidden:false,getElementById:element};
  const scope=vm.createContext({document,window:{management:{}},Telemetry:{push(){}},
    observations:[],disk:null,signalState:null,signalSnapshot:null,current:'Overview'});
  vm.runInContext(part('const resourceSamples =','function cpuDial()')+
      part('function drawResources()', 'function dashboardMarkup()')+
      part('function linkAddress(', 'function signalSearch()'),scope);
  return {scope,element,send(t,values=[10,20,30,40],temperature=60) {
    scope.signalIngest({sample_boottime_ms:t, uptime_seconds:t/1000,
      cpu_usage_percent:25,cpus:values.map(usage_percent=>({usage_percent})),
      soc_temperature_millicelsius:temperature==null?null:temperature*1000,
      memory_total_bytes:256e6,memory_available_bytes:100e6,load_averages:[1,1,1],interfaces:[]});
  }};
}
