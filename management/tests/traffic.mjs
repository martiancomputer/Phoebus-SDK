import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../ui/monitor.js', import.meta.url), 'utf8');
const context = vm.createContext({
  setInterval() {}, performance, document: {hidden:false, getElementById:()=>null}
});
const code = source.slice(0, source.indexOf('const SignalPages'))
  .replace('return {view,push:', 'return {read:()=>state.sample,view,push:');
vm.runInContext(code, context);
for (const [channel, expected] of [['149',149], ['6',6], [11,11], ['auto',null],
    [null,null], ['0',null], ['149x',null], ['999',null]]) {
  context.channel = channel;
  const result = vm.runInContext(`Telemetry.reset();
    Telemetry.push({schema:'phoebus.telemetry.v1', timestamp:new Date().toISOString(),
      boottime:123, radios:[{channel}], wan:{rxMbps:42,txMbps:7},cpu:{utilizationPct:12}});
    Telemetry.read()`, context);
  assert.equal(result.radios[0].channel,expected);
  assert.equal(result.wan.rxMbps,42);
  assert.equal(result.cpu.utilizationPct,12);
}
console.log('PASS Traffic accepts firmware channel strings and isolates unavailable channels');
