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

const address=vm.runInNewContext('('+source.slice(source.indexOf('function linkAddress('),source.indexOf('function signalIngest('))+')');
const bridge={ipv4_address:'192.0.2.1'},port={id:'lan2',name:'eth0.3',carrier:true,admin_up:true,ipv4_source:'lan_bridge',...bridge};
const peer={medium:port.name,ip:'192.0.2.41',current:true};
assert.equal(address(port,bridge,[]),null);
assert.equal(address({...port,carrier:false},bridge,[peer]),null);
assert.equal(address(port,bridge,[{...peer,current:false}]),null);
assert.equal(address(port,bridge,[peer]),peer.ip);
assert.equal(address(port,bridge,[peer,{...peer,ip:'192.0.2.42'}]),'2 clients');
assert.equal(address({...port,id:'wan',ipv4_address:'198.51.100.2'},bridge,[peer]),'198.51.100.2');
console.log('PASS bridge address excluded, only current clients attributed to live ports');

const board=vm.runInContext('Telemetry.view()',context);
assert(board.indexOf('id="tl-aux-clock"')>board.indexOf('id="tl-vpes"'));
assert(board.indexOf('id="tl-aux-load"')<board.indexOf('id="tl-memory-summary"'));
for(const [enabled,load,expected] of [[true,18.6,18.6],[true,0,0],[false,18,null],[true,-1,null],[true,null,null]]){
 context.auxiliary={enabled,clockMHz:800,utilizationPct:load};
 const cpu=vm.runInContext(`Telemetry.reset();
   Telemetry.push({schema:'phoebus.telemetry.v1',timestamp:new Date().toISOString(),
    boottime:200,rlx5281:auxiliary,cpu:{vpes:[0,2,4,6]}});
   Telemetry.read()`,context);
 assert.equal(cpu.rlx5281.utilizationPct,expected);
 assert.equal(cpu.cpu.vpes.length,4);
}
console.log('PASS Traffic shows auxiliary telemetry above Memory and keeps it separate from VPEs');
