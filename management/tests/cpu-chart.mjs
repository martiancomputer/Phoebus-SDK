import {monitor} from './resource-fixture.mjs';
import assert from 'node:assert/strict';
const {element,send}=monitor();
send(1000,[0,25,50,100],60);
send(2000,[100,75,50,0],70);
const paths=[0,1,2,3].map(k=>element('line-0-'+k).d.trim());
assert.deepEqual(paths,[
  'M396.67 100.00 L400.00 0.00','M396.67 75.00 L400.00 25.00',
  'M396.67 50.00 L400.00 50.00','M396.67 0.00 L400.00 100.00']);
assert.equal(element('line-2-0').d.trim(),'M396.67 40.00 L400.00 30.00');
send(3000,[null,0,0,0],null);
send(4000,[25,0,0,0],150);
assert.match(element('line-0-0').d,/M400\.00 75\.00 /);
assert.match(element('line-2-0').d,/M400\.00 0\.00 /);
send(130000);
assert.equal(element('line-0-0').d.trim(),'M400.00 90.00');
console.log('PASS four separate SVG traces, temperature scale, missing data and history bounds');

// Auxiliary gaps cannot turn into zero load or affect the Linux aggregate.
const aux=monitor();
const sample=(t,enabled,value)=>aux.scope.signalIngest({
  sample_boottime_ms:t, cpu_usage_percent:33, cpus:[{id:0,usage_percent:72},{id:3,usage_percent:20}],
  rlx5281:{enabled,clock_khz:enabled?800000:0,usage_percent:value}
});
sample(1000,true,0);
sample(2000,true,18.6);
const trace=aux.element('line-0-4');
assert.equal(trace.d.trim(),'M396.67 100.00 L400.00 81.40');
assert.equal(aux.element('dial-value').textContent,'33.0%');
assert.equal(aux.element('legend-0-4').textContent,'18.6%');
assert.equal(aux.element('arc-4')['stroke-dasharray'],undefined);
assert.equal(aux.element('line-0-1').d,'');
assert.match(aux.element('line-0-3').d,/80\.00/);
sample(3000,false,91);
assert.equal(aux.element('legend-0-4').textContent,'Offline');
assert.equal(aux.element('point-0-4').r,'0');
sample(4000,true,101);
assert.equal(aux.element('legend-0-4').textContent,'—');
sample(5000,true,40);
assert.match(trace.d,/M400\.00 60\.00 /);
console.log('PASS independent RLX5281 history, missing and offline samples, sparse Linux IDs and unchanged dial');
