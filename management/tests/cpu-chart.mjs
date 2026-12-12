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
