// Pure form-data regression. No browser, router or network operations.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../ui/admin.js',import.meta.url),'utf8');
const start=source.indexOf('function zoneParams('),end=source.indexOf('\nfunction zoneEditor',start);
assert(start>=0&&end>start);
const prepare=vm.runInNewContext('('+source.slice(start,end)+')');
const input={vlan:'2',subnet:'198.18.2.0/24',gateway:'',dhcpStart:'198.18.2.100',dhcpEnd:'198.18.2.105'};
assert.equal(prepare(input).gateway,'198.18.2.1');
assert.equal(prepare({...input,gateway:'198.18.2.2'}).gateway,'198.18.2.2');
assert.throws(()=>prepare({...input,gateway:'198.18.1.1'}),/within this subnet/);
assert.throws(()=>prepare({...input,subnet:'198.18.2.1/24'}),/198\.18\.2\.0\/24/);
assert.throws(()=>prepare({...input,gateway:'198.18.2.101'}),/outside the DHCP pool/);
assert.throws(()=>prepare({...input,dhcpEnd:'198.18.2.99'}),/lower to higher/);
assert.throws(()=>prepare({...input,dhcpEnd:'198.19.0.1'}),/within this subnet/);
console.log('PASS zone form defaults, explicit router address, subnet boundaries and DHCP validation');
