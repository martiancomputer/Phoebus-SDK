// Synthetic fixtures for capability-driven channel and width controls.
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const source=fs.readFileSync(__dirname+'/../ui/admin.js','utf8');
const helpers=source.slice(source.indexOf('function radioWidths('),source.indexOf('function radioForm('));
const context=vm.createContext({});vm.runInContext(helpers,context);
const radio={channel:'149',autoAvailable:true,channelOptions:[{channel:36,widths:[20,40,80]},{channel:40,widths:[20,40,80]},{channel:165,widths:[20]}]};
const plain=value=>JSON.parse(JSON.stringify(value));
assert.deepStrictEqual(plain(context.radioWidths(radio,'165')),[20]);
assert.deepStrictEqual(plain(context.radioWidths(radio,'auto')),[20,40,80]);
assert.deepStrictEqual(plain(context.radioWidths(radio,'100')),[]);
const options=plain(context.radioChannelOptions(radio));
assert(options.some(o=>o[0]==='40'));
assert(!options.some(o=>o[0]==='100'));
assert(options.some(o=>o[0]==='auto'));
assert(options.some(o=>o[0]==='149'&&o[2]===true));
assert.deepStrictEqual(plain(context.radioWidths({channelOptions:[{channel:36,widths:[20,160,999]}]},'36')),[20]);
assert(!plain(context.radioChannelOptions({...radio,autoAvailable:false})).some(o=>o[0]==='auto'));
console.log('PASS capability-driven channel choices, per-channel widths, unavailable current, guarded auto');
