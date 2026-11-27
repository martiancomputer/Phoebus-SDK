// Pure canvas-coordinate regression with synthetic samples.
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const source=fs.readFileSync(new URL('../ui/monitor.js',import.meta.url),'utf8');
const start=source.indexOf('function drawCpu()'),end=source.indexOf('\nfunction drawMem()',start);
const traces=[];
let path=[],color='',dashes=[];
const ctx={set strokeStyle(value){color=value;},set lineWidth(value){},setLineDash(value){dashes=[...value];},beginPath(){path=[];},moveTo(x,y){path.push(['M',x,y]);},lineTo(x,y){path.push(['L',x,y]);},stroke(){traces.push({color,dashes,path});}};
const scope={sizeCtx:()=>({ctx,w:400,h:216}),$:()=>null,dottedGrid:()=>{},hexCSS:name=>name,
 SEC:120,cpuTimes:[1000,2000],cores:[[0,100],[25,75],[50,50],[100,0]],temperatures:[60,70],clamp:(v,a,b)=>Math.max(a,Math.min(b,v))};
const draw=vm.runInNewContext('('+source.slice(start,end)+')',scope);
draw();
assert.equal(traces.length,5);
assert.deepEqual(traces.map(t=>t.color),['teal','cyan','purple','yellow','orange']);
assert.equal(traces[0].path[0][2],208);
assert.equal(traces[0].path[1][2],8);
assert.equal(traces[3].path[1][2],208);
assert.equal(traces[4].path[1][2],68);
assert.deepEqual(traces[4].dashes,[7,4]);
traces.length=0;
scope.cpuTimes.push(3000,4000);
scope.cores.forEach(values=>values.push(null,25));
scope.temperatures.push(null,150);
draw();
assert.equal(traces[0].path[2][0],'M','a missing reading must break the line');
assert.equal(traces[4].path.at(-1)[2],8,'temperature axis clips at 100 degrees');
console.log('PASS four independent CPU traces, 0–100 temperature scale, gaps and bounded time axis');
