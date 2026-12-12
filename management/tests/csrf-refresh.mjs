// Pure authenticated-transport regression with deterministic HTTP responses.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../ui/app.js',import.meta.url),'utf8');
const start=source.indexOf('let csrfRefresh ='), end=source.indexOf('\nfunction disconnect',start);
let responses=[], calls=[];
const context=vm.createContext({sessionGeneration:1,csrf:'a'.repeat(64),expires:0,performance:{now:()=>1000},
 emit:()=>{},logoutView:()=>{},fetch:async(path,request)=>{
 calls.push({path,request});
 const [status,data]=responses.shift();
 return {status,ok:status>=200&&status<300,json:async()=>data};
}});
vm.runInContext(source.slice(start,end),context);
responses=[[403,{error:{code:'csrf_failed'}}],[200,{csrf_token:'b'.repeat(64),session:{expires_in_seconds:500}}],[200,{ok:true}]];
assert.equal((await context.api('/settings/apply','POST',{test:true})).ok,true);
assert.equal(calls.length,3);
assert.equal(calls[2].request.headers['X-CSRF-Token'],'b'.repeat(64));
assert.equal(calls[0].request.body,calls[2].request.body);
assert.equal(context.expires,501000);
calls=[];
responses=[[403,{error:{code:'csrf_failed'}}],[200,{csrf_token:'b'.repeat(64),session:{expires_in_seconds:499}}],[403,{error:{code:'csrf_failed'}}]];
await assert.rejects(context.api('/settings/apply','POST',{}),/HTTP 403/);
assert.equal(calls.length,3,'CSRF recovery retries at most once');
calls=[];
responses=[[503,{error:{code:'authentication_unavailable'}}]];
await assert.rejects(context.api('/settings/read','POST',{}),/HTTP 503/);
assert.equal(calls.length,1,'service errors must not replay requests');
console.log('PASS CSRF refresh, identical request replay once, server remaining lifetime and service-error handling');
context.setTimeout=fn=>fn();
calls=[];
responses=[[503,{error:{code:'settings_backend_unavailable'}}],[200,{config:{channel:'auto'}}]];
assert.equal((await context.api('/settings/read','POST',{component:'radio',target:'r5'})).config.channel,'auto');
assert.equal(calls.length,2);
calls=[];
responses=[[503,{error:{code:'wifi_guardian_unavailable'}}]];
await assert.rejects(context.api('/settings/apply','POST',{component:'radio',target:'r5'}),/HTTP 503/);
assert.equal(calls.length,1);
console.log('PASS transient radio read retries once, never replays a write');
