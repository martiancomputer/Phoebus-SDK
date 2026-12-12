/* Authenticated transport shared by the supplied presentation scripts. */
(()=>{'use strict';
const $=id=>document.getElementById(id);
let sessionGeneration=0;
let csrf='',expires=0,feed=null,paused=false,retry=null,stateTimer=null;
let state=null,summary=null,snapshot=null;
const emit=(name,detail)=>window.dispatchEvent(new CustomEvent('router:'+name,{detail}));
let csrfRefresh = null;
async function refreshCsrf(generation) {
 if (!csrfRefresh) {
  csrfRefresh = (async () => {
   const response = await fetch('/api/v1/auth/session', {credentials:'same-origin', cache:'no-store'});
   if (!response.ok) return false;
   const data = await response.json();
   const seconds = data?.session?.expires_in_seconds;
   if (generation !== sessionGeneration || !/^[0-9a-f]{64}$/i.test(data?.csrf_token || '') ||
       !Number.isFinite(seconds) || seconds <= 0 || seconds > 3600) return false;
   csrf = data.csrf_token;
   expires = performance.now() + seconds * 1000;
   return true;
  })().finally(() => { csrfRefresh = null; });
 }
 return csrfRefresh;
}
async function api(path, method='GET', body, retryCsrf=true, retryRadio=true) {
 const generation = sessionGeneration;
 const sentCsrf = csrf;
 const request = {method, credentials:'same-origin', cache:'no-store', headers:{}};
 if (method !== 'GET') {
  request.headers['Content-Type'] = 'application/json';
  request.headers['X-CSRF-Token'] = sentCsrf;
  request.body = JSON.stringify(body || {});
 }
 const response = await fetch('/api/v1' + path, request);
 if(generation===sessionGeneration&&response.status===403&&response.headers?.get('content-type')?.includes('text/html')){
   logoutView('Access is disabled from this network. Contact the administrator or log in from an authorized network.');
   throw Error('Access disabled from this network.');
 }
 const data = response.status === 204 ? null : await response.json();
 if (response.ok) return data;
 const code = /^[a-z0-9_]{1,80}$/.test(data?.error?.code || '') ? data.error.code : 'request_failed';
 const requestId = /^[a-zA-Z0-9_-]{1,48}$/.test(data?.error?.request_id || '') ? data.error.request_id : '';
 if (response.status===503 && retryRadio && path==='/settings/read' && body?.component==='radio' &&
     ['wifi_guardian_unavailable','settings_backend_unavailable'].includes(code)) {
   await new Promise(resolve=>setTimeout(resolve,180));
   if(generation===sessionGeneration)return api(path,method,body,retryCsrf,false);
 }
 if (response.status === 403 && code === 'csrf_failed' && retryCsrf &&
     generation === sessionGeneration && path !== '/auth/login') {
  try {
   if (csrf !== sentCsrf || await refreshCsrf(generation)) {
    if (generation === sessionGeneration) return api(path, method, body, false, retryRadio);
   }
  } catch { /* Preserve the original rejection if session refresh fails. */ }
 }
 const error = new Error('HTTP ' + response.status + ' / ' + code + (requestId ? ' / request ' + requestId : ''));
 error.code = code;
 error.status = response.status;
 error.retry=Number(response.headers?.get('Retry-After'))||0;
 error.requestId = requestId;
 if (generation === sessionGeneration && path !== '/auth/login' && path !== '/auth/session')
  emit('error', {status:response.status, code, requestId, path});
 if (response.status === 401 && path !== '/auth/login' && (path !== '/auth/session' || sentCsrf) && generation === sessionGeneration)
  logoutView('Session expired or invalidated.');
 throw error;
}

function disconnect(){if(feed)feed.close();feed=null;if(retry)clearTimeout(retry);retry=null;if(stateTimer)clearTimeout(stateTimer);stateTimer=null;}
function logoutView(message){sessionGeneration++;disconnect();csrf='';expires=0;state=summary=snapshot=null;$('app').hidden=true;$('loginView').hidden=false;$('loginMessage').textContent=message;emit('logout');}
async function refreshState(){if(!csrf||document.hidden)return;if(stateTimer)clearTimeout(stateTimer);stateTimer=null;const owner=csrf;try{const value=await api('/ui/state');if(csrf!==owner)return;state=value;emit('state',state);}catch(e){if(e.status!==401&&csrf===owner)$('managementStatus').textContent='STATE UNAVAILABLE';}finally{if(csrf===owner&&!document.hidden)stateTimer=setTimeout(refreshState,10000);}}
let reconnectDelay = 1000;
function scheduleReconnect(generation) {
 if (generation !== sessionGeneration || !csrf || paused || retry) return;
 retry = setTimeout(async () => {
  retry = null;
  if (generation !== sessionGeneration || paused || feed) return;
  try {
   await api('/auth/session');
   if (generation !== sessionGeneration || paused || feed) return;
   connect();
   refreshState();
  } catch (error) {
   if (generation !== sessionGeneration || feed) return;
   if (error.status === 401) return logoutView('Session expired.');
   $('liveStatus').textContent = 'RECONNECTING';
   scheduleReconnect(generation);
  }
 }, reconnectDelay);
 reconnectDelay = Math.min(30000, reconnectDelay * 2);
}
function connect() {
 if (!csrf || feed || paused) return;
 clearTimeout(retry);
 retry = null;
 const generation = sessionGeneration;
 $('liveStatus').textContent = '● CONNECTING';
 const stream = new EventSource('/api/v1/telemetry/stream');
 feed = stream;
 function failed() {
  if (stream !== feed) return;
  disconnect();
  $('liveStatus').textContent = 'DISCONNECTED';
  scheduleReconnect(generation);
 }
 stream.addEventListener('snapshot', event => {
  if (stream !== feed) return;
  try { snapshot = JSON.parse(event.data); }
  catch { failed(); return; }
  reconnectDelay = 1000;
  $('liveStatus').textContent = '● LIVE';
  emit('snapshot', snapshot);
 });
 stream.onerror = failed;
}
window.addEventListener('online', () => {
 if (csrf && !paused && !feed) { connect(); refreshState(); }
});
async function authenticated(data){
 const seconds=data?.session?.expires_in_seconds;
 if(!/^[0-9a-f]{64}$/i.test(data?.csrf_token)||!Number.isFinite(seconds)||seconds<=0||seconds>3600)throw new Error('invalid_session');
 sessionGeneration++;disconnect();csrf=data.csrf_token;expires=performance.now()+seconds*1000;paused=false;$('loginView').hidden=true;$('app').hidden=false;
 emit('session',{remaining:seconds});connect();const owner=sessionGeneration;void api('/system/summary').then(value=>{if(owner===sessionGeneration){summary=value;emit('summary',summary);}}).catch(()=>{});await refreshState();
}
window.management={api,expired:logoutView,refresh:refreshState,remaining:()=>Math.max(0,Math.ceil((expires-performance.now())/1000)),get state(){return state;},get summary(){return summary;},get snapshot(){return snapshot;},
 setPaused(value){paused=Boolean(value);if(paused)disconnect();else{connect();refreshState();}},
 async logout(){try{await api('/auth/logout','POST');logoutView('Logged out.');}catch(e){$('managementStatus').textContent='LOGOUT FAILED';}},
 unsupported(){return state?.reason||'No verified backend adapter is available for this operation.';}};
$('loginForm').addEventListener('submit',async event=>{event.preventDefault();$('loginButton').disabled=true;let password=$('password').value;$('password').value='';try{if(new TextEncoder().encode(password).length>256)throw new Error('password_too_large');const data=await api('/auth/login','POST',{password});password='';await authenticated(data);}catch(e){logoutView(e.status===429?(e.retry?'Sign-in temporarily limited. Retry in '+e.retry+' seconds.':'Sign-in temporarily limited. Try again shortly.'):'Authentication failed: '+e.message);}finally{password='';$('loginButton').disabled=false;}});
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&csrf){connect();refreshState();emit('visible');}});
setInterval(()=>{if(csrf&&!window.management.remaining())logoutView('Session expired.');},1000);
const initialGeneration=sessionGeneration;
api('/auth/session').then(data=>{if(initialGeneration===sessionGeneration)return authenticated(data);}).catch(()=>{if(initialGeneration===sessionGeneration)logoutView('');});
})();
