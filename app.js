const $=id=>document.getElementById(id),enc=new TextEncoder(),dec=new TextDecoder();
const b64=u=>{let s='';u=new Uint8Array(u);for(let i=0;i<u.length;i+=32768)s+=String.fromCharCode(...u.subarray(i,i+32768));return btoa(s)};
const un=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
let store=localStorage,key,token,ws,dev,reply,queue=Promise.resolve();
dev=store.dev||(store.dev=crypto.randomUUID());
async function derive(pass,salt){const k=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveBits']);
 return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},k,512))}
const aes=raw=>crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
async function seal(k,bytes){const iv=crypto.getRandomValues(new Uint8Array(12)),c=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},k,bytes));const o=new Uint8Array(12+c.length);o.set(iv);o.set(c,12);return b64(o)}
async function open(k,s){const u=un(s);return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:u.subarray(0,12)},k,u.subarray(12)))}
const nuke=()=>{store.clear();navigator.serviceWorker?.getRegistration().then(r=>r?.unregister()).finally(()=>location.reload())};
$('code').hidden=!!store.vault;
$('go').onclick=async()=>{const pin=$('pin').value,code=$('code').value;$('err').textContent='Working…';
 let secret;
 if(store.vault){const v=JSON.parse(store.vault);
  store.tries=+(store.tries||0)+1;
  try{secret=await open(await aes((await derive(pin,un(v.salt))).slice(0,32)),v.ct)}catch{if(+store.tries>=5)return nuke();return $('err').textContent='Wrong PIN. 5 failures erase this device.'}
 }else{
  if(code.length<16||pin.length<6)return $('err').textContent='Use a 16+ character secret and a 6+ digit PIN.';
  secret=await derive(code,enc.encode('duo-v1|'+location.host));
  const salt=crypto.getRandomValues(new Uint8Array(16));
  store.vault=JSON.stringify({salt:b64(salt),ct:await seal(await aes((await derive(pin,salt)).slice(0,32)),secret)});
 }
 store.tries=0;key=await aes(secret.slice(0,32));token=b64(secret.slice(32));secret.fill(0);
 $('code').value=$('pin').value='';$('lock').hidden=true;$('app').hidden=false;connect();
};
const tx=o=>ws?.readyState===1&&ws.send(JSON.stringify(o));
function connect(){ws=new WebSocket(location.origin.replace('http','ws'));
 ws.onopen=()=>tx({t:'hello',token,dev});
 ws.onclose=()=>{$('status').textContent='Reconnecting';setTimeout(connect,3000)};
 ws.onmessage=e=>{queue=queue.then(()=>handle(JSON.parse(e.data))).catch(()=>{})}}
async function handle(d){
 if(d.t==='ready'){$('log').textContent='';store.vapid=d.vapid;for(const m of d.msgs)await show(m);vis()}
 else if(d.t==='msg')await show(d.m);
 else if(d.t==='del')document.getElementById('m'+d.id)?.remove();
 else if(d.t==='wipe')nuke();
 else if(d.t==='denied'){alert('Access denied: wrong secret or two members already joined.');nuke()}
 else if(d.t==='presence'){const o=d.online.some(x=>x!==dev),s=Object.entries(d.seen).find(([k])=>k!==dev);
  $('status').textContent=o?'Online':s?'Last seen '+new Date(s[1]).toLocaleString():'Offline'}
 else if(d.t==='signal')await signal(JSON.parse(dec.decode(await open(key,d.ct))));
}
const el=(t,p={})=>Object.assign(document.createElement(t),p);
async function show(m){let p;try{p=JSON.parse(dec.decode(await open(key,m.ct)))}catch{return}
 if(p.id!==m.id||document.getElementById('m'+m.id))return;
 const mine=m.from===dev,b=el('div',{id:'m'+m.id,className:'m '+(mine?'me '+p.color:'')+(p.type==='call'?' call':'')});
 if(p.reply)b.append(el('div',{className:'q',textContent:p.reply}));
 if(['img','video','audio'].includes(p.type)){const x=el(p.type,{controls:true,src:URL.createObjectURL(new Blob([un(p.data)],{type:p.mime}))});b.append(x)}
 else b.append(el('div',{textContent:p.data}));
 const s=el('small',{textContent:new Date(p.ts).toLocaleString()});
 s.append(el('button',{textContent:'Reply',onclick:()=>{reply=(p.type==='text'?p.data:p.type).slice(0,80);$('reply').textContent=reply+'  ✕';$('reply').hidden=false}}));
 if(mine)s.append(el('button',{textContent:'Delete',onclick:()=>tx({t:'del',id:m.id})}));
 b.append(s);$('log').append(b);b.scrollIntoView();
}
async function post(type,data,mime){if(ws?.readyState!==1)return alert('Not connected');
 const id=crypto.randomUUID(),p={id,type,data,mime,reply,color:$('color').value,ts:Date.now()};
 tx({t:'msg',id,ttl:+$('ttl').value,ct:await seal(key,enc.encode(JSON.stringify(p)))});
 reply=undefined;$('reply').hidden=true}
async function media(blob){if(blob.size>8e6)return alert('Maximum size is 8 MB');
 const t=blob.type.split('/')[0];post(t==='image'?'img':t,b64(await blob.arrayBuffer()),blob.type)}
$('send').onclick=()=>{const v=$('text').value.trim();if(v){post('text',v);$('text').value=''}};
$('text').onkeydown=e=>e.key==='Enter'&&$('send').click();
$('reply').onclick=()=>{reply=undefined;$('reply').hidden=true};
let picking=false;$('file').onclick=()=>picking=true;
$('file').onchange=e=>{picking=false;if(e.target.files[0])media(e.target.files[0]);e.target.value=''};
let rec;$('mic').onclick=async()=>{if(rec){rec.stop();return}
 const s=await navigator.mediaDevices.getUserMedia({audio:true}),parts=[];rec=new MediaRecorder(s);
 rec.ondataavailable=e=>parts.push(e.data);
 rec.onstop=()=>{s.getTracks().forEach(t=>t.stop());media(new Blob(parts,{type:rec.mimeType}));rec=null;$('mic').textContent='🎤'};
 rec.start();$('mic').textContent='⏹'};
$('color').value=store.color||'blue';$('color').onchange=()=>store.color=$('color').value;
$('hist').onclick=()=>$('log').classList.toggle('hist');
$('lk').onclick=()=>location.reload();
$('wipe').onclick=()=>{if(confirm('Erase everything on both sides? This cannot be undone.')){if(ws?.readyState===1)tx({t:'wipe'});else alert('Offline: connect first')}};
const vis=()=>{tx({t:'vis',v:!document.hidden});if(!document.hidden)navigator.serviceWorker?.ready.then(r=>r.getNotifications()).then(n=>n.forEach(x=>x.close()))};
let away;document.onvisibilitychange=()=>{vis();clearTimeout(away);if(document.hidden){if(!pc&&!picking&&key)away=setTimeout(()=>location.reload(),30000);hiddenAt=Date.now()}else if(key&&!pc&&!picking&&Date.now()-hiddenAt>30000)location.reload()};
let hiddenAt=0;
navigator.serviceWorker?.register('/sw.js');
$('bell').onclick=async()=>{if(await Notification.requestPermission()!=='granted')return alert('Notifications are blocked');
 const r=await navigator.serviceWorker.ready,k=un(store.vapid.replace(/-/g,'+').replace(/_/g,'/'));
 tx({t:'push',sub:await r.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:k})});$('bell').hidden=true};
// Calls: signaling is encrypted, so the server cannot swap the WebRTC fingerprints.
let pc,stream,ice=[],started,caller,video;
const sig=async(o,ring)=>tx({t:'signal',ring,ct:await seal(key,enc.encode(JSON.stringify({...o,from:dev,at:Date.now()})))});
async function setup(v){video=v;stream=await navigator.mediaDevices.getUserMedia({audio:true,video:v});
 pc=new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'}]});
 stream.getTracks().forEach(t=>pc.addTrack(t,stream));
 pc.onicecandidate=e=>e.candidate&&sig({k:'ice',c:e.candidate});
 pc.ontrack=e=>$('remote').srcObject=e.streams[0];
 pc.onconnectionstatechange=()=>{if(pc?.connectionState==='connected')started=Date.now();if(pc?.connectionState==='failed')finish(true)};
 $('local').srcObject=stream;$('call').hidden=false;$('cam').hidden=!v;$('mute').textContent='Mute';$('cam').textContent='Camera off'}
async function call(v){if(pc)return;caller=true;await setup(v);const o=await pc.createOffer();await pc.setLocalDescription(o);sig({k:'offer',sdp:o,v},true)}
async function signal(s){if(s.from===dev||Date.now()-s.at>60000)return;
 if(s.k==='offer'){if(pc)return;if(!confirm(`Incoming ${s.v?'video':'voice'} call. Answer?`))return sig({k:'end'});
  caller=false;await setup(s.v);await pc.setRemoteDescription(s.sdp);const a=await pc.createAnswer();await pc.setLocalDescription(a);sig({k:'answer',sdp:a})}
 else if(s.k==='answer')await pc?.setRemoteDescription(s.sdp);
 else if(s.k==='ice'){ice.push(s.c)}
 else if(s.k==='end')finish(false);
 if(pc?.remoteDescription)while(ice.length)await pc.addIceCandidate(ice.shift())}
function finish(tell){if(!pc)return;if(tell)sig({k:'end'});
 if(caller)post('call',`${video?'Video':'Voice'} call · ${started?Math.round((Date.now()-started)/1000)+' s':'not answered'}`);
 pc.close();stream.getTracks().forEach(t=>t.stop());pc=started=null;ice=[];$('call').hidden=true}
$('vc').onclick=()=>call(false);$('vid').onclick=()=>call(true);$('end').onclick=()=>finish(true);
$('mute').onclick=()=>{const t=stream.getAudioTracks()[0];t.enabled=!t.enabled;$('mute').textContent=t.enabled?'Mute':'Unmute'};
$('cam').onclick=()=>{const t=stream.getVideoTracks()[0];t.enabled=!t.enabled;$('cam').textContent=t.enabled?'Camera off':'Camera on'};
addEventListener('focus',()=>setTimeout(()=>picking=false,2000));
