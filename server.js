// Relay only: sees ciphertext, random device ids and timing. Logs nothing.
const http=require('http'),fs=require('fs'),crypto=require('crypto'),{WebSocketServer}=require('ws'),push=require('web-push');
const FILE='room.json';
let room={auth:null,dev:{},wipe:[],vapid:push.generateVAPIDKeys()};
try{room=JSON.parse(fs.readFileSync(FILE))}catch{}
const save=()=>fs.writeFileSync(FILE,JSON.stringify(room),{mode:0o600});save();
push.setVapidDetails('mailto:admin@example.com',room.vapid.publicKey,room.vapid.privateKey);
let msgs=[],fails=0;setInterval(()=>fails=0,60000);
const socks=new Map(),seen={};
const types={'/':['index.html','text/html'],'/app.js':['app.js','text/javascript'],'/sw.js':['sw.js','text/javascript'],'/manifest.json':['manifest.json','application/json']};
const srv=http.createServer((q,r)=>{const f=types[q.url.split('?')[0]];if(!f){r.writeHead(404);return r.end()}
 r.writeHead(200,{'Content-Type':f[1],'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Strict-Transport-Security':'max-age=31536000',
 'Content-Security-Policy':"default-src 'self'; style-src 'unsafe-inline'; img-src blob:; media-src blob:; frame-ancestors 'none'"});
 fs.createReadStream(__dirname+'/public/'+f[0]).pipe(r)});
const send=(d,o)=>{const s=socks.get(d);if(s&&s.readyState===1)s.send(JSON.stringify(o))};
const all=o=>socks.forEach((_,d)=>send(d,o));
const presence=()=>all({t:'presence',online:[...socks.keys()],seen});
new WebSocketServer({server:srv,maxPayload:16e6}).on('connection',ws=>{let me;
 ws.on('error',()=>{});
 ws.on('message',raw=>{try{const m=JSON.parse(raw);
  if(!me){
   if(m.t!=='hello'||fails>10||!/^[\w-]{16,64}$/.test(m.dev))return ws.close();
   const h=crypto.createHash('sha256').update(m.token).digest('hex');
   if(room.wipe.includes(m.dev)){room.wipe=room.wipe.filter(d=>d!==m.dev);save();ws.send('{"t":"wipe"}');return}
   if(!room.auth)room.auth=h;
   if(room.auth!==h||(!room.dev[m.dev]&&Object.keys(room.dev).length>=2)){fails++;ws.send('{"t":"denied"}');return ws.close()}
   room.dev[m.dev]=room.dev[m.dev]||{};save();me=m.dev;socks.get(me)?.close();socks.set(me,ws);ws.vis=true;
   send(me,{t:'ready',vapid:room.vapid.publicKey,msgs});return presence();
  }
  const others=Object.keys(room.dev).filter(d=>d!==me);
  const notify=()=>others.forEach(d=>{const p=room.dev[d].push;if(p&&!socks.get(d)?.vis)push.sendNotification(p,null,{TTL:86400,urgency:'high'}).catch(()=>{})});
  if(m.t==='msg'){
   if(msgs.some(x=>x.id===m.id))return;
   msgs.push({id:m.id,from:me,ct:m.ct,exp:m.ttl>0?Date.now()+m.ttl*1000:0});
   while(msgs.reduce((n,x)=>n+x.ct.length,0)>150e6)msgs.shift();
   all({t:'msg',m:msgs.at(-1)});notify();
  }else if(m.t==='del'){if(msgs.some(x=>x.id===m.id&&x.from===me)){msgs=msgs.filter(x=>x.id!==m.id);all({t:'del',id:m.id})}}
  else if(m.t==='signal'){others.forEach(d=>send(d,{t:'signal',ct:m.ct}));if(m.ring)notify()}
  else if(m.t==='vis')ws.vis=!!m.v;
  else if(m.t==='push'){room.dev[me].push=m.sub;save()}
  else if(m.t==='wipe'){msgs=[];room={auth:null,dev:{},wipe:others.filter(d=>!socks.has(d)),vapid:room.vapid};save();all({t:'wipe'});socks.clear()}
 }catch{ws.close()}});
 ws.on('close',()=>{if(me&&socks.get(me)===ws){socks.delete(me);seen[me]=Date.now();presence()}});
});
setInterval(()=>{const n=Date.now();msgs.filter(x=>x.exp&&x.exp<n).forEach(x=>all({t:'del',id:x.id}));msgs=msgs.filter(x=>!x.exp||x.exp>=n)},1000);
srv.listen(process.env.PORT||3000,'127.0.0.1');
