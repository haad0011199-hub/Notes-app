self.addEventListener('push',e=>e.waitUntil((async()=>{
 const old=await registration.getNotifications({tag:'n'}),n=(old[0]?.data||0)+1;
 await registration.showNotification(`${n} new notification${n>1?'s':''}`,{tag:'n',data:n,renotify:true});
})()));
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(clients.matchAll({type:'window'}).then(c=>c[0]?c[0].focus():clients.openWindow('/')))});
