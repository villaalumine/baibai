// Service worker de Bai Bai Gestión: siempre busca la versión más nueva
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{
  const r=e.request;
  if(r.method==='GET'&&new URL(r.url).origin===self.location.origin)e.respondWith(fetch(r,{cache:'no-store'}).catch(()=>caches.match(r)));
});
