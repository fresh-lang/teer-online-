const CACHE_NAME = 'teer-admin-app-v1';
const FILES = ['./','./index.html','./manifest.json'];
self.addEventListener('install', event => event.waitUntil((async()=>{const c=await caches.open(CACHE_NAME);try{await c.addAll(FILES)}catch(_){};await self.skipWaiting()})()));
self.addEventListener('activate', event => event.waitUntil((async()=>{for(const k of await caches.keys()) if(k.startsWith('teer-admin-app-')&&k!==CACHE_NAME) await caches.delete(k);await self.clients.claim()})()));
self.addEventListener('fetch', event => {if(event.request.method!=='GET')return;const u=new URL(event.request.url);if(u.origin!==self.location.origin)return;if(event.request.mode==='navigate'||u.pathname.endsWith('/admin-app/index.html')){event.respondWith(fetch(event.request,{cache:'no-store'}).then(r=>{if(r.ok)caches.open(CACHE_NAME).then(c=>c.put(event.request,r.clone()));return r}).catch(async()=> (await caches.match(event.request))||(await caches.match('./index.html'))));}});
