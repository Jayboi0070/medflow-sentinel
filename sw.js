// MedFlow service worker: network-first app shell with offline fallback. Private API data is never cached.
const V = 'mf-v6', SHELL = ['/', '/family', '/app.css', '/manifest.webmanifest', '/icon-192.png'];
const PRIVATE = ['/auth', '/admin', '/report', '/overview', '/audit', '/surveillance', '/formulary', '/stock', '/intake', '/encounters', '/patients', '/gates', '/portal', '/portal-admin', '/family/', '/analyze', '/scan'];
self.addEventListener('install', e => e.waitUntil(caches.open(V).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET') return;
  const ext = ['cdn.tailwindcss.com', 'fonts.googleapis.com', 'fonts.gstatic.com'].includes(u.hostname);
  if (u.origin === location.origin && PRIVATE.some(p => u.pathname.startsWith(p))) return;
  if (u.origin !== location.origin && !ext) return;
  e.respondWith(fetch(r).then(res => { if (res.ok || res.type === 'opaque') { const cp = res.clone(); caches.open(V).then(c => c.put(r, cp)); } return res; })
    .catch(() => caches.match(r).then(m => m || new Response('Offline', { status: 503 }))));
});
