/* ShieldPosture HK service worker: cache app shell for offline use.
   First open needs network (web version); afterwards works offline.
   Never caches user data or API responses. */
const CACHE = 'shieldposture-hk-v2.0.0';
const SHELL = ['./', 'index.html', 'css/app.css', 'js/core.js', 'js/i18n.js', 'js/app.js',
  'manifest.webmanifest', 'icons/icon.svg', 'icons/icon-192.png', 'icons/icon-512.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (url.pathname.endsWith('/version.json')) return; /* update check: always fresh */
  e.respondWith(caches.match(e.request).then(hit => hit || fetch(e.request)));
});
